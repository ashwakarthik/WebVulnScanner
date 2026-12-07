import ipaddress

import pytest

from app.core.config import Settings
from app.core.security import TargetPolicy
from app.services.rate_limiter import OutboundRequestLimiter, RateLimitExceededError
from app.services.redirect_controller import RedirectController, RedirectControllerError
from app.services.safe_http_client import SafeHttpResponse


PUBLIC_IP = ipaddress.ip_address("8.8.8.8")


def response(url: str, status: int, location: str | None = None) -> SafeHttpResponse:
    headers = (("Location", location),) if location is not None else ()
    return SafeHttpResponse(url, url.split("/", 3)[0] + "//" + url.split("/", 3)[2], PUBLIC_IP, status, "OK", headers, b"")


class RecordingClient:
    def __init__(self, responses: dict[str, SafeHttpResponse]) -> None:
        self.responses = responses
        self.requests: list[str] = []

    def request(self, target_url: str, method: str = "GET") -> SafeHttpResponse:
        self.requests.append(target_url)
        return self.responses[target_url]


class FrozenClock:
    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class LimiterAwareClient:
    """Emulate SafeHttpClient ordering: validate, then consume a request slot."""

    def __init__(
        self,
        responses: dict[str, SafeHttpResponse],
        limiter: OutboundRequestLimiter,
        policy: TargetPolicy,
    ) -> None:
        self.responses = responses
        self.requests: list[str] = []
        self._limiter = limiter
        self._policy = policy

    def request(self, target_url: str, method: str = "GET") -> SafeHttpResponse:
        target = self._policy.validate(target_url)
        with self._limiter.limit(target.origin):
            self.requests.append(target_url)
            return self.responses[target_url]


def controller(responses: dict[str, SafeHttpResponse], settings: Settings | None = None) -> tuple[RedirectController, RecordingClient]:
    app_settings = settings or Settings()

    def resolver(hostname: str, _port: int):
        return {ipaddress.ip_address("127.0.0.1") if hostname == "private.test" else PUBLIC_IP}

    client = RecordingClient(responses)
    return RedirectController(TargetPolicy(app_settings, resolver=resolver), client, app_settings), client


def test_same_origin_and_relative_redirects_record_chain() -> None:
    initial = "https://example.test/start"
    destination = "https://example.test/next"
    service, client = controller({initial: response(initial, 302, "/next"), destination: response(destination, 200)})

    result = service.request(initial)

    assert result.final_response.status_code == 200
    assert result.hops[0].resolved_destination == destination
    assert client.requests == [initial, destination]


def test_cross_origin_redirect_requires_explicit_server_allowlist() -> None:
    initial = "https://example.test/start"
    destination = "https://other.test/next"
    service, client = controller({initial: response(initial, 302, destination)})

    with pytest.raises(RedirectControllerError, match="outside the authorized"):
        service.request(initial)

    assert client.requests == [initial]


def test_allowlisted_cross_origin_redirect_is_followed() -> None:
    initial = "https://example.test/start"
    destination = "https://other.test/next"
    settings = Settings(allowed_redirect_origins=("https://other.test",))
    service, client = controller({initial: response(initial, 302, destination), destination: response(destination, 200)}, settings)

    assert service.request(initial).final_response.url == destination
    assert client.requests == [initial, destination]


def test_redirect_to_private_target_is_rejected_before_second_request() -> None:
    initial = "https://example.test/start"
    service, client = controller({initial: response(initial, 302, "http://private.test/")})

    with pytest.raises(RedirectControllerError, match="TargetPolicy"):
        service.request(initial)

    assert client.requests == [initial]


def test_https_downgrade_and_loops_are_rejected() -> None:
    initial = "https://example.test/start"
    downgrade, client = controller({initial: response(initial, 302, "http://example.test/next")})
    with pytest.raises(RedirectControllerError, match="HTTPS-to-HTTP"):
        downgrade.request(initial)
    assert client.requests == [initial]

    loop_url = "https://example.test/loop"
    loop, client = controller({initial: response(initial, 302, loop_url), loop_url: response(loop_url, 302, initial)})
    with pytest.raises(RedirectControllerError, match="loop"):
        loop.request(initial)
    assert client.requests == [initial, loop_url]


def test_redirect_limit_and_bad_location_are_rejected() -> None:
    initial = "https://example.test/start"
    second = "https://example.test/second"
    settings = Settings(max_redirects=1)
    service, client = controller({initial: response(initial, 302, second), second: response(second, 302, "/third")}, settings)
    with pytest.raises(RedirectControllerError, match="limit"):
        service.request(initial)
    assert client.requests == [initial, second]

    missing, _ = controller({initial: response(initial, 302)})
    with pytest.raises(RedirectControllerError, match="Location"):
        missing.request(initial)

    malformed, _ = controller({initial: response(initial, 302, "javascript:alert(1)")})
    with pytest.raises(RedirectControllerError, match="TargetPolicy"):
        malformed.request(initial)


def test_each_redirect_hop_consumes_its_own_request_slot() -> None:
    initial = "https://example.test/start"
    destination = "https://other.test/next"
    app_settings = Settings(
        allowed_redirect_origins=("https://other.test",),
        requests_per_second=1.0,
        max_concurrent_requests=4,
    )
    limiter = OutboundRequestLimiter(app_settings, clock=FrozenClock())
    policy = TargetPolicy(app_settings, resolver=lambda _host, _port: {PUBLIC_IP})
    client = LimiterAwareClient(
        {
            initial: response(initial, 302, destination),
            destination: response(destination, 200),
        },
        limiter,
        policy,
    )
    service = RedirectController(policy, client, app_settings)  # type: ignore[arg-type]

    result = service.request(initial)

    assert result.final_response.url == destination
    assert client.requests == [initial, destination]

    with pytest.raises(RateLimitExceededError):
        with limiter.limit(policy.validate(initial).origin):
            pass
    with pytest.raises(RateLimitExceededError):
        with limiter.limit(policy.validate(destination).origin):
            pass


def test_throttled_redirect_hop_propagates_rate_limit_error() -> None:
    initial = "https://example.test/start"
    destination = "https://example.test/next"
    app_settings = Settings(requests_per_second=1.0, max_concurrent_requests=4)
    limiter = OutboundRequestLimiter(app_settings, clock=FrozenClock())
    policy = TargetPolicy(app_settings, resolver=lambda _host, _port: {PUBLIC_IP})
    client = LimiterAwareClient(
        {
            initial: response(initial, 302, destination),
            destination: response(destination, 200),
        },
        limiter,
        policy,
    )
    service = RedirectController(policy, client, app_settings)  # type: ignore[arg-type]

    with pytest.raises(RateLimitExceededError) as error:
        service.request(initial)

    assert error.value.scope == "target"
    assert not isinstance(error.value, RedirectControllerError)
    assert client.requests == [initial]
