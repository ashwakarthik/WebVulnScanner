from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
from threading import Thread

import pytest
from fastapi import HTTPException

from app.core.config import Settings
from app.core.security import TargetPolicy
from app.services.rate_limiter import OutboundRequestLimiter, RateLimitExceededError
from app.services.reconnaissance import (
    ISSUE_CONNECTION_FAILED,
    ISSUE_RATE_LIMITED,
    ISSUE_READ_TIMEOUT,
    ISSUE_REDIRECT_REJECTED,
    ISSUE_REDIRECT_SCOPE_ESCAPE,
    ISSUE_REQUEST_FAILED,
    ISSUE_RESPONSE_TOO_LARGE,
    ISSUE_TIME_BUDGET,
    STOP_COMPLETED,
    STOP_PAGE_LIMIT,
    STOP_TIME_BUDGET,
    ReconnaissanceEngine,
)
from app.services.redirect_controller import RedirectControllerError
from app.services.safe_http_client import (
    ResponseBodyTooLargeError,
    SafeHttpClient,
    SafeHttpClientError,
    SafeHttpConnectionError,
    SafeHttpReadTimeout,
    SafeHttpResponse,
)


PUBLIC_IP = ipaddress.ip_address("8.8.8.8")
LOOPBACK = ipaddress.ip_address("127.0.0.1")


def response(
    url: str,
    *,
    status: int = 200,
    body: bytes = b"",
    headers: tuple[tuple[str, str], ...] = (),
    reason: str = "OK",
) -> SafeHttpResponse:
    scheme, _, remainder = url.partition("://")
    authority = remainder.split("/", maxsplit=1)[0]
    return SafeHttpResponse(
        url=url,
        origin=f"{scheme}://{authority}",
        connected_ip=PUBLIC_IP,
        status_code=status,
        reason=reason,
        headers=headers,
        body=body,
    )


def html_response(url: str, body: str, **headers: str) -> SafeHttpResponse:
    values = {"Content-Type": "text/html; charset=utf-8", **headers}
    return response(url, body=body.encode("utf-8"), headers=tuple(values.items()))


def app_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "requests_per_second": 1000.0,
        "max_concurrent_requests": 4,
        "recon_max_pages": 5,
        "recon_max_links_per_page": 50,
        "recon_max_total_links": 200,
        "recon_max_depth": 1,
        "recon_time_budget_seconds": 20.0,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


class RecordingClient:
    def __init__(self, responses: dict[str, object]) -> None:
        self._responses = {
            url: list(value) if isinstance(value, list) else [value]
            for url, value in responses.items()
        }
        self.requests: list[str] = []

    def request(self, target_url: str, method: str = "GET") -> SafeHttpResponse:
        assert method == "GET"
        self.requests.append(target_url)
        queue = self._responses[target_url]
        value = queue[0] if len(queue) == 1 else queue.pop(0)
        if isinstance(value, Exception):
            raise value
        assert isinstance(value, SafeHttpResponse)
        return value


class FakeClock:
    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now
        self.waits: list[float] = []

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds

    def sleep(self, seconds: float) -> None:
        self.waits.append(seconds)
        self.advance(seconds)


def engine(
    responses: dict[str, object],
    *,
    configured: Settings | None = None,
    clock: FakeClock | None = None,
) -> tuple[ReconnaissanceEngine, RecordingClient]:
    settings = configured or app_settings()
    policy = TargetPolicy(settings, resolver=lambda _host, _port: {PUBLIC_IP})
    client = RecordingClient(responses)
    fake_clock = clock or FakeClock()
    recon = ReconnaissanceEngine(
        policy,
        client,
        settings,
        clock=fake_clock,
        sleep=fake_clock.sleep,
    )
    return recon, client


def test_extracts_metadata_title_fingerprints_and_redacts_cookies() -> None:
    root = "https://example.test/"
    body = """
        <!doctype html>
        <html><head>
          <title>  Example
            Home </title>
          <meta name="Generator" content="WordPress 6.5">
        </head><body>
          <a href="/about">About</a>
          <a href="https://example.test/about#team">Duplicate with fragment</a>
          <a href="https://other.test/outside">External</a>
          <a href="mailto:security@example.test">Mail</a>
          <area href="//example.test/contact">
        </body></html>
    """
    recon, client = engine(
        {
            root: html_response(
                root,
                body,
                Server="nginx/1.25.3",
                **{
                    "X-Powered-By": "PHP/8.3",
                    "Set-Cookie": "session=super-secret",
                    "Authorization": "Bearer response-secret",
                    "X-Api-Key": "api-key-secret",
                },
            )
        },
        configured=app_settings(recon_max_depth=0, recon_max_pages=1),
    )

    result = recon.run(root)

    assert result.origin == "https://example.test"
    assert result.stop_reason == STOP_COMPLETED
    assert result.links_truncated is False
    assert client.requests == [root]
    page = result.pages[0]
    assert page.url == root
    assert page.final_url == root
    assert page.status_code == 200
    assert page.title == "Example Home"
    assert page.server == "nginx/1.25.3"
    assert page.content_type == "text/html; charset=utf-8"
    assert page.technologies == ("Nginx", "PHP", "WordPress")
    assert page.links == ("https://example.test/about", "https://example.test/contact")
    assert [(link.url, link.depth) for link in result.links] == [
        ("https://example.test/about", 1),
        ("https://example.test/contact", 1),
    ]
    cookie_header = next(header for header in page.headers if header.name == "Set-Cookie")
    auth_header = next(header for header in page.headers if header.name == "Authorization")
    api_key_header = next(header for header in page.headers if header.name == "X-Api-Key")
    assert cookie_header.value == "[redacted]"
    assert auth_header.value == "[redacted]"
    assert api_key_header.value == "[redacted]"
    serialized = str(result.as_dict())
    assert "super-secret" not in serialized
    assert "response-secret" not in serialized
    assert "api-key-secret" not in serialized


def test_link_filter_rejects_other_origins_schemes_credentials_and_invalid_urls() -> None:
    root = "https://example.test:8443/app/"
    body = """
        <html><body>
          <a href="/local">Local</a>
          <a href="../up">Parent</a>
          <a href="?page=2#fragment">Query</a>
          <a href="http://example.test:8443/downgrade">Different scheme</a>
          <a href="https://example.test/other-port">Different port</a>
          <a href="https://user:secret@example.test/credentials">Credentials</a>
          <a href="javascript:alert(1)">Script</a>
          <a href="%">Malformed escape</a>
          <a href="https://other.test/">External</a>
        </body></html>
    """
    recon, _ = engine(
        {root: html_response(root, body)},
        configured=app_settings(recon_max_depth=0, recon_max_pages=1),
    )

    page = recon.run(root).pages[0]

    assert page.links == (
        "https://example.test:8443/local",
        "https://example.test:8443/up",
        "https://example.test:8443/app/?page=2",
    )


def test_crawl_honors_page_and_depth_limits_without_fetching_external_links() -> None:
    root = "https://example.test/"
    first = "https://example.test/a"
    second = "https://example.test/b"
    deeper = "https://example.test/c"
    recon, client = engine(
        {
            root: html_response(
                root,
                '<a href="/a">A</a><a href="/b">B</a><a href="https://other.test/">X</a>',
            ),
            first: html_response(first, '<a href="/c">Deeper</a>'),
            second: html_response(second, "<title>Second</title>"),
            deeper: html_response(deeper, "<title>Should not be fetched</title>"),
        },
        configured=app_settings(recon_max_pages=2, recon_max_depth=1),
    )

    result = recon.run(root)

    assert result.stop_reason == STOP_PAGE_LIMIT
    assert client.requests == [root, first]
    assert [page.url for page in result.pages] == [root, first]
    assert [(link.url, link.depth) for link in result.links] == [
        (first, 1),
        (second, 1),
        (deeper, 2),
    ]


def test_per_page_and_total_link_limits_are_independent() -> None:
    root = "https://example.test/"
    body = '<a href="/one">1</a><a href="/two">2</a><a href="/three">3</a>'
    recon, _ = engine(
        {root: html_response(root, body)},
        configured=app_settings(
            recon_max_pages=1,
            recon_max_depth=0,
            recon_max_links_per_page=2,
            recon_max_total_links=1,
        ),
    )

    result = recon.run(root)

    assert result.pages[0].links == ("https://example.test/one", "https://example.test/two")
    assert [link.url for link in result.links] == ["https://example.test/one"]
    assert result.links_truncated is True


def test_zero_total_link_budget_records_no_links() -> None:
    root = "https://example.test/"
    recon, _ = engine(
        {root: html_response(root, '<a href="/one">1</a>')},
        configured=app_settings(recon_max_pages=1, recon_max_depth=0, recon_max_total_links=0),
    )

    result = recon.run(root)

    assert result.links == ()
    assert result.links_truncated is True


def test_time_budget_stops_before_the_next_page_request() -> None:
    root = "https://example.test/"
    clock = FakeClock()

    class AdvancingClient(RecordingClient):
        def request(self, target_url: str, method: str = "GET") -> SafeHttpResponse:
            value = super().request(target_url, method)
            clock.advance(5.0)
            return value

    settings = app_settings(recon_time_budget_seconds=1.0)
    policy = TargetPolicy(settings, resolver=lambda _host, _port: {PUBLIC_IP})
    client = AdvancingClient({root: html_response(root, '<a href="/next">Next</a>')})
    recon = ReconnaissanceEngine(policy, client, settings, clock=clock, sleep=clock.sleep)

    result = recon.run(root)

    assert result.stop_reason == STOP_TIME_BUDGET
    assert [page.url for page in result.pages] == [root]
    assert client.requests == [root]
    assert result.links[0].url == "https://example.test/next"


def test_rate_limit_wait_is_bounded_and_retried_once() -> None:
    root = "https://example.test/"
    clock = FakeClock()
    throttled = RateLimitExceededError(
        "Outbound request rate limit exceeded for this target.",
        retry_after_seconds=0.5,
        scope="target",
    )
    recon, client = engine(
        {root: [throttled, html_response(root, "<title>Recovered</title>")]},
        configured=app_settings(recon_max_depth=0, recon_time_budget_seconds=5.0),
        clock=clock,
    )

    result = recon.run(root)

    assert client.requests == [root, root]
    assert clock.waits == [0.5]
    assert result.pages[0].title == "Recovered"
    assert result.issues == ()


def test_rate_limit_wait_beyond_budget_is_reported_without_a_retry() -> None:
    root = "https://example.test/"
    clock = FakeClock()
    throttled = RateLimitExceededError(
        "Outbound request rate limit exceeded for this target.",
        retry_after_seconds=5.0,
        scope="target",
    )
    recon, client = engine(
        {root: throttled},
        configured=app_settings(recon_max_depth=0, recon_time_budget_seconds=1.0),
        clock=clock,
    )

    result = recon.run(root)

    assert client.requests == [root]
    assert clock.waits == []
    assert result.pages == ()
    assert result.stop_reason == STOP_TIME_BUDGET
    assert [(issue.url, issue.code) for issue in result.issues] == [(root, ISSUE_TIME_BUDGET)]


def test_same_origin_redirect_chain_is_recorded_and_links_resolve_against_final_url() -> None:
    root = "https://example.test/"
    home = "https://example.test/home/"
    recon, _ = engine(
        {
            root: response(root, status=302, headers=(("Location", "/home/"),)),
            home: html_response(home, '<a href="next">Next</a>'),
        },
        configured=app_settings(recon_max_depth=0, recon_max_pages=1),
    )

    result = recon.run(root)

    page = result.pages[0]
    assert page.url == root
    assert page.final_url == home
    assert page.redirect_chain == (home,)
    assert page.links == ("https://example.test/home/next",)


def test_allowlisted_cross_origin_redirect_is_not_accepted_as_recon_scope() -> None:
    root = "https://example.test/"
    outside = "https://other.test/landing"
    recon, client = engine(
        {
            root: response(root, status=302, headers=(("Location", outside),)),
            outside: html_response(outside, "<title>Outside</title>"),
        },
        configured=app_settings(
            allowed_redirect_origins=("https://other.test",),
            recon_max_depth=0,
            recon_max_pages=1,
        ),
    )

    result = recon.run(root)

    assert client.requests == [root, outside]
    assert result.pages == ()
    assert [(issue.url, issue.code) for issue in result.issues] == [
        (root, ISSUE_REDIRECT_SCOPE_ESCAPE)
    ]


@pytest.mark.parametrize(
    ("failure", "code"),
    [
        (SafeHttpReadTimeout("read timed out"), ISSUE_READ_TIMEOUT),
        (SafeHttpConnectionError("connect failed"), ISSUE_CONNECTION_FAILED),
        (ResponseBodyTooLargeError("too large"), ISSUE_RESPONSE_TOO_LARGE),
        (SafeHttpClientError("request failed"), ISSUE_REQUEST_FAILED),
        (UnicodeEncodeError("ascii", "/é", 0, 1, "not encodable"), ISSUE_REQUEST_FAILED),
        (RedirectControllerError("redirect rejected", ()), ISSUE_REDIRECT_REJECTED),
        (
            RateLimitExceededError("rate limited", retry_after_seconds=0.1, scope="target"),
            ISSUE_RATE_LIMITED,
        ),
    ],
)
def test_page_failures_are_isolated_with_controlled_codes(
    failure: Exception,
    code: str,
) -> None:
    root = "https://example.test/"
    broken = "https://example.test/broken"
    healthy = "https://example.test/healthy"
    recon, _ = engine(
        {
            root: html_response(
                root,
                '<a href="/broken">Broken</a><a href="/healthy">Healthy</a>',
            ),
            broken: failure,
            healthy: html_response(healthy, "<title>Healthy</title>"),
        },
        configured=app_settings(recon_max_pages=3, recon_max_depth=1),
    )

    result = recon.run(root)

    assert [page.url for page in result.pages] == [root, healthy]
    assert [(issue.url, issue.code) for issue in result.issues] == [(broken, code)]
    assert set(result.issues[0].as_dict()) == {"url", "code", "depth"}


def test_non_html_body_is_not_parsed_and_missing_content_type_is_sniffed() -> None:
    json_url = "https://example.test/data"
    sniffed_url = "https://example.test/sniffed"
    recon, _ = engine(
        {
            json_url: response(
                json_url,
                body=b'<title>Not HTML</title><a href="/no">No</a>',
                headers=(("Content-Type", "application/json"),),
            ),
            sniffed_url: response(
                sniffed_url,
                body=b"<!doctype html><title>Sniffed</title><a href='/yes'>Yes</a>",
            ),
        },
        configured=app_settings(recon_max_depth=0),
    )

    json_result = recon.run(json_url)
    sniffed_result = recon.run(sniffed_url)

    assert json_result.pages[0].title is None
    assert json_result.pages[0].links == ()
    assert sniffed_result.pages[0].title == "Sniffed"
    assert sniffed_result.pages[0].links == ("https://example.test/yes",)


def test_malformed_html_does_not_abort_the_page() -> None:
    root = "https://example.test/"
    body = '<html><head><title>Broken <b>title</title><body><a href="/still-found">Link'
    recon, _ = engine(
        {root: html_response(root, body)},
        configured=app_settings(recon_max_depth=0, recon_max_pages=1),
    )

    page = recon.run(root).pages[0]

    assert page.title == "Broken title"
    assert page.links == ("https://example.test/still-found",)


def test_duplicate_discovered_links_are_recorded_and_fetched_once() -> None:
    root = "https://example.test/"
    first = "https://example.test/a"
    second = "https://example.test/b"
    shared = "https://example.test/shared"
    recon, client = engine(
        {
            root: html_response(root, '<a href="/a">A</a><a href="/b">B</a>'),
            first: html_response(first, '<a href="/shared">Shared</a>'),
            second: html_response(second, '<a href="/shared#again">Shared</a>'),
            shared: html_response(shared, "<title>Shared</title>"),
        },
        configured=app_settings(recon_max_pages=4, recon_max_depth=2),
    )

    result = recon.run(root)

    assert client.requests == [root, first, second, shared]
    assert len([link for link in result.links if link.url == shared]) == 1
    assert [page.url for page in result.pages].count(shared) == 1


def test_initial_target_rejection_raises_before_any_request() -> None:
    settings = app_settings()
    policy = TargetPolicy(settings, resolver=lambda _host, _port: {LOOPBACK})
    client = RecordingClient({})
    clock = FakeClock()
    recon = ReconnaissanceEngine(policy, client, settings, clock=clock, sleep=clock.sleep)

    with pytest.raises(HTTPException) as error:
        recon.run("https://internal.test/")

    assert error.value.status_code == 403
    assert client.requests == []


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"recon_max_pages": 0}, "recon_max_pages"),
        ({"recon_max_pages": 51}, "recon_max_pages"),
        ({"recon_max_links_per_page": -1}, "recon_max_links_per_page"),
        ({"recon_max_links_per_page": 501}, "recon_max_links_per_page"),
        ({"recon_max_total_links": -1}, "recon_max_total_links"),
        ({"recon_max_total_links": 5_001}, "recon_max_total_links"),
        ({"recon_max_depth": -1}, "recon_max_depth"),
        ({"recon_max_depth": 6}, "recon_max_depth"),
        ({"recon_time_budget_seconds": 0}, "recon_time_budget_seconds"),
        ({"recon_time_budget_seconds": float("inf")}, "recon_time_budget_seconds"),
        ({"recon_time_budget_seconds": 301}, "recon_time_budget_seconds"),
    ],
)
def test_reconnaissance_limits_fail_closed(overrides: dict[str, object], message: str) -> None:
    settings = app_settings(**overrides)
    policy = TargetPolicy(settings, resolver=lambda _host, _port: {PUBLIC_IP})
    client = RecordingClient({})

    with pytest.raises(ValueError, match=message):
        ReconnaissanceEngine(policy, client, settings)


class _LabHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.paths.append(self.path)  # type: ignore[attr-defined]
        if self.path == "/":
            body = (
                b"<html><head><title>Lab Home</title></head><body>"
                b'<a href="/about">About</a><a href="https://outside.test/">Outside</a>'
                b"</body></html>"
            )
        elif self.path == "/about":
            body = b"<html><head><title>About Lab</title></head><body></body></html>"
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _: str, *args: object) -> None:
        return


class StepClock:
    """Advance by one second per read so pacing is deterministic in tests."""

    def __init__(self) -> None:
        self._now = 0.0

    def __call__(self) -> float:
        self._now += 1.0
        return self._now


def test_loopback_end_to_end_reconnaissance_uses_the_safe_client() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    server.paths = []  # type: ignore[attr-defined]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        origin = f"http://lab.test:{server.server_port}"
        settings = app_settings(
            local_lab_mode=True,
            allowed_lab_targets=(origin,),
            requests_per_second=1.0,
            recon_max_pages=3,
            recon_max_depth=1,
            recon_time_budget_seconds=5.0,
        )
        policy = TargetPolicy(settings, resolver=lambda _host, _port: {LOOPBACK})
        client = SafeHttpClient(
            policy,
            settings,
            rate_limiter=OutboundRequestLimiter(settings, clock=StepClock()),
        )
        clock = FakeClock()
        recon = ReconnaissanceEngine(policy, client, settings, clock=clock, sleep=clock.sleep)

        result = recon.run(f"{origin}/")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()

    assert [page.title for page in result.pages] == ["Lab Home", "About Lab"]
    assert result.links[0].url == f"{origin}/about"
    assert "https://outside.test/" not in [link.url for link in result.links]
    assert server.paths == ["/", "/about"]  # type: ignore[attr-defined]
