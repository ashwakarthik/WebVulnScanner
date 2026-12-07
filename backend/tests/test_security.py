import ipaddress

import pytest
from fastapi import HTTPException

from app.core.config import Settings
from app.core.security import TargetPolicy


PUBLIC_V4 = "8.8.8.8"
PUBLIC_V6 = "2606:4700:4700::1111"


def resolver_for(*answers: str):
    def resolve(_: str, __: int):
        return {ipaddress.ip_address(answer) for answer in answers}

    return resolve


def policy_for(*answers: str, settings: Settings | None = None) -> TargetPolicy:
    return TargetPolicy(settings or Settings(), resolver_for(*answers))


@pytest.mark.parametrize(
    ("target_url", "expected_url", "expected_origin", "expected_hostname", "expected_port"),
    [
        ("HTTP://Example.COM", "http://example.com/", "http://example.com", "example.com", 80),
        (
            "https://Example.com:443/path?mode=full",
            "https://example.com/path?mode=full",
            "https://example.com",
            "example.com",
            443,
        ),
        (
            "https://[2606:4700:4700::1111]:8443/",
            "https://[2606:4700:4700::1111]:8443/",
            "https://[2606:4700:4700::1111]:8443",
            "2606:4700:4700::1111",
            8443,
        ),
    ],
)
def test_valid_http_and_https_urls_are_canonicalized(
    target_url: str,
    expected_url: str,
    expected_origin: str,
    expected_hostname: str,
    expected_port: int,
) -> None:
    target = policy_for(PUBLIC_V4).validate(target_url)

    assert target.url == expected_url
    assert target.origin == expected_origin
    assert target.hostname == expected_hostname
    assert target.port == expected_port


@pytest.mark.parametrize(
    "target_url",
    [
        "",
        "example.com",
        "http:/missing-host",
        "https://",
        "https://exa mple.com",
        "https://example.com/%0aheader",
        "https://example.com/%",
        "https://[::1",
    ],
)
def test_malformed_urls_are_rejected_before_dns(target_url: str) -> None:
    with pytest.raises(HTTPException) as error:
        policy_for(PUBLIC_V4).validate(target_url)

    assert error.value.status_code == 400


def test_malformed_url_never_invokes_dns_resolution() -> None:
    resolver_called = False

    def resolver(_host: str, _port: int):
        nonlocal resolver_called
        resolver_called = True
        return {ipaddress.ip_address(PUBLIC_V4)}

    with pytest.raises(HTTPException):
        TargetPolicy(Settings(), resolver=resolver).validate("https://example.com/%")

    assert resolver_called is False


@pytest.mark.parametrize("target_url", ["ftp://example.com", "file:///tmp/example", "javascript:alert(1)"])
def test_unsupported_schemes_are_rejected(target_url: str) -> None:
    with pytest.raises(HTTPException) as error:
        policy_for(PUBLIC_V4).validate(target_url)

    assert error.value.status_code == 400


@pytest.mark.parametrize("target_url", ["https://user@example.com", "https://user:secret@example.com"])
def test_embedded_credentials_are_rejected(target_url: str) -> None:
    with pytest.raises(HTTPException) as error:
        policy_for(PUBLIC_V4).validate(target_url)

    assert error.value.status_code == 400


@pytest.mark.parametrize(
    "target_url",
    ["https://example.com:0", "https://example.com:65536", "https://example.com:not-a-port", "https://example.com:"],
)
def test_invalid_ports_are_rejected(target_url: str) -> None:
    with pytest.raises(HTTPException) as error:
        policy_for(PUBLIC_V4).validate(target_url)

    assert error.value.status_code == 400


@pytest.mark.parametrize(
    "prohibited_address",
    [
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "192.0.2.1",
        "224.0.0.1",
        "240.0.0.1",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
        "ff02::1",
    ],
)
def test_prohibited_ipv4_and_ipv6_ranges_are_blocked(prohibited_address: str) -> None:
    with pytest.raises(HTTPException) as error:
        policy_for(prohibited_address).validate("https://example.com")

    assert error.value.status_code == 403


def test_mixed_public_and_prohibited_dns_answers_are_rejected() -> None:
    with pytest.raises(HTTPException) as error:
        policy_for(PUBLIC_V4, "127.0.0.1").validate("https://example.com")

    assert error.value.status_code == 403
    assert "mixes public" in error.value.detail


def test_local_lab_target_is_rejected_when_lab_mode_is_disabled() -> None:
    settings = Settings(local_lab_mode=False, allowed_lab_targets=("http://localhost:8080",))

    with pytest.raises(HTTPException) as error:
        policy_for("127.0.0.1", settings=settings).validate("http://localhost:8080")

    assert error.value.status_code == 403


def test_local_lab_mode_allows_only_exact_canonical_origin() -> None:
    settings = Settings(local_lab_mode=True, allowed_lab_targets=("HTTP://LOCALHOST:8080",))
    policy = policy_for("127.0.0.1", settings=settings)

    target = policy.validate("http://localhost:8080/assessment")

    assert target.origin == "http://localhost:8080"


@pytest.mark.parametrize(
    "target_url",
    ["https://localhost:8080", "http://localhost:8081", "http://127.0.0.1:8080"],
)
def test_local_lab_mode_rejects_non_allowlisted_origins(target_url: str) -> None:
    settings = Settings(local_lab_mode=True, allowed_lab_targets=("http://localhost:8080",))

    with pytest.raises(HTTPException) as error:
        policy_for("127.0.0.1", settings=settings).validate(target_url)

    assert error.value.status_code == 403


@pytest.mark.parametrize(
    "configured_target",
    ["http://localhost:8080/path", "http://localhost:8080?mode=lab", "http://localhost:8080#lab"],
)
def test_local_lab_allowlist_rejects_non_origin_configuration(configured_target: str) -> None:
    settings = Settings(local_lab_mode=True, allowed_lab_targets=(configured_target,))

    with pytest.raises(HTTPException) as error:
        policy_for("127.0.0.1", settings=settings).validate("http://localhost:8080")

    assert error.value.status_code == 403


def test_redirect_destinations_use_the_same_target_policy() -> None:
    target = policy_for(PUBLIC_V6).validate_redirect_destination("https://redirect.example/path")

    assert target.url == "https://redirect.example/path"
    assert target.addresses == frozenset({ipaddress.ip_address(PUBLIC_V6)})


def test_redirect_destination_to_prohibited_address_is_rejected() -> None:
    with pytest.raises(HTTPException) as error:
        policy_for("169.254.10.5").validate_redirect_destination("https://redirect.example")

    assert error.value.status_code == 403


def test_syntax_canonicalization_never_resolves_or_authorizes() -> None:
    resolver_called = False

    def resolver(_host: str, _port: int):
        nonlocal resolver_called
        resolver_called = True
        return {ipaddress.ip_address(PUBLIC_V4)}

    policy = TargetPolicy(Settings(), resolver=resolver)
    target = policy.canonicalize_syntax("HTTPS://Example.COM:443/path?mode=full#fragment")

    assert target.url == "https://example.com/path?mode=full"
    assert target.origin == "https://example.com"
    assert target.addresses == frozenset()
    assert resolver_called is False

    with pytest.raises(HTTPException):
        policy.canonicalize_syntax("https://user:secret@example.com/")
