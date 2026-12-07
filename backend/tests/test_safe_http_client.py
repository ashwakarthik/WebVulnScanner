from __future__ import annotations

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
from pathlib import Path
import socket
import ssl
from threading import Thread
import time

import pytest
from fastapi import HTTPException

from app.core.config import Settings
from app.core.security import TargetPolicy
from app.services.safe_http_client import (
    ResponseBodyTooLargeError,
    ResponseHeadersTooLargeError,
    SafeHttpClient,
    SafeHttpConnectionError,
    SafeHttpReadTimeout,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
)


FIXTURES_DIR = Path(__file__).parent / "fixtures"
LOOPBACK = ipaddress.ip_address("127.0.0.1")


class _LocalHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.server.paths.append(self.path)  # type: ignore[attr-defined]
        self.server.host_headers.append(self.headers["Host"])  # type: ignore[attr-defined]
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://redirect.invalid/next")
            self.end_headers()
            return
        if self.path == "/large":
            self.send_response(200)
            self.send_header("Content-Length", "5")
            self.end_headers()
            self.wfile.write(b"large")
            return
        if self.path == "/chunked-large":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"large")
            return
        if self.path == "/large-headers":
            self.send_response(200)
            self.send_header("X-Test-Header", "x" * 256)
            self.end_headers()
            return
        if self.path == "/slow":
            time.sleep(0.15)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, _: str, *args: object) -> None:
        return


@contextmanager
def local_server(*, tls: bool = False):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LocalHandler)
    server.paths = []
    server.host_headers = []
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(FIXTURES_DIR / "lab_test_cert.pem", FIXTURES_DIR / "lab_test_key.pem")
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def local_client(
    server: ThreadingHTTPServer,
    *,
    tls: bool = False,
    max_response_bytes: int = 1_000_000,
    max_response_header_bytes: int = 32_768,
    read_timeout_seconds: float = 0.5,
) -> SafeHttpClient:
    scheme = "https" if tls else "http"
    origin = f"{scheme}://lab.test:{server.server_port}"
    app_settings = Settings(
        local_lab_mode=True,
        allowed_lab_targets=(origin,),
        connect_timeout_seconds=0.5,
        read_timeout_seconds=read_timeout_seconds,
        max_response_header_bytes=max_response_header_bytes,
        max_response_bytes=max_response_bytes,
    )
    policy = TargetPolicy(app_settings, resolver=lambda _host, _port: {LOOPBACK})
    context = None
    if tls:
        context = ssl.create_default_context(cafile=FIXTURES_DIR / "lab_test_cert.pem")
    return SafeHttpClient(policy, app_settings, ssl_context=context)


def test_valid_http_connection_is_ip_pinned_and_preserves_host_header() -> None:
    with local_server() as server:
        client = local_client(server)
        response = client.request(f"http://lab.test:{server.server_port}/status")

    assert response.status_code == 200
    assert response.body == b"ok"
    assert response.connected_ip == LOOPBACK
    assert server.host_headers == [f"lab.test:{server.server_port}"]


def test_valid_https_connection_keeps_hostname_verification_enabled() -> None:
    with local_server(tls=True) as server:
        client = local_client(server, tls=True)
        response = client.request(f"https://lab.test:{server.server_port}/secure")

    assert client._ssl_context.check_hostname is True
    assert client._ssl_context.verify_mode == ssl.CERT_REQUIRED
    assert response.status_code == 200
    assert response.connected_ip == LOOPBACK


def test_pinned_connection_uses_validated_ip_not_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[tuple[str, int], float]] = []

    class SocketStub:
        def settimeout(self, _: float) -> None:
            return

        def close(self) -> None:
            return

    def capture_connection(address: tuple[str, int], timeout: float) -> SocketStub:
        calls.append((address, timeout))
        return SocketStub()

    monkeypatch.setattr(socket, "create_connection", capture_connection)
    app_settings = Settings(local_lab_mode=True, allowed_lab_targets=("http://lab.test:8080",))
    policy = TargetPolicy(app_settings, resolver=lambda _host, _port: {LOOPBACK})
    target = policy.validate("http://lab.test:8080")

    connection = _PinnedHTTPConnection(target, LOOPBACK, timeout=0.25)
    connection.connect()

    assert calls == [(("127.0.0.1", 8080), 0.25)]


class _EmptyResponse:
    status = 200
    reason = "OK"

    def getheaders(self) -> list[tuple[str, str]]:
        return []

    def getheader(self, _: str) -> None:
        return None

    def read(self, _: int) -> bytes:
        return b""


class _CapturingConnection:
    sock = None

    def connect(self) -> None:
        return

    def request(self, *_args: object, **_kwargs: object) -> None:
        return

    def getresponse(self) -> _EmptyResponse:
        return _EmptyResponse()

    def close(self) -> None:
        return


def test_dns_rebinding_cannot_replace_the_validated_connection_address() -> None:
    resolver_calls: list[tuple[str, int]] = []
    connection_addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    responses = iter([{LOOPBACK}, {ipaddress.ip_address("169.254.1.1")}])

    def resolver(hostname: str, port: int):
        resolver_calls.append((hostname, port))
        return next(responses)

    def connection_factory(_target: object, address: ipaddress.IPv4Address | ipaddress.IPv6Address):
        connection_addresses.append(address)
        return _CapturingConnection()

    app_settings = Settings(local_lab_mode=True, allowed_lab_targets=("http://lab.test:8080",))
    client = SafeHttpClient._for_testing(
        TargetPolicy(app_settings, resolver=resolver), app_settings, connection_factory
    )

    response = client.request("http://lab.test:8080")

    assert response.status_code == 200
    assert resolver_calls == [("lab.test", 8080)]
    assert connection_addresses == [LOOPBACK]


def test_no_network_connection_occurs_after_policy_rejection() -> None:
    connection_attempted = False

    def connection_factory(*_args: object):
        nonlocal connection_attempted
        connection_attempted = True
        raise AssertionError("Connection factory should not be called")

    normal_settings = Settings()
    policy = TargetPolicy(normal_settings, resolver=lambda _host, _port: {LOOPBACK})
    client = SafeHttpClient._for_testing(policy, normal_settings, connection_factory)

    with pytest.raises(HTTPException) as error:
        client.request("http://blocked.test")

    assert error.value.status_code == 403
    assert connection_attempted is False


class _SocketStub:
    def settimeout(self, _: float) -> None:
        return


class _ConnectionTimeoutStub:
    sock = None

    def connect(self) -> None:
        raise socket.timeout()

    def close(self) -> None:
        return


class _ReadTimeoutStub:
    sock = _SocketStub()

    def connect(self) -> None:
        return

    def request(self, *_args: object, **_kwargs: object) -> None:
        return

    def getresponse(self) -> None:
        raise socket.timeout()

    def close(self) -> None:
        return


def _local_lab_client_with_factory(factory: object) -> SafeHttpClient:
    app_settings = Settings(local_lab_mode=True, allowed_lab_targets=("http://lab.test:8080",))
    policy = TargetPolicy(app_settings, resolver=lambda _host, _port: {LOOPBACK})
    return SafeHttpClient._for_testing(policy, app_settings, factory)  # type: ignore[arg-type]


def test_connection_timeout_is_controlled() -> None:
    client = _local_lab_client_with_factory(lambda *_args: _ConnectionTimeoutStub())

    with pytest.raises(SafeHttpConnectionError, match="timed out"):
        client.request("http://lab.test:8080")


def test_read_timeout_is_controlled() -> None:
    client = _local_lab_client_with_factory(lambda *_args: _ReadTimeoutStub())

    with pytest.raises(SafeHttpReadTimeout):
        client.request("http://lab.test:8080")


def test_oversized_response_is_rejected_while_streaming() -> None:
    with local_server() as server:
        client = local_client(server, max_response_bytes=3)

        with pytest.raises(ResponseBodyTooLargeError):
            client.request(f"http://lab.test:{server.server_port}/chunked-large")


def test_redirect_response_is_returned_without_following() -> None:
    with local_server() as server:
        client = local_client(server)
        response = client.request(f"http://lab.test:{server.server_port}/redirect")

    assert response.status_code == 302
    assert response.location == "https://redirect.invalid/next"
    assert server.paths == ["/redirect"]


def test_local_lab_requires_exact_allowlisted_origin_before_connection() -> None:
    app_settings = Settings(local_lab_mode=True, allowed_lab_targets=("http://lab.test:8080",))
    policy = TargetPolicy(app_settings, resolver=lambda _host, _port: {LOOPBACK})
    client = SafeHttpClient._for_testing(policy, app_settings, lambda *_args: _ReadTimeoutStub())

    with pytest.raises(HTTPException) as error:
        client.request("http://lab.test:8081")

    assert error.value.status_code == 403


def test_pinned_https_connection_uses_validated_ip_and_sni(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int]] = []
    sni: list[str] = []

    class RawSocket:
        pass

    class TlsContext:
        check_hostname = True

        def wrap_socket(self, _raw: RawSocket, *, server_hostname: str) -> RawSocket:
            sni.append(server_hostname)
            return RawSocket()

    def connect(address: tuple[str, int], _timeout: float) -> RawSocket:
        calls.append(address)
        return RawSocket()

    monkeypatch.setattr(socket, "create_connection", connect)
    settings = Settings(local_lab_mode=True, allowed_lab_targets=("https://lab.test:8443",))
    target = TargetPolicy(settings, resolver=lambda _host, _port: {LOOPBACK}).validate("https://lab.test:8443")
    _PinnedHTTPSConnection(target, LOOPBACK, 0.25, TlsContext()).connect()

    assert calls == [("127.0.0.1", 8443)]
    assert sni == ["lab.test"]


def test_delayed_local_response_honors_read_timeout() -> None:
    with local_server() as server:
        with pytest.raises(SafeHttpReadTimeout):
            local_client(server, read_timeout_seconds=0.05).request(f"http://lab.test:{server.server_port}/slow")


def test_oversized_response_headers_are_rejected() -> None:
    with local_server() as server:
        with pytest.raises(ResponseHeadersTooLargeError):
            local_client(server, max_response_header_bytes=64).request(f"http://lab.test:{server.server_port}/large-headers")


def test_certificate_hostname_mismatch_is_rejected() -> None:
    with local_server(tls=True) as server:
        origin = f"https://wrong.test:{server.server_port}"
        settings = Settings(local_lab_mode=True, allowed_lab_targets=(origin,))
        policy = TargetPolicy(settings, resolver=lambda _host, _port: {LOOPBACK})
        context = ssl.create_default_context(cafile=FIXTURES_DIR / "lab_test_cert.pem")
        with pytest.raises(SafeHttpConnectionError):
            SafeHttpClient(policy, settings, ssl_context=context).request(f"{origin}/")


def test_unsafe_tls_context_is_rejected() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    settings = Settings(local_lab_mode=True, allowed_lab_targets=("https://lab.test:8443",))
    policy = TargetPolicy(settings, resolver=lambda _host, _port: {LOOPBACK})

    with pytest.raises(ValueError, match="certificate and hostname"):
        SafeHttpClient(policy, settings, ssl_context=context)
