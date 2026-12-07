"""A narrow, IP-pinned HTTP client for future authorized assessments.

The client deliberately supports only safe read methods. Every request is
validated through ``TargetPolicy``, paced by a process-local limiter, and then
connected through one fresh socket to a validated DNS address.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import http.client
import socket
import ssl
from urllib.parse import urlsplit

from app.core.config import Settings, settings
from app.core.security import IPAddress, TargetPolicy, ValidatedTarget
from app.services.rate_limiter import OutboundRequestLimiter, shared_limiter


class SafeHttpClientError(RuntimeError):
    """Base error for controlled outbound requests."""


class SafeHttpConnectionError(SafeHttpClientError):
    """The approved address could not be connected within the configured limit."""


class SafeHttpReadTimeout(SafeHttpClientError):
    """The response could not be read within the configured limit."""


class ResponseBodyTooLargeError(SafeHttpClientError):
    """The response body exceeded the configured maximum size."""


class ResponseHeadersTooLargeError(SafeHttpClientError):
    """The response headers exceeded the configured maximum size."""


@dataclass(frozen=True)
class SafeHttpResponse:
    """Controlled metadata and a bounded response body from one request."""

    url: str
    origin: str
    connected_ip: IPAddress
    status_code: int
    reason: str
    headers: tuple[tuple[str, str], ...]
    body: bytes

    @property
    def location(self) -> str | None:
        """Return a redirect location without following it."""
        for name, value in self.headers:
            if name.lower() == "location":
                return value
        return None


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connect an HTTP request to a prevalidated address, never a hostname."""

    def __init__(self, target: ValidatedTarget, address: IPAddress, timeout: float) -> None:
        super().__init__(target.hostname, target.port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((str(self._address), self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to a prevalidated address while retaining hostname TLS checks."""

    def __init__(
        self,
        target: ValidatedTarget,
        address: IPAddress,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(target.hostname, target.port, timeout=timeout, context=context)
        self._address = address

    def connect(self) -> None:
        raw_socket = socket.create_connection((str(self._address), self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


ConnectionFactory = Callable[[ValidatedTarget, IPAddress], http.client.HTTPConnection]


class SafeHttpClient:
    """Make a single bounded GET or HEAD request to a TargetPolicy-approved IP."""

    _ALLOWED_METHODS = frozenset({"GET", "HEAD"})
    _READ_CHUNK_SIZE = 64 * 1024

    def __init__(
        self,
        target_policy: TargetPolicy,
        app_settings: Settings = settings,
        ssl_context: ssl.SSLContext | None = None,
        *,
        rate_limiter: OutboundRequestLimiter | None = None,
    ) -> None:
        self._target_policy = target_policy
        self._settings = app_settings
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._connection_factory: ConnectionFactory | None = None
        self._validate_limits()
        self._validate_tls_context()
        if rate_limiter is None:
            if app_settings is not settings:
                raise ValueError(
                    "SafeHttpClient requires an injected rate limiter when custom settings are used."
                )
            rate_limiter = shared_limiter
        self._rate_limiter = rate_limiter

    @classmethod
    def _for_testing(
        cls,
        target_policy: TargetPolicy,
        app_settings: Settings,
        connection_factory: ConnectionFactory,
        ssl_context: ssl.SSLContext | None = None,
        *,
        rate_limiter: OutboundRequestLimiter | None = None,
    ) -> "SafeHttpClient":
        """Create a client with a connection seam for isolated tests only."""
        client = cls(target_policy, app_settings, ssl_context, rate_limiter=rate_limiter)
        client._connection_factory = connection_factory
        return client

    def request(self, target_url: str, method: str = "GET") -> SafeHttpResponse:
        """Validate and fetch one response without automatic redirect following."""
        normalized_method = method.upper()
        if normalized_method not in self._ALLOWED_METHODS:
            raise SafeHttpClientError("SafeHttpClient permits only GET and HEAD requests.")

        # This validation happens immediately before selecting the IP-pinned socket.
        target = self._target_policy.validate(target_url)

        # The limiter runs after policy validation and before address selection
        # or socket creation. A throttled request performs no connection I/O,
        # and every redirect hop consumes its own request slot.
        with self._rate_limiter.limit(target.origin):
            address = self._select_address(target.addresses)
            connection = self._new_connection(target, address)
            try:
                try:
                    connection.connect()
                except socket.timeout as exc:
                    raise SafeHttpConnectionError(
                        "Connection to the approved target address timed out."
                    ) from exc
                except (OSError, http.client.HTTPException) as exc:
                    raise SafeHttpConnectionError(
                        "Could not connect to the approved target address."
                    ) from exc

                try:
                    if connection.sock is not None:
                        connection.sock.settimeout(self._settings.read_timeout_seconds)
                    connection.request(
                        normalized_method,
                        self._request_target(target),
                        headers={"Host": self._host_header(target)},
                    )
                    response = connection.getresponse()
                    headers = tuple(response.getheaders())
                    self._validate_response_headers(headers)
                    body = b"" if normalized_method == "HEAD" else self._read_bounded_body(response)
                    return SafeHttpResponse(
                        url=target.url,
                        origin=target.origin,
                        connected_ip=address,
                        status_code=response.status,
                        reason=response.reason,
                        headers=headers,
                        body=body,
                    )
                except socket.timeout as exc:
                    raise SafeHttpReadTimeout(
                        "Response timed out while reading from the approved target."
                    ) from exc
                except (OSError, http.client.HTTPException) as exc:
                    raise SafeHttpConnectionError(
                        "Could not connect to the approved target address."
                    ) from exc
            finally:
                connection.close()

    def _new_connection(self, target: ValidatedTarget, address: IPAddress) -> http.client.HTTPConnection:
        if self._connection_factory is not None:
            return self._connection_factory(target, address)
        if target.scheme == "https":
            return _PinnedHTTPSConnection(target, address, self._settings.connect_timeout_seconds, self._ssl_context)
        return _PinnedHTTPConnection(target, address, self._settings.connect_timeout_seconds)

    def _read_bounded_body(self, response: http.client.HTTPResponse) -> bytes:
        content_length = response.getheader("Content-Length")
        if content_length is not None:
            try:
                if int(content_length) > self._settings.max_response_bytes:
                    raise ResponseBodyTooLargeError("Response exceeds the configured maximum size.")
            except ValueError:
                pass

        chunks: list[bytes] = []
        bytes_read = 0
        while True:
            chunk = response.read(min(self._READ_CHUNK_SIZE, self._settings.max_response_bytes - bytes_read + 1))
            if not chunk:
                return b"".join(chunks)
            bytes_read += len(chunk)
            if bytes_read > self._settings.max_response_bytes:
                raise ResponseBodyTooLargeError("Response exceeds the configured maximum size.")
            chunks.append(chunk)

    def _validate_response_headers(self, headers: tuple[tuple[str, str], ...]) -> None:
        header_bytes = sum(
            len(name.encode("iso-8859-1", errors="replace"))
            + len(value.encode("iso-8859-1", errors="replace"))
            + 4
            for name, value in headers
        )
        if header_bytes > self._settings.max_response_header_bytes:
            raise ResponseHeadersTooLargeError("Response headers exceed the configured maximum size.")

    @staticmethod
    def _select_address(addresses: frozenset[IPAddress]) -> IPAddress:
        """Use one approved address only; never fan out across DNS answers."""
        return min(addresses, key=lambda address: (address.version, int(address)))

    @staticmethod
    def _request_target(target: ValidatedTarget) -> str:
        parsed = urlsplit(target.url)
        return f"{parsed.path or '/'}{f'?{parsed.query}' if parsed.query else ''}"

    @staticmethod
    def _host_header(target: ValidatedTarget) -> str:
        host = f"[{target.hostname}]" if ":" in target.hostname else target.hostname
        default_port = 443 if target.scheme == "https" else 80
        return f"{host}:{target.port}" if target.port != default_port else host

    def _validate_limits(self) -> None:
        if self._settings.connect_timeout_seconds <= 0 or self._settings.read_timeout_seconds <= 0:
            raise ValueError("SafeHttpClient timeouts must be positive.")
        if self._settings.max_response_bytes <= 0:
            raise ValueError("SafeHttpClient response size limit must be positive.")
        if self._settings.max_response_header_bytes <= 0:
            raise ValueError("SafeHttpClient response header size limit must be positive.")

    def _validate_tls_context(self) -> None:
        if self._ssl_context.check_hostname is not True or self._ssl_context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("SafeHttpClient requires TLS certificate and hostname verification.")
