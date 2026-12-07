"""Strict target validation for future, authorized-only outbound requests.

This module validates a target before a future HTTP client is allowed to make a
network connection. It does not perform HTTP requests or scanning itself.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
import ipaddress
import re
import socket
from urllib.parse import unquote, urlsplit, urlunsplit

from fastapi import HTTPException, status

from app.core.config import Settings, settings


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Iterable[str | IPAddress]]
_INVALID_PERCENT_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")


@dataclass(frozen=True)
class ValidatedTarget:
    """A canonical target and the DNS answers approved for a future request."""

    url: str
    origin: str
    scheme: str
    hostname: str
    port: int
    addresses: frozenset[IPAddress]


def _reject(detail: str, status_code: int = status.HTTP_400_BAD_REQUEST) -> None:
    raise HTTPException(status_code=status_code, detail=detail)


def _contains_control_character(value: str) -> bool:
    return any(ord(character) < 32 or ord(character) == 127 for character in value)


def _validate_url_characters(target_url: str) -> None:
    if not target_url or any(character.isspace() for character in target_url):
        _reject("Target URL must not contain whitespace.")
    if _contains_control_character(target_url) or _INVALID_PERCENT_ESCAPE.search(target_url):
        _reject("Target URL contains invalid control characters or percent encoding.")
    if _contains_control_character(unquote(target_url)):
        _reject("Target URL contains encoded control characters.")


def _canonical_hostname(hostname: str) -> tuple[str, bool]:
    """Return an ASCII hostname and whether it is an IP literal."""
    if "%" in hostname:
        _reject("Target hostname must not contain an IPv6 zone identifier.")

    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        hostname = hostname.rstrip(".")
        if not hostname:
            _reject("Target URL must include a hostname.")
        try:
            canonical = hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            _reject("Target hostname is invalid.")

        if len(canonical) > 253:
            _reject("Target hostname is too long.")
        labels = canonical.split(".")
        if any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not all(character.isascii() and (character.isalnum() or character == "-") for character in label)
            for label in labels
        ):
            _reject("Target hostname is invalid.")
        return canonical, False
    else:
        return address.compressed, True


def _is_prohibited_address(address: IPAddress) -> bool:
    """Reject every address not globally routable in normal mode."""
    mapped_ipv4 = getattr(address, "ipv4_mapped", None)
    if mapped_ipv4 is not None:
        return _is_prohibited_address(mapped_ipv4)
    return (
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
        or getattr(address, "is_site_local", False)
    )


def _system_resolver(hostname: str, port: int) -> set[IPAddress]:
    try:
        records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        _reject("Target hostname could not be resolved.")
        raise AssertionError("unreachable") from exc

    addresses = {ipaddress.ip_address(record[4][0]) for record in records}
    if not addresses:
        _reject("Target has no resolved addresses.")
    return addresses


class TargetPolicy:
    """Canonicalize and authorize a target before each future outbound request."""

    def __init__(self, app_settings: Settings = settings, resolver: Resolver | None = None) -> None:
        self._settings = app_settings
        self._resolver = resolver or _system_resolver

    def validate(self, target_url: str) -> ValidatedTarget:
        """Validate an initial target or a redirect destination.

        DNS answers are evaluated as a set: a result containing both public and
        prohibited addresses is rejected rather than selecting an address.
        """
        canonical = self._canonicalize(target_url)
        addresses = self._resolve(canonical.hostname, canonical.port)
        prohibited = {address for address in addresses if _is_prohibited_address(address)}

        if prohibited and len(prohibited) != len(addresses):
            _reject("Target DNS response mixes public and prohibited addresses.", status.HTTP_403_FORBIDDEN)
        if prohibited and not self._is_allowed_local_lab_origin(canonical.origin):
            _reject(
                "Private, loopback, link-local, reserved, multicast, and unspecified targets are blocked.",
                status.HTTP_403_FORBIDDEN,
            )

        return replace(canonical, addresses=frozenset(addresses))

    def validate_redirect_destination(self, redirect_url: str) -> ValidatedTarget:
        """Apply the same policy to every future redirect destination."""
        return self.validate(redirect_url)

    def canonicalize_syntax(self, target_url: str) -> ValidatedTarget:
        """Canonicalize a URL without DNS resolution or authorization.

        This is only for filtering already-discovered links against an approved
        origin. The returned target has no approved addresses and must never be
        connected to directly; every real request is revalidated by
        ``SafeHttpClient`` before a socket is created.
        """
        return self._canonicalize(target_url)

    def _canonicalize(self, target_url: str) -> ValidatedTarget:
        if not isinstance(target_url, str):
            _reject("Target URL must be a string.")
        _validate_url_characters(target_url)
        try:
            parsed = urlsplit(target_url)
        except ValueError:
            _reject("Target URL is malformed.")

        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"} or not parsed.netloc:
            _reject("Only absolute HTTP or HTTPS URLs are allowed.")
        if parsed.username is not None or parsed.password is not None:
            _reject("URLs with embedded credentials are not allowed.")
        if parsed.netloc.rsplit("@", maxsplit=1)[-1].endswith(":"):
            _reject("Target URL has an invalid port.")

        try:
            parsed_port = parsed.port
        except ValueError:
            _reject("Target URL has an invalid port.")
        if parsed_port is not None and not 1 <= parsed_port <= 65535:
            _reject("Target URL has an invalid port.")
        if not parsed.hostname:
            _reject("Target URL must include a hostname.")

        hostname, is_ip_literal = _canonical_hostname(parsed.hostname)
        port = parsed_port or (443 if scheme == "https" else 80)
        display_host = f"[{hostname}]" if is_ip_literal and ":" in hostname else hostname
        include_port = parsed_port is not None and parsed_port != (443 if scheme == "https" else 80)
        netloc = f"{display_host}:{port}" if include_port else display_host
        origin = f"{scheme}://{netloc}"
        path = parsed.path or "/"
        canonical_url = urlunsplit((scheme, netloc, path, parsed.query, ""))

        return ValidatedTarget(
            url=canonical_url,
            origin=origin,
            scheme=scheme,
            hostname=hostname,
            port=port,
            addresses=frozenset(),
        )

    def _resolve(self, hostname: str, port: int) -> set[IPAddress]:
        try:
            answers = {ipaddress.ip_address(str(answer)) for answer in self._resolver(hostname, port)}
        except (OSError, ValueError):
            _reject("Target hostname could not be resolved.")
        if not answers:
            _reject("Target has no resolved addresses.")
        return answers

    def _is_allowed_local_lab_origin(self, origin: str) -> bool:
        if not self._settings.local_lab_mode:
            return False
        return origin in self._canonical_lab_origins()

    def _canonical_lab_origins(self) -> frozenset[str]:
        origins: set[str] = set()
        for configured_target in self._settings.allowed_lab_targets:
            try:
                configured_parts = urlsplit(configured_target)
                if (
                    configured_parts.path not in {"", "/"}
                    or configured_parts.query
                    or configured_parts.fragment
                ):
                    continue
                target = self._canonicalize(configured_target)
            except (HTTPException, ValueError):
                continue
            if target.url == f"{target.origin}/":
                origins.add(target.origin)
        return frozenset(origins)


def validate_target_url(target_url: str, app_settings: Settings = settings) -> str:
    """Compatibility wrapper returning the canonical URL for a validated target."""
    return TargetPolicy(app_settings).validate(target_url).url


def validate_redirect_destination(redirect_url: str, app_settings: Settings = settings) -> str:
    """Compatibility wrapper for redirect validation."""
    return TargetPolicy(app_settings).validate_redirect_destination(redirect_url).url
