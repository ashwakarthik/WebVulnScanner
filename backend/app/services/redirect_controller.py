"""Explicit, policy-validated redirect handling for SafeHttpClient responses."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urljoin

from fastapi import HTTPException

from app.core.config import Settings, settings
from app.core.security import TargetPolicy
from app.services.rate_limiter import RateLimitExceededError
from app.services.safe_http_client import SafeHttpClient, SafeHttpResponse


_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


@dataclass(frozen=True)
class RedirectHop:
    source_url: str
    source_connected_ip: str
    status_code: int
    location_header: str | None
    resolved_destination: str | None


@dataclass(frozen=True)
class RedirectResult:
    final_response: SafeHttpResponse
    hops: tuple[RedirectHop, ...]


class RedirectControllerError(RuntimeError):
    def __init__(self, message: str, hops: tuple[RedirectHop, ...]) -> None:
        super().__init__(message)
        self.hops = hops


class RedirectController:
    """Follow a bounded redirect chain without bypassing TargetPolicy or SafeHttpClient."""

    def __init__(
        self,
        target_policy: TargetPolicy,
        safe_http_client: SafeHttpClient,
        app_settings: Settings = settings,
        *,
        rate_limit_waiter: Callable[[float], None] | None = None,
    ) -> None:
        self._target_policy = target_policy
        self._safe_http_client = safe_http_client
        self._settings = app_settings
        # None preserves the fail-fast contract: callers see the limiter error
        # and decide whether to retry. An orchestrator may inject a bounded
        # waiter to retry a throttled hop after the limiter's retry hint.
        self._rate_limit_waiter = rate_limit_waiter

    def request(self, target_url: str, method: str = "GET") -> RedirectResult:
        """Fetch a target and explicitly follow authorized redirects only."""
        initial_target = self._target_policy.validate(target_url)
        authorized_origins = {initial_target.origin, *self._settings.allowed_redirect_origins}
        current_target = initial_target
        seen_urls = {initial_target.url}
        hops: list[RedirectHop] = []
        response = self._request_with_pacing(current_target.url, method)

        while response.status_code in _REDIRECT_STATUS_CODES:
            location = response.location
            if not location:
                raise RedirectControllerError("Redirect response did not include a Location header.", tuple(hops))
            resolved_url = urljoin(current_target.url, location)
            try:
                destination = self._target_policy.validate_redirect_destination(resolved_url)
            except HTTPException as exc:
                hops.append(self._hop(response, location, None))
                raise RedirectControllerError("Redirect destination was rejected by TargetPolicy.", tuple(hops)) from exc

            hop = self._hop(response, location, destination.url)
            if current_target.scheme == "https" and destination.scheme != "https":
                hops.append(hop)
                raise RedirectControllerError("HTTPS-to-HTTP redirects are not allowed.", tuple(hops))
            if destination.origin not in authorized_origins:
                hops.append(hop)
                raise RedirectControllerError("Redirect destination is outside the authorized origin scope.", tuple(hops))
            if destination.url in seen_urls:
                hops.append(hop)
                raise RedirectControllerError("Redirect loop detected.", tuple(hops))
            if len(hops) >= self._settings.max_redirects:
                hops.append(hop)
                raise RedirectControllerError("Redirect limit exceeded.", tuple(hops))

            hops.append(hop)
            seen_urls.add(destination.url)
            current_target = destination
            # SafeHttpClient revalidates immediately before its IP-pinned connection.
            response = self._request_with_pacing(current_target.url, method)

        return RedirectResult(final_response=response, hops=tuple(hops))

    def _request_with_pacing(self, target_url: str, method: str) -> SafeHttpResponse:
        """Retry one throttled request only when a bounded waiter was injected."""
        try:
            return self._safe_http_client.request(target_url, method)
        except RateLimitExceededError as exc:
            if self._rate_limit_waiter is None:
                raise
            self._rate_limit_waiter(exc.retry_after_seconds)
            return self._safe_http_client.request(target_url, method)

    @staticmethod
    def _hop(response: SafeHttpResponse, location: str, destination: str | None) -> RedirectHop:
        return RedirectHop(
            source_url=response.url,
            source_connected_ip=str(response.connected_ip),
            status_code=response.status_code,
            location_header=location,
            resolved_destination=destination,
        )
