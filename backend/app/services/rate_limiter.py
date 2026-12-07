"""Process-local pacing and concurrency limits for controlled outbound requests.

The limiter is deliberately independent of HTTP. ``SafeHttpClient`` calls it
after ``TargetPolicy`` validation and before selecting a pinned address, so a
throttled request never resolves an unvalidated URL, opens a socket, or reads a
response.

State is held in memory and is authoritative only for a single application
process. Running multiple Uvicorn workers, containers, or application instances
would give each process an independent budget and therefore requires a shared
limiter implementation. Distributed rate limiting is not supported here.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import contextmanager
import math
from threading import BoundedSemaphore, Lock
import time

from app.core.config import Settings, settings


_MAX_CONCURRENT_REQUESTS = 32
_GLOBAL_RETRY_AFTER_SECONDS = 1.0


class RateLimitExceededError(RuntimeError):
    """A request was rejected before any connection was attempted.

    The error carries only a retry hint and a bounded scope label. It never
    contains the submitted URL, path, query, headers, or any credential.
    """

    def __init__(self, message: str, *, retry_after_seconds: float, scope: str) -> None:
        super().__init__(message)
        self.retry_after_seconds = retry_after_seconds
        self.scope = scope


class TargetRateLimiter:
    """Enforce a strict per-origin request spacing with bounded state.

    Requests are spaced by ``1 / requests_per_second``. There is no burst
    allowance: a second request to the same origin is rejected until the
    interval has elapsed. The clock is monotonic and injectable for tests.
    """

    def __init__(
        self,
        app_settings: Settings = settings,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        rate = app_settings.requests_per_second
        if not isinstance(rate, (int, float)) or not math.isfinite(rate) or rate <= 0:
            raise ValueError("requests_per_second must be a finite positive number.")
        if app_settings.max_tracked_origins < 1:
            raise ValueError("max_tracked_origins must be at least 1.")

        self._interval = 1.0 / float(rate)
        self._max_tracked_origins = app_settings.max_tracked_origins
        self._clock = clock
        self._lock = Lock()
        self._next_allowed_at: OrderedDict[str, float] = OrderedDict()

    def acquire(self, origin: str) -> None:
        """Reserve the next request slot for a canonical origin.

        The check and reservation are one atomic operation. The lock is never
        held during DNS resolution, connection setup, or response I/O.
        """
        with self._lock:
            now = self._clock()
            next_allowed_at = self._next_allowed_at.get(origin)
            if next_allowed_at is not None:
                self._next_allowed_at.move_to_end(origin)
                if now < next_allowed_at:
                    raise RateLimitExceededError(
                        "Outbound request rate limit exceeded for this target.",
                        retry_after_seconds=next_allowed_at - now,
                        scope="target",
                    )
            else:
                self._make_room(now)

            self._next_allowed_at[origin] = now + self._interval
            self._next_allowed_at.move_to_end(origin)

    def _make_room(self, now: float) -> None:
        """Evict idle targets only; never reset a target that is still paced."""
        while len(self._next_allowed_at) >= self._max_tracked_origins:
            oldest_origin, oldest_next_allowed_at = next(iter(self._next_allowed_at.items()))
            if oldest_next_allowed_at > now:
                # Every tracked target is still inside its pacing window.
                # Evicting any of them would allow a request to bypass the limit.
                raise RateLimitExceededError(
                    "The outbound request limiter is tracking its maximum number of targets.",
                    retry_after_seconds=self._interval,
                    scope="capacity",
                )
            self._next_allowed_at.pop(oldest_origin)


class InFlightLimiter:
    """Bound the number of outbound requests executing at the same time."""

    def __init__(self, max_concurrent_requests: int) -> None:
        if (
            not isinstance(max_concurrent_requests, int)
            or max_concurrent_requests < 1
            or max_concurrent_requests > _MAX_CONCURRENT_REQUESTS
        ):
            raise ValueError(
                f"max_concurrent_requests must be an integer between 1 and {_MAX_CONCURRENT_REQUESTS}."
            )
        self._slots = BoundedSemaphore(max_concurrent_requests)

    def try_acquire(self) -> None:
        if not self._slots.acquire(blocking=False):
            raise RateLimitExceededError(
                "The outbound request concurrency limit is currently exhausted.",
                retry_after_seconds=_GLOBAL_RETRY_AFTER_SECONDS,
                scope="global",
            )

    def release(self) -> None:
        self._slots.release()


class OutboundRequestLimiter:
    """Combine per-origin pacing with a process-wide in-flight cap.

    A target-rejected request releases its global slot immediately and never
    performs I/O. A request that passes both checks consumes its origin slot
    even if the connection later fails; failed attempts are intentionally not
    refunded so retries remain paced.
    """

    def __init__(
        self,
        app_settings: Settings = settings,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._target_limiter = TargetRateLimiter(app_settings, clock=clock)
        self._in_flight_limiter = InFlightLimiter(app_settings.max_concurrent_requests)

    @contextmanager
    def limit(self, origin: str) -> Iterator[None]:
        self._in_flight_limiter.try_acquire()
        try:
            self._target_limiter.acquire(origin)
        except BaseException:
            self._in_flight_limiter.release()
            raise
        try:
            yield
        finally:
            self._in_flight_limiter.release()


# One limiter per process, shared by every SafeHttpClient that uses the global
# settings. Custom settings require explicit injection so a caller cannot
# silently create an independent budget.
shared_limiter = OutboundRequestLimiter(settings)
