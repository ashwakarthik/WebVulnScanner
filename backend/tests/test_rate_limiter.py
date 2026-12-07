from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import math
from threading import Barrier

import pytest

from app.core.config import Settings
from app.services.rate_limiter import (
    InFlightLimiter,
    OutboundRequestLimiter,
    RateLimitExceededError,
    TargetRateLimiter,
)


class FakeClock:
    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def limiter_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "requests_per_second": 2.0,
        "max_concurrent_requests": 4,
        "max_tracked_origins": 16,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


def test_first_request_is_allowed_and_the_next_is_paced() -> None:
    limiter = TargetRateLimiter(limiter_settings(requests_per_second=2.0), clock=FakeClock())

    limiter.acquire("http://lab.test:8080")

    with pytest.raises(RateLimitExceededError) as error:
        limiter.acquire("http://lab.test:8080")
    assert error.value.scope == "target"
    assert error.value.retry_after_seconds == pytest.approx(0.5)


def test_request_is_allowed_after_the_interval_elapses() -> None:
    clock = FakeClock()
    limiter = TargetRateLimiter(limiter_settings(requests_per_second=2.0), clock=clock)
    limiter.acquire("http://lab.test:8080")

    clock.advance(0.4)
    with pytest.raises(RateLimitExceededError):
        limiter.acquire("http://lab.test:8080")

    clock.advance(0.2)
    limiter.acquire("http://lab.test:8080")


def test_different_origins_have_independent_budgets() -> None:
    limiter = TargetRateLimiter(limiter_settings(requests_per_second=1.0), clock=FakeClock())

    limiter.acquire("http://a.test")
    limiter.acquire("http://b.test")

    with pytest.raises(RateLimitExceededError):
        limiter.acquire("http://a.test")


def test_same_host_on_different_ports_has_independent_budgets() -> None:
    limiter = TargetRateLimiter(limiter_settings(requests_per_second=1.0), clock=FakeClock())

    limiter.acquire("http://lab.test:8080")
    limiter.acquire("http://lab.test:8081")

    with pytest.raises(RateLimitExceededError):
        limiter.acquire("http://lab.test:8080")


def test_concurrent_requests_cannot_bypass_the_limit() -> None:
    limiter = TargetRateLimiter(limiter_settings(requests_per_second=1.0), clock=FakeClock())
    barrier = Barrier(50)

    def attempt(_: int) -> bool:
        barrier.wait()
        try:
            limiter.acquire("http://lab.test:8080")
        except RateLimitExceededError:
            return False
        return True

    with ThreadPoolExecutor(max_workers=50) as pool:
        results = list(pool.map(attempt, range(50)))

    assert sum(results) == 1


@pytest.mark.parametrize("rate", [0, -1, -0.5, math.nan, math.inf, -math.inf])
def test_invalid_request_rate_is_rejected(rate: float) -> None:
    with pytest.raises(ValueError, match="finite positive"):
        TargetRateLimiter(limiter_settings(requests_per_second=rate))


@pytest.mark.parametrize("tracked", [0, -1])
def test_invalid_tracked_origin_limit_is_rejected(tracked: int) -> None:
    with pytest.raises(ValueError, match="max_tracked_origins"):
        TargetRateLimiter(limiter_settings(max_tracked_origins=tracked))


@pytest.mark.parametrize("concurrent", [0, -1, 33])
def test_invalid_concurrency_limit_is_rejected(concurrent: int) -> None:
    with pytest.raises(ValueError, match="max_concurrent_requests"):
        InFlightLimiter(concurrent)


def test_active_entries_are_never_evicted_to_make_room() -> None:
    clock = FakeClock()
    limiter = TargetRateLimiter(
        limiter_settings(requests_per_second=1.0, max_tracked_origins=1),
        clock=clock,
    )
    limiter.acquire("http://a.test")

    with pytest.raises(RateLimitExceededError) as error:
        limiter.acquire("http://b.test")
    assert error.value.scope == "capacity"

    clock.advance(1.1)
    limiter.acquire("http://b.test")


def test_idle_entries_are_pruned_when_the_table_is_full() -> None:
    clock = FakeClock()
    limiter = TargetRateLimiter(
        limiter_settings(requests_per_second=1.0, max_tracked_origins=2),
        clock=clock,
    )
    limiter.acquire("http://a.test")
    limiter.acquire("http://b.test")

    clock.advance(1.1)
    limiter.acquire("http://c.test")

    assert list(limiter._next_allowed_at) == ["http://b.test", "http://c.test"]


def test_failed_request_does_not_refund_the_target_slot() -> None:
    limiter = OutboundRequestLimiter(
        limiter_settings(requests_per_second=1.0),
        clock=FakeClock(),
    )

    with pytest.raises(RuntimeError, match="connection failed"):
        with limiter.limit("http://lab.test:8080"):
            raise RuntimeError("connection failed")

    with pytest.raises(RateLimitExceededError) as error:
        with limiter.limit("http://lab.test:8080"):
            pass
    assert error.value.scope == "target"


def test_target_rejection_releases_the_global_slot() -> None:
    limiter = OutboundRequestLimiter(
        limiter_settings(requests_per_second=1.0, max_concurrent_requests=2),
        clock=FakeClock(),
    )

    with limiter.limit("http://a.test"):
        with pytest.raises(RateLimitExceededError) as error:
            with limiter.limit("http://a.test"):
                pass
        assert error.value.scope == "target"
        with limiter.limit("http://b.test"):
            pass


def test_global_concurrency_limit_rejects_and_recovers() -> None:
    limiter = OutboundRequestLimiter(
        limiter_settings(requests_per_second=1.0, max_concurrent_requests=1),
        clock=FakeClock(),
    )

    with limiter.limit("http://a.test"):
        with pytest.raises(RateLimitExceededError) as error:
            with limiter.limit("http://b.test"):
                pass
    assert error.value.scope == "global"
    assert error.value.retry_after_seconds == 1.0

    with limiter.limit("http://b.test"):
        pass


def test_global_slot_is_released_when_the_request_raises() -> None:
    clock = FakeClock()
    limiter = OutboundRequestLimiter(
        limiter_settings(requests_per_second=1.0, max_concurrent_requests=1),
        clock=clock,
    )

    with pytest.raises(RuntimeError, match="boom"):
        with limiter.limit("http://a.test"):
            raise RuntimeError("boom")

    clock.advance(1.1)
    with limiter.limit("http://a.test"):
        pass


def test_limit_errors_do_not_include_the_target_origin() -> None:
    limiter = TargetRateLimiter(limiter_settings(requests_per_second=1.0), clock=FakeClock())
    origin = "https://secret.example.test:8443"
    limiter.acquire(origin)

    with pytest.raises(RateLimitExceededError) as error:
        limiter.acquire(origin)

    assert origin not in str(error.value)
    assert "secret.example" not in str(error.value)
