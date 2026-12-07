"""Ограничители и Pipeline не должны зависеть от реальных даты и времени.

Часы передаются в RateLimiter, DailyBudget, NonceCache, IdentityStore и Pipeline явно.
Прогон на крайних значениях (эпоха, граница 32-битного time_t, 2100 год) ловит случайное
использование `time.time()`/`time.monotonic()` внутри проверок.
"""
from __future__ import annotations

import pytest
from test_pipeline import call, make_env, make_req

from gatekeeper.server.limits import DailyBudget, RateLimiter

EXTREME_NOW = (0, 2**31, 4_102_444_800)


class Clock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now

    def advance(self, seconds: int) -> None:
        self.now += seconds


@pytest.mark.parametrize("now", EXTREME_NOW)
def test_pipeline_rate_limit_and_budget_at_extreme_clock(tmp_path, now):
    env = make_env(tmp_path, burst=1, budget=2, now=now)
    statuses = [call(env, make_req(env.fp, ts=now))[0] for _ in range(3)]
    assert statuses == [200, 429, 429]
    assert env.p.budget.used("alice") == 1


@pytest.mark.parametrize("now", EXTREME_NOW)
def test_daily_budget_rollover_uses_the_injected_clock(now):
    clock = Clock(now)
    budget = DailyBudget(1, clock=clock)
    assert budget.try_spend("alice")
    assert not budget.try_spend("alice")
    clock.advance(86400)
    assert budget.try_spend("alice")


def test_limiters_never_touch_the_real_clock(monkeypatch):
    """С внедрёнными часами лимитеры не должны звать time.time()/time.monotonic()."""
    import time as time_module

    def forbidden(*_args, **_kwargs):
        raise AssertionError("a limiter read the real clock")

    monkeypatch.setattr(time_module, "time", forbidden)
    monkeypatch.setattr(time_module, "monotonic", forbidden)
    clock = Clock(1_700_000_000)
    assert DailyBudget(1, clock=clock).try_spend("alice")
    limiter = RateLimiter(1.0, 1, clock=lambda: 0.0)
    assert limiter.allow("alice") and not limiter.allow("alice")


def test_rate_limiter_refill_uses_the_injected_clock():
    clock = Clock(1_000_000)
    limiter = RateLimiter(1.0, 1, clock=clock)
    assert limiter.allow("client")
    assert not limiter.allow("client")
    clock.advance(1)
    assert limiter.allow("client")
