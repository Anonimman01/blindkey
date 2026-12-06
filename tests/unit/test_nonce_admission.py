"""PK-03/NEW-01: порядок допуска запроса и отличие «кэш полон» от повтора nonce.

Раньше nonce занимал слот кэша до проверки темпа: запросы, отклонённые лимитером (429),
всё равно расходовали ёмкость. И переполнение кэша отдавалось как `deny_replay`, который
считается аномалией клиента: автозаморозка замораживала невиновного.
"""
from test_pipeline import audit_text, call, make_env, make_req

from gatekeeper.server.anomaly import AnomalyMonitor
from gatekeeper.server.nonce_cache import NonceCache, NonceResult


def arm_anomalies(env, threshold: int = 1) -> list[str]:
    env.p.anomalies = AnomalyMonitor(threshold, 60)
    frozen: list[str] = []
    env.p.freeze_client = frozen.append
    return frozen


def test_rate_limited_requests_do_not_occupy_nonce_slots(tmp_path):
    env = make_env(tmp_path, burst=1)

    statuses = [call(env, make_req(env.fp))[0] for _ in range(5)]

    assert statuses == [200, 429, 429, 429, 429]
    assert len(env.p.nonces) == 1


def test_a_replay_is_still_denied_and_never_reaches_upstream(tmp_path):
    env = make_env(tmp_path)
    req = make_req(env.fp)

    assert call(env, req)[0] == 200
    status, _resp = call(env, req)

    assert status == 403
    assert len(env.up.calls) == 1
    assert "deny_replay" in audit_text(env)


def test_full_nonce_cache_does_not_freeze_an_innocent_client(tmp_path):
    """Переполнение кэша — не аномалия клиента: отказ 403, но заморозки нет."""
    env = make_env(tmp_path, burst=10)
    env.p.nonces = NonceCache(max_entries=3)
    frozen = arm_anomalies(env)

    statuses = [call(env, make_req(env.fp))[0] for _ in range(4)]

    assert statuses == [200, 200, 200, 403]
    assert frozen == []
    assert "nonce_cache_full" in audit_text(env)


def test_a_true_replay_is_still_counted_as_an_anomaly(tmp_path):
    env = make_env(tmp_path, burst=10)
    frozen = arm_anomalies(env)
    req = make_req(env.fp)

    assert call(env, req)[0] == 200
    assert call(env, req)[0] == 403

    assert frozen == ["alice"]


def test_cache_reports_full_separately_from_replay():
    cache = NonceCache(max_entries=1)
    assert cache.add("a", "1" * 16) is NonceResult.NEW
    assert cache.add("a", "1" * 16) is NonceResult.REPLAY
    assert cache.add("a", "2" * 16) is NonceResult.FULL
