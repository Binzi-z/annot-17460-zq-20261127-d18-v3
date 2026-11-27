# -*- coding: utf-8 -*-
"""
test_auth_core.py —— 核心安全性质的可重复单元测试（标准库 unittest）。

覆盖：
1. 虚拟时钟毫秒边界（陈旧上限、撤销边界）
2. 缓存项绑定（iss/sub/sid/aal/设备指纹）
3. 全账号 / 单会话撤销语义与并发幂等
4. 低代结果两条路径均不可复活
5. 快照版本单调与一次撤销的精确失效键集合
"""
import threading
import unittest

from auth_core import (
    Authority, CacheEntry, DecisionCache, InlineAuthorityConnector,
    LocalService, Outcome, Reason, StateReviewer, VirtualClock,
    device_fingerprint, make_cache_key,
)

ISS = "issuer-training"
POSTURE = {"device": "laptop-01", "os_build": "26300", "tpm": "ok"}
POSTURE2 = {"device": "laptop-01", "os_build": "26300", "tpm": "rotated"}
MAX_STALE = 1000
TTL = 10_000


def build_world(max_stale: int = MAX_STALE):
    clock = VirtualClock(0)
    authority = Authority(clock)
    service = LocalService(
        name="svc", cache=DecisionCache("svc"),
        reviewer=StateReviewer(max_stale),
        connector=InlineAuthorityConnector(authority), ttl_ms=TTL)
    return clock, authority, service


class VirtualClockTests(unittest.TestCase):
    def test_clock_advances_and_refuses_backwards(self):
        clock = VirtualClock(10)
        self.assertEqual(clock.now_ms(), 10)
        clock.advance(5)
        self.assertEqual(clock.now_ms(), 15)
        with self.assertRaises(ValueError):
            clock.advance(-1)


class StalenessBoundaryTests(unittest.TestCase):
    def test_boundary_inclusive_then_fail_closed_one_ms_later(self):
        clock, authority, svc = build_world()
        authority.register_subject(ISS, "u", POSTURE)
        authority.checkout_session(ISS, "u", "s")
        svc.apply_snapshot(authority.snapshot(), 0)
        first = svc.authenticate(0, ISS, "u", "s", "aal2", POSTURE)
        self.assertIs(first.outcome, Outcome.REVALIDATE)

        at_boundary = svc.authenticate(MAX_STALE, ISS, "u", "s",
                                       "aal2", POSTURE)
        self.assertIs(at_boundary.outcome, Outcome.HIT)

        one_over = svc.authenticate(MAX_STALE + 1, ISS, "u", "s",
                                    "aal2", POSTURE)
        self.assertIs(one_over.outcome, Outcome.REJECT)
        self.assertIs(one_over.reason, Reason.STALE_STATE)
        # 陈旧只封锁使用，不静默删除缓存项
        self.assertEqual(len(svc.cache), 1)

    def test_stale_rejects_even_when_authority_offline(self):
        clock, authority, svc = build_world()
        authority.register_subject(ISS, "u", POSTURE)
        authority.checkout_session(ISS, "u", "s")
        svc.apply_snapshot(authority.snapshot(), 0)
        svc.authenticate(0, ISS, "u", "s", "aal2", POSTURE)
        svc.connector.offline = True
        d = svc.authenticate(MAX_STALE + 1, ISS, "u", "s", "aal2", POSTURE)
        # 陈旧红线优先，不允许借道权威方
        self.assertEqual(d.reason, Reason.STALE_STATE)

    def test_reapply_same_version_refreshes_staleness_window(self):
        clock, authority, svc = build_world()
        authority.register_subject(ISS, "u", POSTURE)
        authority.checkout_session(ISS, "u", "s")
        svc.apply_snapshot(authority.snapshot(), 0)
        svc.authenticate(0, ISS, "u", "s", "aal2", POSTURE)
        accepted, _ = svc.apply_snapshot(authority.snapshot(), 2000)
        self.assertTrue(accepted)
        d = svc.authenticate(2000, ISS, "u", "s", "aal2", POSTURE)
        self.assertIs(d.outcome, Outcome.HIT)


class BindingTests(unittest.TestCase):
    def test_cache_key_covers_iss_sub_sid_aal(self):
        self.assertNotEqual(
            make_cache_key(ISS, "u", "s", "aal1"),
            make_cache_key(ISS, "u", "s", "aal2"))
        self.assertNotEqual(
            make_cache_key(ISS, "u", "s", "aal2"),
            make_cache_key("other", "u", "s", "aal2"))

    def test_unknown_binding_never_reuses_cached_entry(self):
        clock, authority, svc = build_world()
        authority.register_subject(ISS, "u", POSTURE)
        authority.checkout_session(ISS, "u", "s")
        svc.apply_snapshot(authority.snapshot(), 0)
        svc.authenticate(0, ISS, "u", "s", "aal2", POSTURE)
        d = svc.authenticate(10, ISS, "u", "s", "aal1", POSTURE)
        # 不同强度是不同键：缓存未命中，由权威方独立签发
        self.assertIs(d.outcome, Outcome.REVALIDATE)
        self.assertEqual(d.source, "authority:issue")
        self.assertEqual(len(svc.cache), 2)

    def test_tampered_entry_rejected_by_readonly_review(self):
        clock, authority, svc = build_world()
        authority.register_subject(ISS, "u", POSTURE)
        authority.checkout_session(ISS, "u", "s")
        svc.apply_snapshot(authority.snapshot(), 0)
        svc.authenticate(0, ISS, "u", "s", "aal2", POSTURE)
        good = svc.cache.entries()[0]
        tampered = CacheEntry(
            iss="issuer-rogue", sub=good.sub, sid=good.sid, aal=good.aal,
            device_fp=good.device_fp, account_epoch=good.account_epoch,
            session_epoch=good.session_epoch, issued_at_ms=good.issued_at_ms,
            expires_at_ms=good.expires_at_ms)
        ok, why, _ = svc.reviewer.review(tampered, 10,
                                         request_binding=good.key())
        self.assertFalse(ok)
        self.assertIs(why, Reason.BINDING_MISMATCH)

    def test_device_posture_change_rejects_and_evicts(self):
        clock, authority, svc = build_world()
        authority.register_subject(ISS, "u", POSTURE)
        authority.checkout_session(ISS, "u", "s")
        svc.apply_snapshot(authority.snapshot(), 0)
        svc.authenticate(0, ISS, "u", "s", "aal2", POSTURE)
        authority.update_device(ISS, "u", POSTURE2)
        svc.apply_snapshot(authority.snapshot(), 100)
        d = svc.authenticate(120, ISS, "u", "s", "aal2", POSTURE)
        self.assertIs(d.reason, Reason.DEVICE_MISMATCH)
        self.assertEqual(len(svc.cache), 0)
        self.assertNotEqual(device_fingerprint(POSTURE),
                            device_fingerprint(POSTURE2))


class RevocationTests(unittest.TestCase):
    def _seed(self, authority, sub, sid):
        authority.register_subject(ISS, sub, POSTURE)
        authority.checkout_session(ISS, sub, sid)

    def test_revoke_boundary_last_ms_hit_next_ms_reject(self):
        clock, authority, svc = build_world()
        self._seed(authority, "u", "s")
        svc.apply_snapshot(authority.snapshot(), 5000)
        svc.authenticate(5000, ISS, "u", "s", "aal2", POSTURE)

        self.assertIs(
            svc.authenticate(5499, ISS, "u", "s", "aal2", POSTURE).outcome,
            Outcome.HIT)
        authority.revoke_account("E1", ISS, "u")
        svc.apply_snapshot(authority.snapshot(), 5500)
        d = svc.authenticate(5500, ISS, "u", "s", "aal2", POSTURE)
        self.assertIs(d.outcome, Outcome.REJECT)
        self.assertIs(d.reason, Reason.LOW_GENERATION)

    def test_account_revoke_kills_all_sessions_and_blocks_reissue(self):
        clock, authority, svc = build_world()
        self._seed(authority, "u", "s1")
        authority.checkout_session(ISS, "u", "s2")
        svc.apply_snapshot(authority.snapshot(), 0)
        svc.authenticate(0, ISS, "u", "s1", "aal2", POSTURE)
        svc.authenticate(0, ISS, "u", "s2", "aal2", POSTURE)

        authority.revoke_account("E1", ISS, "u")
        svc.apply_snapshot(authority.snapshot(), 10)
        for sid in ("s1", "s2"):
            d = svc.authenticate(10, ISS, "u", sid, "aal2", POSTURE)
            self.assertIs(d.outcome, Outcome.REJECT)
            self.assertIs(d.reason, Reason.LOW_GENERATION)
        self.assertEqual(len(svc.cache), 0)

        # 旧会话身份在权威方也无法重新签发
        d = svc.authenticate(11, ISS, "u", "s1", "aal2", POSTURE)
        self.assertIs(d.outcome, Outcome.REJECT)
        self.assertIn(d.reason,
                      (Reason.SESSION_REVOKED, Reason.LOW_GENERATION))

        # 重新签出的新会话是新身份，可以签发；旧缓存项仍不能复活
        authority.checkout_session(ISS, "u", "s3")
        svc.apply_snapshot(authority.snapshot(), 20)
        d = svc.authenticate(20, ISS, "u", "s3", "aal2", POSTURE)
        self.assertIs(d.outcome, Outcome.REVALIDATE)

    def test_per_session_revoke_leaves_account_epoch_untouched(self):
        clock, authority, svc = build_world()
        self._seed(authority, "u", "s1")
        authority.checkout_session(ISS, "u", "s2")
        svc.apply_snapshot(authority.snapshot(), 0)
        svc.authenticate(0, ISS, "u", "s1", "aal2", POSTURE)
        svc.authenticate(0, ISS, "u", "s2", "aal2", POSTURE)

        authority.revoke_session("E1", ISS, "u", "s1")
        svc.apply_snapshot(authority.snapshot(), 10)
        d1 = svc.authenticate(10, ISS, "u", "s1", "aal2", POSTURE)
        d2 = svc.authenticate(10, ISS, "u", "s2", "aal2", POSTURE)
        self.assertIs(d1.reason, Reason.SESSION_REVOKED)
        self.assertIs(d2.outcome, Outcome.HIT)
        self.assertEqual(authority.account_epoch[(ISS, "u")], 1)

    def test_concurrent_revocations_apply_once_each_and_dedup(self):
        clock, authority, svc = build_world()
        self._seed(authority, "u", "s1")
        authority.checkout_session(ISS, "u", "s2")
        svc.apply_snapshot(authority.snapshot(), 0)
        barrier = threading.Barrier(2)
        errors = []

        def account():
            try:
                barrier.wait()
                authority.revoke_account("EA", ISS, "u")
            except Exception as exc:  # pragma: no cover - 失败时上报
                errors.append(exc)

        def session():
            try:
                barrier.wait()
                authority.revoke_session("ES", ISS, "u", "s1")
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=account)
        t2 = threading.Thread(target=session)
        t1.start(); t2.start(); t1.join(); t2.join()
        self.assertEqual(errors, [])
        self.assertEqual(authority.account_epoch[(ISS, "u")], 2)
        self.assertEqual(authority.session_epoch[(ISS, "s1")], 0)
        self.assertEqual(authority.session_epoch[(ISS, "s2")], 0)

        version = authority.state_version
        authority.revoke_account("EA", ISS, "u")
        authority.revoke_session("ES", ISS, "u", "s1")
        self.assertEqual(authority.state_version, version)
        self.assertEqual(len(authority.event_log), 2)

    def test_low_generation_entry_rejected_on_both_paths(self):
        clock, authority, svc = build_world()
        self._seed(authority, "u", "s")
        svc.apply_snapshot(authority.snapshot(), 0)
        svc.authenticate(0, ISS, "u", "s", "aal2", POSTURE)
        authority.revoke_account("E1", ISS, "u")
        svc.apply_snapshot(authority.snapshot(), 10)

        stale = CacheEntry(
            iss=ISS, sub="u", sid="s", aal="aal2",
            device_fp=device_fingerprint(POSTURE),
            account_epoch=1, session_epoch=1,
            issued_at_ms=0, expires_at_ms=TTL)
        ok, why, _ = svc.reviewer.review(stale, 11,
                                         request_binding=stale.key())
        self.assertFalse(ok)
        self.assertIs(why, Reason.LOW_GENERATION)

        d = authority.revalidate(stale, POSTURE, 11, TTL)
        self.assertIs(d.outcome, Outcome.REJECT)
        self.assertIs(d.reason, Reason.LOW_GENERATION)


class SnapshotVersionTests(unittest.TestCase):
    def test_old_version_snapshot_rejected_versions_monotonic(self):
        reviewer = StateReviewer(MAX_STALE)
        clock = VirtualClock(0)
        authority = Authority(clock)
        authority.register_subject(ISS, "u", POSTURE)
        snap_old = authority.snapshot()
        self.assertTrue(reviewer.apply_snapshot(snap_old, 0)[0])
        authority.checkout_session(ISS, "u", "s")
        snap_new = authority.snapshot()
        self.assertTrue(reviewer.apply_snapshot(snap_new, 100)[0])
        accepted, reason = reviewer.apply_snapshot(snap_old, 200)
        self.assertFalse(accepted)
        self.assertEqual(reason, Reason.OLD_VERSION.value)
        self.assertEqual(reviewer.version, snap_new.version)

    def test_exact_invalidation_set_for_one_account_revoke(self):
        clock = VirtualClock(0)
        authority = Authority(clock)
        services = [
            LocalService(f"svc-{i}", DecisionCache(f"svc-{i}"),
                         StateReviewer(MAX_STALE),
                         InlineAuthorityConnector(authority), TTL)
            for i in (1, 2)]
        n_accounts, n_sessions = 10, 5
        target = "user-07"
        for i in range(n_accounts):
            sub = f"user-{i:02d}"
            authority.register_subject(ISS, sub, POSTURE)
            for j in range(n_sessions):
                authority.checkout_session(ISS, sub, f"sess-{i:02d}-{j:02d}")
        all_keys, target_keys = set(), set()
        for svc in services:
            svc.apply_snapshot(authority.snapshot(), 0)
            for i in range(n_accounts):
                sub = f"user-{i:02d}"
                for j in range(n_sessions):
                    sid = f"sess-{i:02d}-{j:02d}"
                    svc.authenticate(0, ISS, sub, sid, "aal2", POSTURE)
                    key = make_cache_key(ISS, sub, sid, "aal2")
                    all_keys.add(key)
                    if sub == target:
                        target_keys.add(key)

        authority.revoke_account("BIG-1", ISS, target)
        snap = authority.snapshot()
        for svc in services:
            svc.apply_snapshot(snap, 100)
            invalidated = set()
            for key in all_keys:
                ok, why, _ = svc.reviewer.review(
                    svc.cache.get(key), 100, request_binding=key)
                if not ok and why is Reason.LOW_GENERATION:
                    invalidated.add(key)
            self.assertEqual(invalidated, target_keys)
            self.assertEqual(len(invalidated), n_sessions)
            self.assertEqual(
                {k for k in all_keys - target_keys
                 if svc.reviewer.review(svc.cache.get(k), 100,
                                        request_binding=k)[0]},
                all_keys - target_keys)


if __name__ == "__main__":
    unittest.main(verbosity=2)
