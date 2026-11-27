# -*- coding: utf-8 -*-
"""
demo.py —— 四组可执行场景，全部使用 auth_core.py 的标准库实现。

A. 虚拟时钟真值：
   A1 陈旧上限（max staleness）边界：上限内 HIT，超出 1ms 即 fail-closed REJECT
   A2 撤销毫秒边界：撤销处理前最后 1ms 仍 HIT，下一毫秒（撤销后）必须 REJECT，
      低代缓存项在只读复核与权威方两条路径上都不可复活
   A3 绑定与设备状态：iss/sub/sid/aal 绑定不可复用、篡改拒绝，设备姿态变化拒绝
B. 并发撤销：全账号撤销与单会话撤销在同一屏障下并发到达，事件幂等去重，
   两个本地服务缓存同时失效且无丢失更新
C. 规模核对：10 账号 x 5 会话 x 2 服务，一次全账号撤销的精确失效键集合
D. 两个真实 OS 工作进程（multiprocessing，spawn）间重现更新迟到：
   消息延迟 -> 陈旧上限 fail-closed -> 恢复后快照送达 -> 低代结果不可复活
   -> 迟到的旧版本快照被丢弃 -> 重新认证按当代签发

运行：  python demo.py
仅依赖 Python 3.12 标准库。
"""
from __future__ import annotations

import multiprocessing as mp
import multiprocessing.connection as mpc
import threading
from dataclasses import asdict

from auth_core import (
    Authority, CacheEntry, Decision, DecisionCache, InlineAuthorityConnector,
    LocalService, Outcome, Reason, StateReviewer, StateSnapshot,
    VirtualClock, device_fingerprint, make_cache_key, worker_main,
)

ISS = "issuer-training"
MAX_STALE = 1000          # 明确的陈旧上限：1000ms
TTL = 10_000              # 缓存项 TTL 10s，演示中远离 TTL 边界
POSTURE = {"device": "laptop-01", "os_build": "26300", "tpm": "ok"}
POSTURE2 = {"device": "laptop-01", "os_build": "26300", "tpm": "rotated"}

PASS_COUNT = 0
FAIL_COUNT = 0


def check(label: str, condition: bool, detail: str = "") -> None:
    global PASS_COUNT, FAIL_COUNT
    tag = "PASS" if condition else "FAIL"
    if condition:
        PASS_COUNT += 1
    else:
        FAIL_COUNT += 1
    print(f"  [{tag}] {label}" + (f"  ({detail})" if detail else ""))


def section(title: str) -> None:
    print("\n" + "=" * 74)
    print(title)
    print("=" * 74)


def show(decision: Decision) -> None:
    print(f"    -> {decision.outcome.value:<10} reason={decision.reason.value:<28} "
          f"source={decision.source}")


def make_service(clock: VirtualClock, name: str,
                 authority: Authority, max_stale: int = MAX_STALE,
                 ttl: int = TTL) -> LocalService:
    return LocalService(
        name=name,
        cache=DecisionCache(name),
        reviewer=StateReviewer(max_stale),
        connector=InlineAuthorityConnector(authority),
        ttl_ms=ttl)


def seed_session(authority: Authority, sub: str, sid: str) -> None:
    authority.register_subject(ISS, sub, POSTURE)
    authority.checkout_session(ISS, sub, sid)


def new_world() -> tuple[VirtualClock, Authority]:
    """每个场景一个独立权威方与虚拟时钟，版本号互不干扰。"""
    clock = VirtualClock(0)
    return clock, Authority(clock)


# --------------------------------------------------------------------------- #
# A1 陈旧上限边界
# --------------------------------------------------------------------------- #
def scenario_a1() -> None:
    section("A1. 虚拟时钟 / 陈旧上限边界（fail-closed staleness bound）")
    clock, authority = new_world()
    svc = make_service(clock, "edge-A", authority)

    # t=0：建立账号/会话，节点应用快照
    seed_session(authority, "user-01", "sess-01")
    svc.apply_snapshot(authority.snapshot(), 0)

    # t=100：首次访问走权威方，缓存项落地
    d = svc.authenticate(100, ISS, "user-01", "sess-01", "aal2", POSTURE)
    show(d)
    check("first access revalidates at authority",
          d.outcome is Outcome.REVALIDATE and "authority:issue" in d.source)

    # 快照本地应用时刻 t=0；t=1000 时年龄恰好等于上限：仍可读（age <= 上限）
    d = svc.authenticate(1000, ISS, "user-01", "sess-01", "aal2", POSTURE)
    show(d)
    check("at exactly max staleness (age=1000ms) cache HIT",
          d.outcome is Outcome.HIT and d.source.startswith("cache:edge-A"))

    # t=1001：超出上限 1ms，同一缓存项必须 fail-closed 拒绝；
    # 缓存项保留（陈旧期间已不可用），等待恢复后由新快照裁决
    d = svc.authenticate(1001, ISS, "user-01", "sess-01", "aal2", POSTURE)
    show(d)
    check("1ms past max staleness -> REJECT fail-closed",
          d.outcome is Outcome.REJECT and d.reason is Reason.STALE_STATE)
    check("entry retained while stale (no authority bypass, no silent drop)",
          len(svc.cache) == 1)

    # 节点失联：陈旧红线优先于一切，权威方是否可达都不影响 fail-closed
    svc.connector.offline = True
    d = svc.authenticate(1002, ISS, "user-01", "sess-01", "aal2", POSTURE)
    show(d)
    check("offline does not relax the staleness bound",
          d.outcome is Outcome.REJECT and d.reason is Reason.STALE_STATE)

    # t=2000 恢复：同版本快照重投递，刷新本地应用时刻；保留的缓存项
    # 经只读复核重新成立，直接恢复 HIT（全程无需权威方参与）
    svc.connector.offline = False
    accepted, note = svc.apply_snapshot(authority.snapshot(), 2000)
    print(f"    recovery: {note}")
    check("same-version snapshot reapply is accepted", accepted)
    d = svc.authenticate(2000, ISS, "user-01", "sess-01", "aal2", POSTURE)
    show(d)
    check("recovered: retained entry passes readonly review again -> HIT",
          d.outcome is Outcome.HIT and
          f"v{authority.state_version}" in d.source)

    # 状态保持新鲜但缓存缺失、且权威方不可达：来源为权威方不可达的拒绝
    svc.connector.offline = True
    svc.cache.remove(make_cache_key(ISS, "user-01", "sess-01", "aal2"))
    d = svc.authenticate(2001, ISS, "user-01", "sess-01", "aal2", POSTURE)
    show(d)
    check("fresh state + offline + no entry -> authority-unreachable REJECT",
          d.outcome is Outcome.REJECT and
          d.reason is Reason.AUTHORITY_UNAVAILABLE and
          "authority-unreachable" in d.source)

    # 恢复联网后：本地不能定论，向权威方重新验证并按当代签发
    svc.connector.offline = False
    d = svc.authenticate(2001, ISS, "user-01", "sess-01", "aal2", POSTURE)
    show(d)
    check("forced revalidation at authority yields current-generation entry",
          d.outcome is Outcome.REVALIDATE and
          "authority:issue" in d.source)
    d = svc.authenticate(2050, ISS, "user-01", "sess-01", "aal2", POSTURE)
    show(d)
    check("fresh local state -> HIT again", d.outcome is Outcome.HIT)
    # 再走到下一个陈旧上限，确认刷新后的时钟窗口按 t=2000 重新计
    d = svc.authenticate(3001, ISS, "user-01", "sess-01", "aal2", POSTURE)
    check("staleness window restarts from reapply time",
          d.outcome is Outcome.REJECT and
          d.reason is Reason.STALE_STATE)


# --------------------------------------------------------------------------- #
# A2 撤销毫秒真值 + 低代结果不可复活（两条路径）
# --------------------------------------------------------------------------- #
def scenario_a2() -> None:
    section("A2. 撤销毫秒真值：处理前最后 1ms 可读，下一毫秒必须拒绝")
    clock, authority = new_world()
    svc = make_service(clock, "edge-B", authority)

    seed_session(authority, "user-02", "sess-02")
    svc.apply_snapshot(authority.snapshot(), 5000)
    d = svc.authenticate(5000, ISS, "user-02", "sess-02", "aal2", POSTURE)
    show(d)
    check("session cached", d.outcome is Outcome.REVALIDATE and len(svc.cache) == 1)

    revoke_at = 5500
    # 撤销处理前最后一毫秒：仍 HIT，来源标注只读快照版本
    d = svc.authenticate(revoke_at - 1, ISS, "user-02", "sess-02",
                         "aal2", POSTURE)
    show(d)
    before_source = d.source
    check(f"t={revoke_at - 1} (last ms before revoke) still HIT",
          d.outcome is Outcome.HIT)

    # 撤销在 t=5500 被权威方处理，新快照同毫秒送达本地
    event = authority.revoke_account("EVT-ACCT-1", ISS, "user-02")
    accepted, note = svc.apply_snapshot(authority.snapshot(), revoke_at)
    print(f"    revoke applied at t={revoke_at}: account_epoch -> "
          f"{event.new_epoch}, {note}")
    check("snapshot version advanced", accepted)

    # 下一毫秒：同一份缓存项必须拒绝，原因是账号低代
    d = svc.authenticate(revoke_at + 1, ISS, "user-02", "sess-02",
                         "aal2", POSTURE)
    show(d)
    check(f"t={revoke_at + 1} (next ms) REJECT low-generation",
          d.outcome is Outcome.REJECT and
          d.reason is Reason.LOW_GENERATION)
    check("source identifies the newer readonly snapshot",
          before_source != d.source and "readonly-snapshot:v" in d.source)
    check("low-generation entry evicted from cache", len(svc.cache) == 0)

    # 路径一：只读复核器对“手动塞回”的旧代缓存项仍然拒绝（不可复活）
    stale_entry = CacheEntry(
        iss=ISS, sub="user-02", sid="sess-02", aal="aal2",
        device_fp=device_fingerprint(POSTURE),
        account_epoch=1, session_epoch=1,
        issued_at_ms=5000, expires_at_ms=5000 + TTL)
    ok, why, source = svc.reviewer.review(stale_entry, revoke_at + 2,
                                          request_binding=stale_entry.key())
    print(f"    readonly review of re-inserted old entry -> "
          f"ok={ok}, reason={why.value}, source={source}")
    check("readonly path: cached low-generation entry cannot be revived",
          not ok and why is Reason.LOW_GENERATION)

    # 路径二：权威方重验同样拒绝旧代结果
    d2 = authority.revalidate(stale_entry, POSTURE, revoke_at + 2, TTL)
    show(d2)
    check("authority path: low-generation revalidation REJECTed",
          d2.outcome is Outcome.REJECT and
          d2.reason is Reason.LOW_GENERATION)

    # 单会话撤销同样具备毫秒边界（独立会话，快照始终新鲜）
    authority.checkout_session(ISS, "user-02", "sess-03")
    svc.apply_snapshot(authority.snapshot(), 6000)
    d = svc.authenticate(6000, ISS, "user-02", "sess-03", "aal3", POSTURE)
    check("second session cached", d.outcome is Outcome.REVALIDATE)
    d = svc.authenticate(6499, ISS, "user-02", "sess-03", "aal3", POSTURE)
    show(d)
    check("t=6499 HIT before per-session revoke", d.outcome is Outcome.HIT)
    authority.revoke_session("EVT-SESS-1", ISS, "user-02", "sess-03")
    svc.apply_snapshot(authority.snapshot(), 6500)
    d = svc.authenticate(6500, ISS, "user-02", "sess-03", "aal3", POSTURE)
    show(d)
    check("per-session revoke at t=6500 -> REJECT same ms",
          d.outcome is Outcome.REJECT and
          d.reason is Reason.SESSION_REVOKED)


# --------------------------------------------------------------------------- #
# A3 绑定与设备状态
# --------------------------------------------------------------------------- #
def scenario_a3() -> None:
    section("A3. 缓存项绑定（发行方/主体/会话/认证强度）与设备状态复核")
    clock, authority = new_world()
    svc = make_service(clock, "edge-C", authority)
    seed_session(authority, "user-03", "sess-04")
    svc.apply_snapshot(authority.snapshot(), 0)

    d = svc.authenticate(0, ISS, "user-03", "sess-04", "aal2", POSTURE)
    check("aal2 entry cached", d.outcome is Outcome.REVALIDATE)

    # 不同绑定三元组（iss/sub/aal）是不同缓存键：缓存未命中，必须走权威方，
    # 任何路径都不允许复用 aal2 的既有缓存项
    aal2_key = make_cache_key(ISS, "user-03", "sess-04", "aal2")
    for wrong_iss, wrong_sub, wrong_aal, expected in [
        ("issuer-rogue", "user-03", "aal2",
         (Outcome.REJECT, Reason.UNKNOWN_SUBJECT)),
        (ISS, "user-other", "aal2",
         (Outcome.REJECT, Reason.UNKNOWN_SUBJECT)),
        (ISS, "user-03", "aal1",
         (Outcome.REVALIDATE, Reason.FRESH)),
    ]:
        d = svc.authenticate(50, wrong_iss, wrong_sub, "sess-04",
                             wrong_aal, POSTURE)
        show(d)
        # 拒绝路径来源必须保留“缓存未命中 -> 权威方”的完整链路；
        # 成功路径来源是权威方签发，且必然是新键而非复用 aal2 缓存
        source_ok = ("cache:edge-C:miss" in d.source
                     if d.outcome is Outcome.REJECT
                     else d.source == "authority:issue")
        check(f"no cross-binding reuse for {(wrong_iss, wrong_sub, wrong_aal)}",
              d.outcome is expected[0] and d.reason is expected[1] and
              source_ok)
    # aal2 的原缓存项仍然独立存在，未被其他键的查询污染
    check("original aal2 entry untouched by other-binding lookups",
          svc.cache.get(aal2_key) is not None and len(svc.cache) == 2)

    # 直接篡改缓存项内部发行方绑定，复核器必须识别
    good = svc.cache.entries()[0]
    tampered = CacheEntry(
        iss="issuer-rogue", sub=good.sub, sid=good.sid, aal=good.aal,
        device_fp=good.device_fp, account_epoch=good.account_epoch,
        session_epoch=good.session_epoch, issued_at_ms=good.issued_at_ms,
        expires_at_ms=good.expires_at_ms)
    ok, why, source = svc.reviewer.review(
        tampered, 60, request_binding=good.key())
    print(f"    tampered entry review -> ok={ok}, reason={why.value}")
    check("tampered issuer binding REJECTed",
          not ok and why is Reason.BINDING_MISMATCH)

    # 设备姿态变化（TPM 轮换）：缓存项绑定的设备指纹失配
    authority.update_device(ISS, "user-03", POSTURE2)
    svc.apply_snapshot(authority.snapshot(), 100)
    d = svc.authenticate(120, ISS, "user-03", "sess-04", "aal2", POSTURE)
    show(d)
    check("device state change -> REJECT and aal2 entry evicted",
          d.outcome is Outcome.REJECT and
          d.reason is Reason.DEVICE_MISMATCH and
          svc.cache.get(aal2_key) is None)

    # 旧姿态不再被权威方接受；按新姿态重新认证，权威方签发新项
    d = svc.authenticate(125, ISS, "user-03", "sess-04", "aal2", POSTURE)
    show(d)
    check("old posture now REJECTed at authority",
          d.outcome is Outcome.REJECT and
          d.reason is Reason.DEVICE_MISMATCH)
    d = svc.authenticate(130, ISS, "user-03", "sess-04", "aal2", POSTURE2)
    show(d)
    check("re-auth with new posture succeeds at authority",
          d.outcome is Outcome.REVALIDATE and
          svc.cache.get(aal2_key) is not None)


# --------------------------------------------------------------------------- #
# B 并发撤销 + 幂等
# --------------------------------------------------------------------------- #
def scenario_b() -> None:
    section("B. 全账号撤销与单会话撤销并发到达（屏障并发 + 幂等去重）")
    clock, authority = new_world()
    svc1 = make_service(clock, "edge-1", authority)
    svc2 = make_service(clock, "edge-2", authority)
    seed_session(authority, "user-04", "sess-05")
    authority.checkout_session(ISS, "user-04", "sess-06")
    # 第二个账号用于单独演示纯单会话撤销
    seed_session(authority, "user-05", "sess-07")
    for svc in (svc1, svc2):
        svc.apply_snapshot(authority.snapshot(), 0)
        for sub, sid in [("user-04", "sess-05"), ("user-04", "sess-06"),
                         ("user-05", "sess-07")]:
            svc.authenticate(0, ISS, sub, sid, "aal2", POSTURE)
    check("both services hold 3 cached entries each",
          len(svc1.cache) == 3 and len(svc2.cache) == 3)

    barrier = threading.Barrier(2)
    results: dict[str, object] = {}

    def account_revoke() -> None:
        barrier.wait()
        results["account"] = authority.revoke_account(
            "EVT-CONC-A", ISS, "user-04")

    def session_revoke() -> None:
        barrier.wait()
        results["session"] = authority.revoke_session(
            "EVT-CONC-S", ISS, "user-04", "sess-05")

    t1 = threading.Thread(target=account_revoke)
    t2 = threading.Thread(target=session_revoke)
    t1.start(); t2.start(); t1.join(); t2.join()

    acct_event = results["account"]
    sess_event = results["session"]
    print(f"    account event -> state v{acct_event.state_version}, "
          f"epoch {acct_event.new_epoch}")
    print(f"    session event -> state v{sess_event.state_version}, "
          f"epoch {sess_event.new_epoch}")
    check("both concurrent revocations applied",
          authority.account_epoch[(ISS, "user-04")] == 2 and
          authority.session_epoch[(ISS, "sess-05")] == 0 and
          authority.session_epoch[(ISS, "sess-06")] == 0)
    check("state version incremented twice (no lost update)",
          authority.state_version ==
          max(acct_event.state_version, sess_event.state_version))

    # 同一事件重复投递：幂等，不产生第二次生效，返回同一事件对象
    before = authority.state_version
    dup1 = authority.revoke_account("EVT-CONC-A", ISS, "user-04")
    dup2 = authority.revoke_session("EVT-CONC-S", ISS, "user-04", "sess-05")
    check("duplicate events are idempotent (version unchanged)",
          authority.state_version == before and
          dup1 is acct_event and dup2 is sess_event)
    print(f"    duplicate delivery -> {Reason.DEDUP_EVENT.value}, "
          f"state stays v{before}")

    # 新快照送达两个服务：user-04 的两个会话全部因账号低代失效
    for svc in (svc1, svc2):
        svc.apply_snapshot(authority.snapshot(), 10)
        d1 = svc.authenticate(10, ISS, "user-04", "sess-05", "aal2", POSTURE)
        d2 = svc.authenticate(10, ISS, "user-04", "sess-06", "aal2", POSTURE)
        show(d1); show(d2)
        check(f"{svc.name}: both user-04 sessions REJECTed (account generation)",
              d1.outcome is Outcome.REJECT and
              d2.outcome is Outcome.REJECT and
              d1.reason is Reason.LOW_GENERATION and
              d2.reason is Reason.LOW_GENERATION)
        # user-05 未受影响，仍可命中
        d3 = svc.authenticate(10, ISS, "user-05", "sess-07", "aal2", POSTURE)
        check(f"{svc.name}: unrelated account still HIT",
              d3.outcome is Outcome.HIT)
        check(f"{svc.name}: revoked entries evicted, unrelated one retained",
              len(svc.cache) == 1)

    # 纯单会话撤销（无账号撤销）：命中 SESSION_REVOKED，同账号其他会话不受影响
    authority.revoke_session("EVT-SESS-SOLO", ISS, "user-05", "sess-07")
    for svc in (svc1, svc2):
        svc.apply_snapshot(authority.snapshot(), 20)
        d = svc.authenticate(20, ISS, "user-05", "sess-07", "aal2", POSTURE)
        show(d)
        check(f"{svc.name}: pure per-session revoke -> SESSION_REVOKED",
              d.outcome is Outcome.REJECT and
              d.reason is Reason.SESSION_REVOKED)
        check(f"{svc.name}: account epoch untouched (still 1)",
              authority.account_epoch[(ISS, "user-05")] == 1)


# --------------------------------------------------------------------------- #
# C 规模：一次撤销的精确失效键集合
# --------------------------------------------------------------------------- #
def scenario_c() -> None:
    section("C. 规模核对：10 账号 x 5 会话 x 2 服务，一次撤销的失效键集合")
    clock, authority = new_world()
    n_accounts, n_sessions = 10, 5
    services = [make_service(clock, f"scale-{i}", authority) for i in (1, 2)]

    all_keys: set = set()
    target_keys: set = set()
    target = "user-07"

    for i in range(n_accounts):
        sub = f"user-{i:02d}"
        authority.register_subject(ISS, sub, POSTURE)
        for j in range(n_sessions):
            sid = f"sess-{i:02d}-{j:02d}"
            authority.checkout_session(ISS, sub, sid)
    for svc in services:
        svc.apply_snapshot(authority.snapshot(), 0)
        for i in range(n_accounts):
            sub = f"user-{i:02d}"
            for j in range(n_sessions):
                sid = f"sess-{i:02d}-{j:02d}"
                d = svc.authenticate(0, ISS, sub, sid, "aal2", POSTURE)
                assert d.outcome is Outcome.REVALIDATE
                all_keys.add(make_cache_key(ISS, sub, sid, "aal2"))
                if sub == target:
                    target_keys.add(make_cache_key(ISS, sub, sid, "aal2"))

    total = n_accounts * n_sessions
    check(f"each service cached {total} entries",
          all(len(s.cache) == total for s in services))
    print(f"    total distinct cache keys per service: {total}; "
          f"target account keys: {len(target_keys)}")

    # 一次全账号撤销
    authority.revoke_account("EVT-SCALE-1", ISS, target)
    snap = authority.snapshot()

    for svc in services:
        accepted, _ = svc.apply_snapshot(snap, 100)
        assert accepted
        invalidated: set = set()
        for key in sorted(all_keys):
            entry = svc.cache.get(key)
            if entry is None:
                continue
            ok, why, _ = svc.reviewer.review(entry, 100,
                                             request_binding=key)
            if not ok and why is Reason.LOW_GENERATION:
                invalidated.add(key)
        print(f"    {svc.name}: invalidated by this single revoke = "
              f"{len(invalidated)} keys")
        check(f"{svc.name}: invalidated set exactly equals target's 5 keys",
              invalidated == target_keys,
              f"{len(invalidated)} vs expected {len(target_keys)}")

        # 其余 45 个键仍然有效
        surviving = all_keys - target_keys
        still_good = {k for k in surviving
                      if svc.reviewer.review(svc.cache.get(k), 100,
                                             request_binding=k)[0]}
        check(f"{svc.name}: other {len(surviving)} keys remain valid",
              still_good == surviving)

    # 走一遍真实 authenticate 决策，确认命中/拒绝来源计数
    counts = {Outcome.HIT: 0, Outcome.REJECT: 0, Outcome.REVALIDATE: 0}
    reject_sources: set = set()
    for key in sorted(all_keys):
        d = services[0].authenticate(100, *key, POSTURE)
        counts[d.outcome] += 1
        if d.outcome is Outcome.REJECT:
            reject_sources.add(d.source)
    print(f"    decision counts over {total} keys: "
          f"HIT={counts[Outcome.HIT]}, REJECT={counts[Outcome.REJECT]}, "
          f"REVALIDATE={counts[Outcome.REVALIDATE]}")
    check("exactly 5 rejects, 45 hits, zero revalidations",
          counts[Outcome.REJECT] == 5 and counts[Outcome.HIT] == 45 and
          counts[Outcome.REVALIDATE] == 0)
    check("every reject cites the same post-revoke snapshot version",
          len(reject_sources) == 1 and
          f"v{snap.version}" in next(iter(reject_sources)))


# --------------------------------------------------------------------------- #
# D 两个真实工作进程：更新迟到
# --------------------------------------------------------------------------- #
class WorkerClient:
    """驱动进程侧对一个 worker 子进程的同步封装。

    控制消息（auth/snapshot/...）与 worker 发出的权威方请求复用同一管道，
    通过 req_id 关联：发送控制消息后排空管道，期间收到的权威方请求就地
    转发给权威方并按 req_id 回送，直到拿到本控制消息的应答。
    """

    def __init__(self, name: str, authority: Authority,
                 max_stale: int, ttl: int) -> None:
        self.name = name
        self.authority = authority
        self.parent_conn, child_conn = mp.Pipe(duplex=True)
        self.proc = mp.Process(
            target=worker_main,
            args=(name, child_conn, max_stale, ttl),
            name=f"worker-{name}")
        self.proc.start()
        child_conn.close()  # 父进程只保留自己这一端

    def _serve_request(self, msg: dict) -> None:
        if msg["kind"] == "issue":
            decision = self.authority.issue_from_wire(msg).to_wire()
            self.parent_conn.send({"kind": "issue_result",
                                   "req_id": msg["req_id"],
                                   "decision": decision})
        elif msg["kind"] == "revalidate":
            decision = self.authority.revalidate_from_wire(msg).to_wire()
            self.parent_conn.send({"kind": "revalidate_result",
                                   "req_id": msg["req_id"],
                                   "decision": decision})
        else:
            raise RuntimeError(f"unexpected worker request: {msg}")

    def request(self, msg: dict) -> dict:
        self.parent_conn.send(msg)
        while True:
            reply = self.parent_conn.recv()
            # worker 内 LocalService 向权威方发起的请求，就地代答
            if reply.get("kind") in ("issue", "revalidate"):
                self._serve_request(reply)
                continue
            return reply

    def auth(self, now_ms: int, sub: str, sid: str, aal: str,
             posture: dict) -> dict:
        return self.request({"kind": "auth", "now_ms": now_ms, "iss": ISS,
                             "sub": sub, "sid": sid, "aal": aal,
                             "posture": posture})

    def snapshot(self, snap: StateSnapshot, now_ms: int) -> dict:
        return self.request({"kind": "snapshot",
                             "snapshot": asdict(snap), "now_ms": now_ms})

    def set_offline(self, offline: bool) -> dict:
        return self.request({"kind": "set_offline", "offline": offline})

    def inspect(self) -> dict:
        return self.request({"kind": "inspect"})

    def stop(self) -> dict:
        reply = self.request({"kind": "stop"})
        self.proc.join(10)
        self.parent_conn.close()
        return reply


def scenario_d() -> None:
    section("D. 两个真实本地工作进程间重现更新迟到（multiprocessing / spawn）")
    clock, authority = new_world()
    authority.register_subject(ISS, "user-10", POSTURE)
    authority.checkout_session(ISS, "user-10", "sess-10")

    w1 = WorkerClient("proc-1", authority, MAX_STALE, TTL)
    w2 = WorkerClient("proc-2", authority, MAX_STALE, TTL)

    try:
        # --- t=0：快照送达两进程，首次认证在权威方完成并缓存 ----------------
        snap0 = authority.snapshot()
        for c in (w1, w2):
            ack = c.snapshot(snap0, 0)
            assert ack["accepted"], ack
            r = c.auth(0, "user-10", "sess-10", "aal2", POSTURE)["decision"]
            print(f"    {c.name} t=0: {r['outcome']} via {r['source']}")
            check(f"{c.name} initial revalidate at authority",
                  r["outcome"] == Outcome.REVALIDATE.value)

        # --- t=500：快照仍新鲜，两进程均 HIT ---------------------------------
        for c in (w1, w2):
            r = c.auth(500, "user-10", "sess-10", "aal2", POSTURE)["decision"]
            print(f"    {c.name} t=500: {r['outcome']} via {r['source']}")
            check(f"{c.name} HIT while snapshot still fresh",
                  r["outcome"] == Outcome.HIT.value)

        # --- 权威方 t=800 执行全账号撤销，但更新“在路上迟到”，先不投递 ------
        event = authority.revoke_account("EVT-LATE-1", ISS, "user-10")
        snap1 = authority.snapshot()
        print(f"    authority revoked at t=800 (account epoch -> "
              f"{event.new_epoch}, state v{snap1.version}); "
              f"snapshot held back from workers")

        # --- t=1000：快照年龄恰好等于上限，旧缓存仍可读（最后窗口） ----------
        for c in (w1, w2):
            r = c.auth(1000, "user-10", "sess-10", "aal2", POSTURE)["decision"]
            print(f"    {c.name} t=1000: {r['outcome']} via {r['source']}")
            check(f"{c.name} last readable ms at staleness boundary",
                  r["outcome"] == Outcome.HIT.value)

        # --- t=1001：失联节点超过陈旧上限，fail-closed；proc-2 同时网络隔离 -
        assert w2.set_offline(True)["offline"] is True
        d1 = w1.auth(1001, "user-10", "sess-10", "aal2", POSTURE)["decision"]
        d2 = w2.auth(1001, "user-10", "sess-10", "aal2", POSTURE)["decision"]
        print(f"    proc-1 t=1001: {d1['outcome']} / {d1['reason']} / {d1['source']}")
        print(f"    proc-2 t=1001: {d2['outcome']} / {d2['reason']} / {d2['source']}")
        check("proc-1 fail-closed on staleness (no bypass via authority)",
              d1["outcome"] == Outcome.REJECT.value and
              d1["reason"] == Reason.STALE_STATE.value)
        check("proc-2 fail-closed while partitioned",
              d2["outcome"] == Outcome.REJECT.value and
              d2["reason"] == Reason.STALE_STATE.value)
        # 陈旧只封锁使用、不静默丢弃：两个进程都仍保留着那份缓存项，
        # 它的命运交给恢复后到达的快照裁决
        for c in (w1, w2):
            info = c.inspect()
            check(f"{c.name} retains cached entry through the stale window",
                  info["cache_size"] == 1 and
                  info["snapshot_version"] == snap0.version)

        # --- 恢复：proc-1 收到迟到的撤销快照，保留的低代缓存项当场作废 -------
        ack = w1.snapshot(snap1, 1200)
        print(f"    late snapshot delivered to proc-1: {ack}")
        check("proc-1 accepts newer snapshot after recovery", ack["accepted"])
        d = w1.auth(1200, "user-10", "sess-10", "aal2", POSTURE)["decision"]
        print(f"    proc-1 t=1200: {d['outcome']} / {d['reason']} / {d['source']}")
        check("proc-1 retained low-generation entry cannot restore authority",
              d["outcome"] == Outcome.REJECT.value and
              d["reason"] == Reason.LOW_GENERATION.value)
        info = w1.inspect()
        check("proc-1 low-generation entry evicted once new state arrives",
              info["cache_size"] == 0 and
              info["snapshot_version"] == snap1.version)

        # proc-2 仍失联：本地视图停留在旧快照，陈旧上限继续拒绝（不触达权威方）
        d = w2.auth(1200, "user-10", "sess-10", "aal2", POSTURE)["decision"]
        print(f"    proc-2 t=1200: {d['outcome']} / {d['reason']} / {d['source']}")
        check("proc-2 remains fail-closed while still partitioned",
              d["outcome"] == Outcome.REJECT.value and
              d["reason"] == Reason.STALE_STATE.value and
              w2.inspect()["cache_size"] == 1)

        # --- 更旧版本的快照迟到 proc-1：必须丢弃，版本单调 --------------------
        old_ack = w1.snapshot(snap0, 1250)
        print(f"    stale-version snapshot replay -> {old_ack}")
        check("late old-version snapshot rejected (monotonic versions)",
              not old_ack["accepted"] and
              "regressed" in old_ack["reason"])
        check("proc-1 view stays at post-revoke version",
              w1.inspect()["snapshot_version"] == snap1.version)

        # --- proc-2 恢复联网并收到快照：保留的旧代结果同样被拒并淘汰 ----------
        assert w2.set_offline(False)["offline"] is False
        ack = w2.snapshot(snap1, 1300)
        check("proc-2 accepts snapshot after reconnect", ack["accepted"])
        d = w2.auth(1300, "user-10", "sess-10", "aal2", POSTURE)["decision"]
        print(f"    proc-2 t=1300: {d['outcome']} / {d['reason']} / {d['source']}")
        check("proc-2 retained old-generation entry REJECTed, not revived",
              d["outcome"] == Outcome.REJECT.value and
              d["reason"] == Reason.LOW_GENERATION.value and
              w2.inspect()["cache_size"] == 0)

        # 权威方按新代次签出新会话，两进程重新认证成功，来源可追溯
        authority.checkout_session(ISS, "user-10", "sess-11")
        snap2 = authority.snapshot()
        for c in (w1, w2):
            c.snapshot(snap2, 1400)
            d = c.auth(1400, "user-10", "sess-11", "aal2",
                       POSTURE)["decision"]
            print(f"    {c.name} t=1400: {d['outcome']} via {d['source']}")
            check(f"{c.name} new session issued at current generation",
                  d["outcome"] == Outcome.REVALIDATE.value and
                  "authority:issue" in d["source"])
            d = c.auth(1450, "user-10", "sess-11", "aal2",
                       POSTURE)["decision"]
            check(f"{c.name} subsequent HIT on fresh state",
                  d["outcome"] == Outcome.HIT.value and
                  f"v{snap2.version}" in d["source"])

    finally:
        reports = [w1.stop(), w2.stop()]

    print("\n  -- per-process audit trails (outcome / reason / source) --")
    for report in reports:
        print(f"  {report['name']}: snapshot v{report['snapshot_version']}, "
              f"cached keys={len(report['cache_keys'])}")
        for row in report["audit"]:
            print(f"    t={row['at_ms']:<5} {row['outcome']:<10} "
                  f"{row['reason']:<28} {row['source']}")


def main() -> None:
    mp.freeze_support()
    mp.set_start_method("spawn", force=True)  # Windows 默认，显式声明

    scenario_a1()
    scenario_a2()
    scenario_a3()
    scenario_b()
    scenario_c()
    scenario_d()  # 独立的子进程权威方与虚拟时钟

    print("\n" + "#" * 74)
    print(f"SELF-CHECK SUMMARY: {PASS_COUNT} passed, {FAIL_COUNT} failed")
    print("#" * 74)
    if FAIL_COUNT:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
