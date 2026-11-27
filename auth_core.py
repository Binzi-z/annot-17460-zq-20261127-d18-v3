# -*- coding: utf-8 -*-
"""
auth_core.py —— 合成身份会话：本地认证结果缓存 + 只读状态复核

设计要点（对应 task/PROMPT.txt）：
1. 两个本地服务各自持有一份决策缓存（DecisionCache）与一份只读状态复核视图
   （StateReviewer）。复核视图本身不签发任何授权，只能依据快照回答“是否仍有效”。
2. 缓存项 CacheEntry 强制绑定：发行方 iss、主体 sub、会话 sid、认证强度 aal、
   设备指纹 device_fp、账号代次 account_epoch、会话代次 session_epoch、过期时刻。
   代次不匹配的低代结果在任何路径上都不能恢复权力。
3. 权威方 Authority 维护撤销台账：全账号撤销（账号代次 +1）与单会话撤销
   （会话代次置 0），事件按 event_id 幂等去重，可并发调用。
4. StateReviewer 持有带版本号的不可变快照 StateSnapshot，遵守明确的陈旧上限
   max_staleness_ms：超过上限一律 fail-closed 拒绝；快照版本单调，迟到的旧版本
   直接丢弃。
5. 所有安全判断只使用 VirtualClock 的虚拟毫秒时间，不读取墙钟。
6. 决策 Decision 记录 outcome / reason / source，来源精确到
   缓存命中、只读快照版本、权威方签发/重验、陈旧关闭等，便于审计。

仅使用 Python 3.12 标准库；数据结构均可 pickle，可跨 multiprocessing 进程传递。
"""
from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Callable, Optional


# --------------------------------------------------------------------------- #
# 决策结果与原因（全部为稳定字符串，便于跨进程序列化与日志统计）
# --------------------------------------------------------------------------- #
class Outcome(str, Enum):
    HIT = "HIT"                  # 本地缓存 + 只读复核通过
    REJECT = "REJECT"            # 有证据拒绝（撤销/低代/设备变化/陈旧等）
    REVALIDATE = "REVALIDATE"    # 本地无法定论，必须向权威方重新验证


class Reason(str, Enum):
    FRESH = "fresh_state"                       # 复核通过
    NO_CACHE_ENTRY = "no_cache_entry"           # 无缓存，必须走权威方
    ENTRY_EXPIRED = "entry_expired"             # 缓存项 TTL 到期
    NO_SNAPSHOT = "no_snapshot"                 # 尚未收到任何状态快照
    STALE_STATE = "stale_state_fail_closed"     # 超过陈旧上限，fail-closed
    OLD_VERSION = "snapshot_version_regressed"  # 迟到的旧版本快照，丢弃
    UNKNOWN_SUBJECT = "unknown_subject"
    UNKNOWN_SESSION = "unknown_session"
    SESSION_REVOKED = "session_revoked"
    LOW_GENERATION = "low_generation_entry"     # 账号/会话代次落后
    DEVICE_MISMATCH = "device_state_changed"
    BINDING_MISMATCH = "binding_tampered"       # iss/sub/sid/aal 绑定被破坏
    AUTHORITY_UNAVAILABLE = "authority_unreachable"
    DEDUP_EVENT = "duplicate_event_id"          # 幂等去重，未重复生效


# --------------------------------------------------------------------------- #
# 虚拟时钟：毫秒粒度，线程安全；安全逻辑里唯一允许使用的时间来源
# --------------------------------------------------------------------------- #
class VirtualClock:
    def __init__(self, start_ms: int = 0) -> None:
        self._now = int(start_ms)
        self._lock = threading.Lock()

    def now_ms(self) -> int:
        with self._lock:
            return self._now

    def set(self, ms: int) -> None:
        with self._lock:
            self._now = int(ms)

    def advance(self, delta_ms: int) -> None:
        if delta_ms < 0:
            raise ValueError("clock cannot move backwards")
        with self._lock:
            self._now += int(delta_ms)


# --------------------------------------------------------------------------- #
# 设备状态：把姿态字典规范化后取 SHA-256 指纹；姿态变化即指纹变化
# --------------------------------------------------------------------------- #
def device_fingerprint(posture: dict[str, Any]) -> str:
    blob = json.dumps(posture, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True)
    return "sha256:" + hashlib.sha256(blob.encode("ascii")).hexdigest()


# 缓存键：发行方 + 主体 + 会话 + 认证强度，四者共同决定一条缓存项
CacheKey = tuple[str, str, str, str]


def make_cache_key(iss: str, sub: str, sid: str, aal: str) -> CacheKey:
    return (iss, sub, sid, aal)


# --------------------------------------------------------------------------- #
# 缓存项：不可变，字段即安全绑定；代次字段是撤销后“不可复活”的关键
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class CacheEntry:
    iss: str
    sub: str
    sid: str
    aal: str
    device_fp: str
    account_epoch: int
    session_epoch: int
    issued_at_ms: int
    expires_at_ms: int

    def key(self) -> CacheKey:
        return make_cache_key(self.iss, self.sub, self.sid, self.aal)


class DecisionCache:
    """单个本地服务的决策缓存，带命中/未命中计数。"""

    def __init__(self, name: str) -> None:
        self.name = name
        self._items: dict[CacheKey, CacheEntry] = {}
        self._lock = threading.RLock()
        self.hits = 0
        self.misses = 0

    def put(self, entry: CacheEntry) -> None:
        with self._lock:
            self._items[entry.key()] = entry

    def get(self, key: CacheKey) -> Optional[CacheEntry]:
        with self._lock:
            entry = self._items.get(key)
            if entry is None:
                self.misses += 1
            else:
                self.hits += 1
            return entry

    def remove(self, key: CacheKey) -> bool:
        with self._lock:
            return self._items.pop(key, None) is not None

    def keys(self) -> set[CacheKey]:
        with self._lock:
            return set(self._items.keys())

    def entries(self) -> list[CacheEntry]:
        with self._lock:
            return list(self._items.values())

    def __len__(self) -> int:
        with self._lock:
            return len(self._items)


# --------------------------------------------------------------------------- #
# 只读状态快照：权威方状态在某一时刻的不可变拷贝
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class StateSnapshot:
    version: int
    captured_at_ms: int
    # (iss, sub) -> 账号代次
    account_epoch: dict[tuple[str, str], int]
    # (iss, sid) -> 会话代次（0 表示该会话已被单会话撤销）
    session_epoch: dict[tuple[str, str], int]
    # (iss, sid) -> sub，便于由会话定位主体
    session_subject: dict[tuple[str, str], str]
    # (iss, sub) -> 当前设备指纹
    device_fp: dict[tuple[str, str], str]


# --------------------------------------------------------------------------- #
# 只读状态复核器：绝不签发授权，只回答“这份缓存项现在还成立吗”
# --------------------------------------------------------------------------- #
class StateReviewer:
    def __init__(self, max_staleness_ms: int) -> None:
        if max_staleness_ms < 0:
            raise ValueError("max_staleness_ms must be >= 0")
        self.max_staleness_ms = max_staleness_ms
        self._snapshot: Optional[StateSnapshot] = None
        # 快照在“本节点”被应用的虚拟时刻：陈旧上限相对本地应用时刻计算，
        # 而不是权威方捕获时刻——否则延迟送达的快照会天然被判为陈旧。
        self._applied_at_ms: Optional[int] = None
        self._lock = threading.RLock()

    @property
    def version(self) -> int:
        with self._lock:
            return self._snapshot.version if self._snapshot else -1

    @property
    def applied_at_ms(self) -> Optional[int]:
        with self._lock:
            return self._applied_at_ms

    @property
    def captured_at_ms(self) -> Optional[int]:
        with self._lock:
            return self._snapshot.captured_at_ms if self._snapshot else None

    def apply_snapshot(self, snapshot: StateSnapshot,
                       now_ms: int) -> tuple[bool, str]:
        """应用快照。

        - 版本倒退（迟到的旧状态）：拒绝，保持当前视图不变；
        - 版本相同（重连后的重复投递/心跳）：接受并刷新本地应用时刻，
          状态本身幂等不变；
        - 版本更新：替换为新快照。
        """
        with self._lock:
            if self._snapshot is not None and snapshot.version < self._snapshot.version:
                return False, Reason.OLD_VERSION.value
            if self._snapshot is not None and snapshot.version == self._snapshot.version:
                self._applied_at_ms = int(now_ms)
                return True, (f"refreshed v{snapshot.version} at t={now_ms} "
                             f"(same state, reapplied)")
            self._snapshot = snapshot
            self._applied_at_ms = int(now_ms)
            return True, (f"applied v{snapshot.version} "
                         f"(captured t={snapshot.captured_at_ms}) at t={now_ms}")

    def review(self, entry: CacheEntry, now_ms: int,
               request_binding: Optional[CacheKey] = None
               ) -> tuple[bool, Reason, str]:
        """
        返回 (是否通过, 原因, 来源标注)。
        检查顺序：快照存在 -> 陈旧上限 -> 绑定 -> 主体/会话存在 ->
        会话撤销 -> 账号代次 -> 会话代次 -> 设备姿态 -> TTL。
        """
        with self._lock:
            snap = self._snapshot
            if snap is None:
                return False, Reason.NO_SNAPSHOT, "readonly:no-snapshot"

            source = f"readonly-snapshot:v{snap.version}"
            age = now_ms - self._applied_at_ms
            if age > self.max_staleness_ms:
                # 明确的陈旧上限：不管缓存内容如何，fail-closed
                return False, Reason.STALE_STATE, (
                    f"{source}:stale({age}ms>{self.max_staleness_ms}ms)")

            # 缓存项自身绑定必须与请求一致，任何字段被篡改都拒绝
            if request_binding is not None and entry.key() != request_binding:
                return False, Reason.BINDING_MISMATCH, source

            acct_key = (entry.iss, entry.sub)
            sess_key = (entry.iss, entry.sid)
            if acct_key not in snap.account_epoch:
                return False, Reason.UNKNOWN_SUBJECT, source
            if sess_key not in snap.session_epoch:
                return False, Reason.UNKNOWN_SESSION, source

            # 账号代次优先判定：全账号撤销的根因是账号代次推进
            if entry.account_epoch != snap.account_epoch[acct_key]:
                return False, Reason.LOW_GENERATION, (
                    f"{source}:account-gen {entry.account_epoch}->"
                    f"{snap.account_epoch[acct_key]}")
            # 会话撤销位：纯单会话撤销在此命中
            if snap.session_epoch[sess_key] == 0:
                return False, Reason.SESSION_REVOKED, source
            # 会话代次落后（重新签出后的旧缓存项）
            if entry.session_epoch != snap.session_epoch[sess_key]:
                return False, Reason.LOW_GENERATION, (
                    f"{source}:session-gen {entry.session_epoch}->"
                    f"{snap.session_epoch[sess_key]}")

            if entry.device_fp != snap.device_fp.get(acct_key, ""):
                return False, Reason.DEVICE_MISMATCH, source

            if entry.expires_at_ms <= now_ms:
                return False, Reason.ENTRY_EXPIRED, source

            return True, Reason.FRESH, source


# --------------------------------------------------------------------------- #
# 撤销事件记录
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class RevocationEvent:
    event_id: str
    scope: str                 # "account" | "session"
    iss: str
    sub: str
    sid: Optional[str]
    applied_ms: int
    new_epoch: int
    state_version: int


# --------------------------------------------------------------------------- #
# 权威方：唯一可签发/重验认证结果、唯一可执行撤销的组件
# --------------------------------------------------------------------------- #
class Authority:
    def __init__(self, clock: VirtualClock) -> None:
        self.clock = clock
        self._lock = threading.RLock()
        self.account_epoch: dict[tuple[str, str], int] = {}
        self.session_epoch: dict[tuple[str, str], int] = {}
        self.session_subject: dict[tuple[str, str], str] = {}
        self.device_fp: dict[tuple[str, str], str] = {}
        self.state_version = 0
        self.seen_events: set[str] = set()
        self.event_log: list[RevocationEvent] = []

    # ----- 账号/会话/设备的管理动作 -------------------------------------------------
    def register_subject(self, iss: str, sub: str,
                         posture: dict[str, Any]) -> None:
        with self._lock:
            acct = (iss, sub)
            self.account_epoch.setdefault(acct, 1)
            self.device_fp[acct] = device_fingerprint(posture)
            self.state_version += 1

    def checkout_session(self, iss: str, sub: str, sid: str,
                         posture: Optional[dict[str, Any]] = None) -> None:
        """签出一个合成身份会话，会话代次从 1 开始。"""
        with self._lock:
            acct = (iss, sub)
            if acct not in self.account_epoch:
                self.register_subject(iss, sub, posture or {})
            if posture is not None:
                self.device_fp[acct] = device_fingerprint(posture)
            self.session_epoch[(iss, sid)] = 1
            self.session_subject[(iss, sid)] = sub
            self.state_version += 1

    def update_device(self, iss: str, sub: str,
                      posture: dict[str, Any]) -> None:
        with self._lock:
            acct = (iss, sub)
            if acct not in self.account_epoch:
                raise KeyError(f"unknown subject {acct}")
            self.device_fp[acct] = device_fingerprint(posture)
            self.state_version += 1

    # ----- 撤销：全账号 / 单会话，event_id 幂等，线程安全 ---------------------------
    def revoke_account(self, event_id: str, iss: str,
                       sub: str) -> RevocationEvent:
        """全账号撤销：账号代次 +1，并同时作废该账号下所有已签出会话。

        权限只能因“签出的会话身份”继续有效，因此账号级撤销必须让既有
        会话身份全部失效（会话代次置 0）；重新签出的会话从代次 1 重新
        计数，旧缓存项无论走只读复核还是权威方重验都无法复活。
        """
        with self._lock:
            if event_id in self.seen_events:
                return self._dedup_event(event_id)
            acct = (iss, sub)
            if acct not in self.account_epoch:
                raise KeyError(f"unknown subject {acct}")
            self.account_epoch[acct] += 1
            for sess, owner in self.session_subject.items():
                if sess[0] == iss and owner == sub:
                    self.session_epoch[sess] = 0
            self.state_version += 1
            event = RevocationEvent(
                event_id=event_id, scope="account", iss=iss, sub=sub,
                sid=None, applied_ms=self.clock.now_ms(),
                new_epoch=self.account_epoch[acct],
                state_version=self.state_version)
            self.seen_events.add(event_id)
            self.event_log.append(event)
            return event

    def revoke_session(self, event_id: str, iss: str, sub: str,
                       sid: str) -> RevocationEvent:
        with self._lock:
            if event_id in self.seen_events:
                return self._dedup_event(event_id)
            sess = (iss, sid)
            if sess not in self.session_epoch:
                raise KeyError(f"unknown session {sess}")
            self.session_epoch[sess] = 0   # 0 = 已撤销
            self.state_version += 1
            event = RevocationEvent(
                event_id=event_id, scope="session", iss=iss, sub=sub,
                sid=sid, applied_ms=self.clock.now_ms(), new_epoch=0,
                state_version=self.state_version)
            self.seen_events.add(event_id)
            self.event_log.append(event)
            return event

    def _dedup_event(self, event_id: str) -> RevocationEvent:
        for event in self.event_log:
            if event.event_id == event_id:
                return event
        raise RuntimeError("dedup index inconsistent")

    # ----- 状态快照（只读复核视图的数据源）------------------------------------------
    def snapshot(self) -> StateSnapshot:
        with self._lock:
            return StateSnapshot(
                version=self.state_version,
                captured_at_ms=self.clock.now_ms(),
                account_epoch=dict(self.account_epoch),
                session_epoch=dict(self.session_epoch),
                session_subject=dict(self.session_subject),
                device_fp=dict(self.device_fp))

    # ----- 签发与重新验证 -----------------------------------------------------------
    def issue(self, iss: str, sub: str, sid: str, aal: str,
              posture: dict[str, Any], ttl_ms: int) -> "Decision":
        """全新认证：通过后按当前代次签发缓存项。"""
        now = self.clock.now_ms()
        with self._lock:
            acct, sess = (iss, sub), (iss, sid)
            if acct not in self.account_epoch:
                return Decision(Outcome.REJECT, Reason.UNKNOWN_SUBJECT,
                                "authority:issue", now, iss, sub, sid, aal)
            if sess not in self.session_epoch:
                return Decision(Outcome.REJECT, Reason.UNKNOWN_SESSION,
                                "authority:issue", now, iss, sub, sid, aal)
            if self.session_epoch[sess] == 0:
                return Decision(Outcome.REJECT, Reason.SESSION_REVOKED,
                                "authority:issue", now, iss, sub, sid, aal)
            fp = device_fingerprint(posture)
            if fp != self.device_fp[acct]:
                return Decision(Outcome.REJECT, Reason.DEVICE_MISMATCH,
                                "authority:issue", now, iss, sub, sid, aal)
            entry = CacheEntry(
                iss=iss, sub=sub, sid=sid, aal=aal, device_fp=fp,
                account_epoch=self.account_epoch[acct],
                session_epoch=self.session_epoch[sess],
                issued_at_ms=now, expires_at_ms=now + ttl_ms)
            return Decision(Outcome.REVALIDATE, Reason.FRESH,
                            "authority:issue", now, iss, sub, sid, aal,
                            entry=asdict(entry))

    def revalidate(self, entry: CacheEntry, posture: dict[str, Any],
                   now_ms: int, ttl_ms: int) -> "Decision":
        """对既有缓存项重新验证：代次落后直接拒绝，绝不沿用过时代次。"""
        with self._lock:
            acct = (entry.iss, entry.sub)
            sess = (entry.iss, entry.sid)
            if acct not in self.account_epoch:
                return Decision(Outcome.REJECT, Reason.UNKNOWN_SUBJECT,
                                "authority:revalidate", now_ms,
                                entry.iss, entry.sub, entry.sid, entry.aal)
            if sess not in self.session_epoch:
                return Decision(Outcome.REJECT, Reason.UNKNOWN_SESSION,
                                "authority:revalidate", now_ms,
                                entry.iss, entry.sub, entry.sid, entry.aal)
            # 代次优先：低代结果直接拒绝，绝不沿用过时代次
            if (entry.account_epoch != self.account_epoch[acct] or
                    entry.session_epoch != self.session_epoch[sess]):
                return Decision(Outcome.REJECT, Reason.LOW_GENERATION,
                                "authority:revalidate", now_ms,
                                entry.iss, entry.sub, entry.sid, entry.aal)
            # 当代会话的显式撤销位
            if self.session_epoch[sess] == 0:
                return Decision(Outcome.REJECT, Reason.SESSION_REVOKED,
                                "authority:revalidate", now_ms,
                                entry.iss, entry.sub, entry.sid, entry.aal)
            fp = device_fingerprint(posture)
            if fp != self.device_fp[acct]:
                return Decision(Outcome.REJECT, Reason.DEVICE_MISMATCH,
                                "authority:revalidate", now_ms,
                                entry.iss, entry.sub, entry.sid, entry.aal)
            fresh = CacheEntry(
                iss=entry.iss, sub=entry.sub, sid=entry.sid, aal=entry.aal,
                device_fp=fp, account_epoch=self.account_epoch[acct],
                session_epoch=self.session_epoch[sess],
                issued_at_ms=now_ms, expires_at_ms=now_ms + ttl_ms)
            return Decision(Outcome.REVALIDATE, Reason.FRESH,
                            "authority:revalidate", now_ms,
                            entry.iss, entry.sub, entry.sid, entry.aal,
                            entry=asdict(fresh))

    def revalidate_from_wire(self, msg: dict[str, Any]) -> "Decision":
        entry = CacheEntry(**msg["entry"])
        return self.revalidate(entry, msg["posture"], msg["now_ms"],
                               msg["ttl_ms"])

    def issue_from_wire(self, msg: dict[str, Any]) -> "Decision":
        return self.issue(msg["iss"], msg["sub"], msg["sid"], msg["aal"],
                          msg["posture"], msg["ttl_ms"])


# --------------------------------------------------------------------------- #
# 决策记录
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    reason: Reason
    source: str
    at_ms: int
    iss: Optional[str] = None
    sub: Optional[str] = None
    sid: Optional[str] = None
    aal: Optional[str] = None
    entry: Optional[dict[str, Any]] = None

    def to_wire(self) -> dict[str, Any]:
        return asdict(self) | {"outcome": self.outcome.value,
                               "reason": self.reason.value}

    @staticmethod
    def from_wire(data: dict[str, Any]) -> "Decision":
        return Decision(
            outcome=Outcome(data["outcome"]), reason=Reason(data["reason"]),
            source=data["source"], at_ms=data["at_ms"], iss=data.get("iss"),
            sub=data.get("sub"), sid=data.get("sid"), aal=data.get("aal"),
            entry=data.get("entry"))


# --------------------------------------------------------------------------- #
# 本地服务：决策缓存 + 只读复核器 + 一个通往权威方的连接器
# --------------------------------------------------------------------------- #
class InlineAuthorityConnector:
    """进程内直连权威方（演示场景 A/C 使用）。"""

    def __init__(self, authority: Authority) -> None:
        self.authority = authority
        self.offline = False

    def call(self, msg: dict[str, Any]) -> dict[str, Any]:
        if self.offline:
            return {"kind": "error", "reason": Reason.AUTHORITY_UNAVAILABLE.value}
        if msg["kind"] == "issue":
            return self.authority.issue_from_wire(msg).to_wire()
        if msg["kind"] == "revalidate":
            return self.authority.revalidate_from_wire(msg).to_wire()
        raise ValueError(f"unknown wire kind {msg['kind']}")


class LocalService:
    def __init__(self, name: str, cache: DecisionCache,
                 reviewer: StateReviewer,
                 connector: Any, ttl_ms: int = 10_000) -> None:
        self.name = name
        self.cache = cache
        self.reviewer = reviewer
        self.connector = connector
        self.ttl_ms = ttl_ms

    def apply_snapshot(self, snapshot: StateSnapshot,
                       now_ms: int) -> tuple[bool, str]:
        return self.reviewer.apply_snapshot(snapshot, now_ms)

    def authenticate(self, now_ms: int, iss: str, sub: str, sid: str,
                     aal: str, posture: dict[str, Any]) -> Decision:
        key = make_cache_key(iss, sub, sid, aal)
        cached = self.cache.get(key)

        if cached is not None:
            ok, why, source = self.reviewer.review(
                cached, now_ms, request_binding=key)
            if ok:
                return Decision(Outcome.HIT, why,
                                f"cache:{self.name} + {source}", now_ms,
                                iss, sub, sid, aal)
            # 陈旧上限是硬红线：不允许转向权威方“绕过”。
            # 缓存项予以保留——陈旧期间它已不可用；恢复后由新快照裁决，
            # 若它已是低代结果则当场按 LOW_GENERATION 拒绝并淘汰，
            # 杜绝“恢复后凭缓存的旧代结果恢复权力”。
            if why is Reason.STALE_STATE:
                return Decision(Outcome.REJECT, why, source, now_ms,
                                iss, sub, sid, aal)
            # 本地快照已能证明撤销/低代/设备变化：直接拒绝并淘汰缓存项
            if why in (Reason.SESSION_REVOKED, Reason.LOW_GENERATION,
                       Reason.DEVICE_MISMATCH, Reason.UNKNOWN_SUBJECT,
                       Reason.UNKNOWN_SESSION, Reason.BINDING_MISMATCH):
                self.cache.remove(key)
                return Decision(Outcome.REJECT, why, source, now_ms,
                                iss, sub, sid, aal)
            # TTL 到期 / 尚无快照：本地不能定论，转向权威方
            return self._go_authority(now_ms, iss, sub, sid, aal, posture,
                                      cached, why, source)

        # 无缓存：必须向权威方重新验证
        return self._go_authority(now_ms, iss, sub, sid, aal, posture,
                                  None, Reason.NO_CACHE_ENTRY,
                                  f"cache:{self.name}:miss")

    def _go_authority(self, now_ms: int, iss: str, sub: str, sid: str,
                      aal: str, posture: dict[str, Any],
                      cached: Optional[CacheEntry], local_reason: Reason,
                      local_source: str) -> Decision:
        if cached is None:
            wire = {"kind": "issue", "now_ms": now_ms, "iss": iss,
                    "sub": sub, "sid": sid, "aal": aal, "posture": posture,
                    "ttl_ms": self.ttl_ms}
        else:
            wire = {"kind": "revalidate", "now_ms": now_ms,
                    "entry": asdict(cached), "posture": posture,
                    "ttl_ms": self.ttl_ms}
        reply = self.connector.call(wire)
        if reply.get("kind") == "error":
            return Decision(Outcome.REJECT, Reason.AUTHORITY_UNAVAILABLE,
                            f"{local_source} -> authority-unreachable",
                            now_ms, iss, sub, sid, aal)
        decision = Decision.from_wire(reply)
        if decision.outcome is Outcome.REVALIDATE and decision.entry:
            self.cache.put(CacheEntry(**decision.entry))
            # 权威方答复在传输层表现为一次 REVALIDATE 动作，落地后即新缓存项
            return Decision(Outcome.REVALIDATE, decision.reason,
                            decision.source, now_ms, iss, sub, sid, aal,
                            entry=decision.entry)
        return Decision(decision.outcome, decision.reason,
                        f"{local_source} -> {decision.source}", now_ms,
                        iss, sub, sid, aal, entry=decision.entry)


# --------------------------------------------------------------------------- #
# 多进程 worker：在独立的操作系统进程中运行一个 LocalService
# --------------------------------------------------------------------------- #
def worker_main(name: str, conn: Any, max_staleness_ms: int,
                ttl_ms: int) -> None:
    """子进程入口。conn 为 multiprocessing.Pipe 的一端。"""
    service = LocalService(
        name=name,
        cache=DecisionCache(name),
        reviewer=StateReviewer(max_staleness_ms),
        connector=_PipeConnector(conn),
        ttl_ms=ttl_ms)
    audit: list[dict[str, Any]] = []

    while True:
        msg = conn.recv()
        kind = msg["kind"]

        if kind == "stop":
            conn.send({"kind": "stopped", "name": name, "audit": audit,
                       "cache_keys": list(service.cache.keys()),
                       "snapshot_version": service.reviewer.version,
                       "applied_at_ms": service.reviewer.applied_at_ms})
            conn.close()
            return

        if kind == "snapshot":
            snap = StateSnapshot(**msg["snapshot"])
            accepted, note = service.apply_snapshot(snap, msg["now_ms"])
            conn.send({"kind": "snapshot_ack", "accepted": accepted,
                       "reason": note,
                       "version": service.reviewer.version})
            continue

        if kind == "set_offline":
            service.connector.offline = bool(msg["offline"])
            conn.send({"kind": "offline_ack", "offline":
                       service.connector.offline})
            continue

        if kind == "auth":
            decision = service.authenticate(
                msg["now_ms"], msg["iss"], msg["sub"], msg["sid"],
                msg["aal"], msg["posture"])
            record = decision.to_wire()
            record["service"] = name
            audit.append(record)
            conn.send({"kind": "decision", "decision": record,
                       "cache_size": len(service.cache),
                       "snapshot_version": service.reviewer.version})
            continue

        if kind == "inspect":
            conn.send({"kind": "inspect_data", "name": name,
                       "cache_keys": [list(k) for k in
                                      service.cache.keys()],
                       "cache_size": len(service.cache),
                       "snapshot_version": service.reviewer.version,
                       "captured_at_ms": service.reviewer.captured_at_ms})
            continue

        raise ValueError(f"worker {name}: unknown message {kind}")


class _PipeConnector:
    """worker 进程内通往驱动进程（权威方）的管道连接器。

    与控制消息复用同一条管道，因此每个请求带 req_id，阻塞等待匹配应答；
    不匹配的消息放入旁路队列，由 worker 主循环不会产生此类消息，
    出现即视为协议错误，保守 fail-closed。
    """

    def __init__(self, conn: Any) -> None:
        self.conn = conn
        self.offline = False
        self._seq = 0

    def call(self, msg: dict[str, Any]) -> dict[str, Any]:
        if self.offline:
            # 模拟失联：不向驱动进程发出任何请求
            return {"kind": "error",
                    "reason": Reason.AUTHORITY_UNAVAILABLE.value}
        self._seq += 1
        req_id = f"req-{self._seq}"
        msg = dict(msg, req_id=req_id)
        self.conn.send(msg)
        while True:
            reply = self.conn.recv()
            if reply.get("req_id") != req_id:
                # 协议失步：宁可拒绝授权，也不接受来源不明的应答
                return {"kind": "error", "reason": "unexpected_reply"}
            if reply.get("kind") in ("issue_result", "revalidate_result"):
                return reply["decision"]
            return {"kind": "error", "reason": "unexpected_reply"}
