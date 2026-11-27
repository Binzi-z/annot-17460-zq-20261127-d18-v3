# 会话撤销后的本地缓存失效

题面见 `task/PROMPT.txt`。本实现仅使用 **Windows Python 3.12 标准库**（`threading`、
`multiprocessing`、`dataclasses`、`hashlib`、`json`、`enum`），无第三方依赖。

## 文件

| 文件 | 作用 |
| --- | --- |
| `auth_core.py` | 核心组件：虚拟时钟、权威方、决策缓存、只读状态复核、本地服务、多进程 worker 入口 |
| `demo.py` | 四个可执行场景 + 74 项内置自检（`python demo.py`，退出码 0 即全过） |
| `tests/test_auth_core.py` | 15 个 unittest 安全性质测试 |
| `tests/test_fixture.py` | 仓库自带的 fixture 格式检查，保持不动 |
| `fixture.json` | 合成输入（三个训练事件：缓存盖章 / 撤销范围 / 陈旧上限） |

## 组件与信任边界

```
                 权威方 Authority（唯一可签发、可撤销的组件）
                 │  账号代次 account_epoch / 会话代次 session_epoch
                 │  设备指纹 device_fp / 单调状态版本 state_version
                 │  撤销事件 event_id 幂等台账
                 ▼ 不可变 StateSnapshot（版本号 + 捕获时刻）
   ┌──────────────────────────────┬──────────────────────────────┐
   │ 本地服务 1 LocalService       │ 本地服务 2 LocalService       │
   │  DecisionCache（决策缓存）    │  DecisionCache（决策缓存）    │
   │  StateReviewer（只读复核）    │  StateReviewer（只读复核）    │
   └──────────────────────────────┴──────────────────────────────┘
```

- **CacheEntry（缓存项）** 为不可变对象，强制绑定：发行方 `iss`、主体 `sub`、
  会话 `sid`、认证强度 `aal`、设备指纹 `device_fp`、账号代次 `account_epoch`、
  会话代次 `session_epoch`、TTL。缓存键 = `(iss, sub, sid, aal)`，
  四元组任一不同即不同键，缓存不可能跨绑定复用。
- **StateReviewer（只读状态复核）** 只回答“这份缓存项现在还成立吗”，
  本身不签发任何授权。它持有带版本号的不可变快照，遵守明确的陈旧上限
  `max_staleness_ms`，并保证快照版本单调（迟到的旧版本直接拒绝）。
- **Authority（权威方）** 是唯一签发/重验/撤销组件；全账号撤销令账号代次 +1
  **并同时作废该账号下全部已签出会话**（会话代次置 0），单会话撤销只置目标
  会话代次为 0、不动账号代次。撤销按 `event_id` 幂等，可并发调用。

## 关键安全语义

1. **陈旧上限 fail-closed**：年龄按快照在*本节点的应用时刻*计算（不是权威方
   捕获时刻，否则延迟送达的快照会天然过期）。`age <= max_staleness_ms` 可用，
   超出 1ms 即 `REJECT / stale_state_fail_closed`，且该红线优先于一切——
   权威方可达与否都不能绕过。陈旧期间缓存项保留不删，恢复后由新快照裁决。
2. **低代结果不可复活（两条路径都堵死）**：
   - 只读复核：缓存项代次与快照代次不符 → `REJECT / low_generation_entry` 并淘汰；
   - 权威方重验：代次不符直接拒绝，绝不沿用过时代次重新签发。
   - 重新签出的会话是新身份（新 `sid`、代次从 1 重新计数），旧缓存项无法复用。
3. **设备状态**：姿态字典规范化后取 SHA-256 指纹；指纹失配 →
   `REJECT / device_state_changed`，旧姿态在权威方同样被拒。
4. **快照版本单调**：版本倒退 → `snapshot_version_regressed` 拒绝并保持当前视图；
   同版本重投递（重连心跳）允许，用于刷新本地陈旧窗口。
5. **并发撤销**：`threading.Barrier` 让全账号/单会话撤销同刻到达，权威方内部
   加锁、状态版本每次变更 +1，无丢失更新；重复 `event_id` 返回同一事件、不重复生效。

## 决策来源词表（审计可追溯）

| outcome | reason | source 示例 |
| --- | --- | --- |
| `HIT` | `fresh_state` | `cache:edge-A + readonly-snapshot:v2` |
| `REJECT` | `stale_state_fail_closed` | `readonly-snapshot:v2:stale(1001ms>1000ms)` |
| `REJECT` | `low_generation_entry` | `readonly-snapshot:v3:account-gen 1->2` |
| `REJECT` | `session_revoked` | `readonly-snapshot:v5` |
| `REJECT` | `device_state_changed` | `readonly-snapshot:v10` |
| `REJECT` | `binding_tampered` | `readonly-snapshot:vN` |
| `REJECT` | `authority_unreachable` | `cache:svc:miss -> authority-unreachable` |
| `REVALIDATE` | `fresh_state` | `authority:issue` / `authority:revalidate` |

每次决策的 `source` 精确说明结论来自缓存命中、哪个版本的只读快照、
还是权威方的签发/重验。

## 四个场景（`python demo.py`）

- **A1 陈旧上限边界（虚拟时钟）**：t=1000（年龄恰等于 1000ms 上限）仍 `HIT`；
  t=1001 必须 `REJECT`；离线不放松红线；恢复后同版本快照刷新窗口，保留项直接
  恢复 `HIT`。
- **A2 撤销毫秒真值**：撤销在 t=5500 处理，**t=5499 最后毫秒仍 `HIT`，
  t=5500 当毫秒即 `REJECT / low_generation_entry`**；手动塞回旧代缓存项，
  只读路径与权威方路径都拒绝；单会话撤销同样有毫秒边界。
- **A3 绑定与设备**：iss/sub/aal 不同即缓存未命中走权威方、不污染原键；
  篡改发行方绑定 → `binding_tampered`；TPM 轮换 → 设备失配拒绝并淘汰，
  新姿态重新签发。
- **B 并发撤销**：屏障并发的全账号 + 单会话撤销各生效一次、幂等去重；
  两个本地服务的相关键同时失效，无丢失更新；另含纯单会话撤销对照。
- **C 规模核对**：10 账号 × 5 会话 × 2 服务 = 每服务 50 个缓存键；一次全账号
  撤销的失效键集合**精确等于目标账号的 5 个键**（两个服务分别断言集合相等），
  其余 45 键全部仍有效；真实决策计数 HIT=45 / REJECT=5 / REVALIDATE=0，
  且 5 条拒绝引用同一撤销后快照版本。
- **D 两个真实 OS 工作进程（`multiprocessing` + `spawn`）重现更新迟到**：
  权威方 t=800 撤销但快照扣留；两进程 t=1000 仍 `HIT`、t=1001 超过陈旧上限
  fail-closed（缓存项保留）；proc-1 在 t=1200 收到迟到快照，保留的低代项当场
  被拒并淘汰；proc-2 仍隔离时继续 fail-closed；旧版本快照重放被拒；proc-2
  恢复联网后保留的旧代结果同样不可复活；新签出的会话按当代签发并恢复 `HIT`。
  结尾打印两个进程各自的完整审计轨迹（时间 / outcome / reason / source）。

## 运行

```powershell
python demo.py                       # 四场景 + 74 项自检，全过退出码 0
python -m unittest tests.test_auth_core -v   # 15 个安全性质单元测试
python -m unittest tests.test_fixture -v     # 仓库自带 fixture 检查
```

## 演示中的关键设计取舍

- **陈旧时保留缓存项而非删除**：删除会让节点在恢复后无法对“已经缓存的低代
  结果”进行现场裁决；保留后，恢复送达的新快照直接判定其低代并淘汰，
  精确对应“恢复后不能通过已经缓存的低代结果恢复权力”。
- **全账号撤销连带作废全部会话**：权限只能因签出的会话身份继续有效，
  账号级撤销必须使既有会话身份整体失效；重新签出才产生新身份。
- **虚拟时钟是唯一时间来源**：所有安全判断只读取 `VirtualClock.now_ms()`，
  多进程场景中时间戳由驱动进程随命令显式下发，worker 不读墙钟，毫秒边界
  完全可复现。
