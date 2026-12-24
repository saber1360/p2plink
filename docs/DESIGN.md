# p2plink 设计说明

这份文档解释连接内核为什么这么写。结论先给：**直连的稳定性来自
"保活 — 判定 — 恢复" 三段式，而不是来自 ICE 打洞本身**。libwebrtc 式的 ICE
只回答"这两个端点能不能交换一个包"，之后就撒手不管；长连接的可用性全部落在
外层。

## 1. 分层

```
应用数据  ──────────────  kernel.Send / Recv（AES-256-GCM）
路径选择  ──────────────  core.Arbiter（分层优先 + RTT + 迟滞）
存活判定  ──────────────  keepalive 15s / consent 5s / DeadMisses 3
恢复阶梯  ──────────────  re-punch → re-gather → rebuild，退避 1/2/4/8/15s
打洞      ──────────────  punchx（盲打 / RTT 半程同步 / 生日悖论）
候选      ──────────────  lanx(host) + udpio.Refresh(srflx) + relay
信令      ──────────────  signal（HMAC + nonce + epoch）
中继      ──────────────  relay（无状态转发）
```

一个会话只有一个 UDP socket：STUN 发现、打洞、保活、媒体共用同一个 5-tuple。
另开 socket 会得到另一个 NAT 映射，这正是"打了一个没人读的洞"的经典 bug。

## 2. 状态机

```
IDLE
 └─ GATHERING     候选收集：本地 host、STUN srflx、信令交换、中继预热
     └─ CHECKING  并行竞赛：LAN 组先跑，WAN 组按 RTT/2 对齐后跑
         ├─ CONNECTED_DIRECT
         └─ CONNECTED_RELAY
             └─ RECOVERING  唯一允许并发多动作的状态（re-punch + 中继接管）
                 ├─ CONNECTED_*
                 └─ DEGRADED → （继续按 15s 上限退避重试）
```

`RECOVERING` 之外的状态严格串行，避免同一时刻有两套动作互相踩。

## 3. 为什么这些参数是这个值

| 参数 | 值 | 理由 |
| --- | --- | --- |
| Keepalive | 15s | 消费级路由器 UDP 映射超时普遍 30s，留一次丢包余量 |
| RelayKeepalive | 25s | 中继只需保住注册表项，不需要媒体级频率 |
| Consent | 5s | RFC 7675 精神的快速侧面验证，3 个周期无收包即判死 |
| DeadMisses | 3 | 单次丢包绝不触发路径切换，只有连续 3 个周期才降级 |
| LAN 组 pacing | 5ms | 同一链路上 1 个包就够，没有 NAT 状态要建立 |
| WAN 组 pacing | 20ms | 给 NAT 会话表留出建立时间；比默认 50ms 更快拿首帧 |
| 同步打洞偏移 | RTT/2 | 双方同时开火，±20ms 精度足够；实测打洞成功率约 70% |
| 切换迟滞 | ≥5ms 且连续 3 次采样 | 抑制抖动；15ms 太保守，会把真优化挡在门外 |
| 切换冷却 | 10s | 防 flapping |
| 恢复退避 | 1/2/4/8/15s | 上限 15s：进隧道再出来不会被指数退避拖成几分钟 |
| 生日打洞 | 256 socket × 1024 探针，单次 ≤5s，同 peer 10min 不重复 | 必须限时限频，否则触发 IDS / 打爆会话表 |

分层铁律：**LAN ≫ direct ≫ relay**，与 RTT 无关。中继 RTT 再低也不能顶掉直连，
否则会周期性抖动。RTT 只在同层内比较。

## 4. 判定：怎样才算"断了"

三个独立信号，任何一个触发都进入恢复，且都不会被单次丢包触发：

1. **收到即活着**：每条路径记 `lastRecv`，任何来自该地址的包（探针、ACK、数据）
   都刷新它。判定只看"最后一次收到"，不看"最后一次发出"。
2. **keepalive 缺口**：连续 `DeadMisses` 个 keepalive 周期没有任何收包 → 该路径
   标记死亡。
3. **consent freshness**：当前路径静默超过 `3×Consent` 就直接摘掉，不等 keepalive
   计时器。这是"快速侧面验证"，让故障感知从 45s 级降到 15s 级。

反向约束同样重要：`ackRTT` 用 `rtt >= 0` 判定而不是 `at > sent`。Windows 计时粒度
约 0.5ms，一次局域网往返可能落在同一刻度上，用严格大于会静默丢弃真实样本。

## 5. 恢复：三级阶梯，绝不跳级

| 级别 | 动作 | 代价 | 适用 |
| --- | --- | --- | --- |
| L1 re-punch | 保留 5-tuple，同 socket 重发探针（300ms 窗口） | <1 RTT | 丢包、瞬时拥塞、对端重启 |
| L2 re-gather | 在活 socket 上重新 STUN（相当于 ICE restart）+ 重新发布候选 + 重打洞 | 1–2 RTT | 映射被重建、公网地址变化 |
| L3 rebuild | epoch+1，重新注册，先中继接管再重建直连 | 秒级 | 以上都失败 |

L1 失败后立即 `relayTakeover`：**先恢复媒体，再抢回直连**。中继接管只要一个 RTT
（注册表一直是热的），比让用户等 L2/L3 划算。直连恢复后仲裁器会自动切回。

## 6. 中继为什么无状态

中继只维护 `session tag (8B) → 两个端点` 的注册表（TTL 100s，上限 2^18），转发
内容是不透明的密文。好处：水平扩容不需要会话迁移、进程重启不影响在途会话、被攻
击时扩容成本低。会话标签由 `SHA256(secret, min(idA,idB), max(idA,idB))` 派生，
双方无需额外握手即可算出同一个标签。

中继在竞赛期间一直保持注册（200ms 周期），但**不允许在直连还有机会时抢赢竞赛**：
否则用户会先看到 `CONNECTED_RELAY`，两百毫秒后再切直连，白白多一次可见抖动。

## 7. LAN 优先的实现

1. 本机所有网卡地址 + 回环地址作为 `host` 候选，code path 与 WAN 完全一致。
2. 候选通过信令交换（主路径），不需要额外协议。
3. 可选组播信标（`239.255.77.77:47811`）覆盖"根本没有信令服务器"的现场；加入
   组播失败视为"没有信标"，绝不阻断会话。
4. 竞赛时 LAN 组先跑，窗口 500ms、pacing 5ms；只有 LAN 组失败才轮到 WAN 组。
5. 仲裁器把 loopback/LAN 放在最低 tier：同机双进程（回环）会被识别成 LAN 并
   以 0.1ms 级 RTT 胜出。

同地址去重：host 候选和 STUN 反射地址可能指向同一个 `ip:port`（同机、或 NAT 回
环）。这类候选按地址归并为一条路径，否则 `byAddr` 只能指向其中一个，另一个永远
收不到 ACK，会被误判成死路。

## 8. 可观测性

`Session.Snapshot()` 输出：状态、活跃路径、tier、SRTT、每条路径的样本/丢包/死亡
标记、切换次数、恢复次数与级别、打洞探针数、收发计数。CLI 每秒打一行，`-status`
可挂 HTTP JSON。

事件流（`Session.Events()`）记录每次状态迁移和路径变更，断连复盘只看这一条流就
够：`reason` 字段会写清是 keepalive missed、consent freshness failed、还是
candidate never answered。

## 9. 测试策略

`internal/labnet` 是进程内的确定性 NAT 仿真：

- 映射行为：EIM / ADM / APDM（对称）
- 过滤行为：EIF / ADF / APDF
- 映射超时、端口步进、按目的地址分配端口
- `SetBlackout` 模拟"拔网线"

因此下面这些都能在毫秒级、无 flake 地断言：

- 锥形 NAT 对锥形 NAT：一次竞赛内直连，且真正双向可发数据
- keepalive 必须把 1.2s 超时的映射续住（关掉 keepalive 就会断）
- 黑障 → 判死 → 恢复 → 数据恢复，且 `Recoveries` 计数增加
- 对称 NAT 对对称 NAT：绝不谎报直连

## 10. 已知边界

- **双侧对称 NAT**：打洞成功率接近 0，直接走中继，不要浪费时间。
- **生日悖论打洞**：`punchx` 里实现并限时限频，但默认不启用，需要显式调用；它对
  IDS 和 NAT 会话表都有代价。
- **MASQUE / HTTP3**：`RelayChannel` 抽象已经就位，但当前只有 UDP 实现。受限网络
  （只放行 443/TCP）仍需外部中继或后续实现。
- **移动端网络切换**：本仓库是库 + CLI，监听系统网络变化、预建中继这些由宿主
  应用负责；内核侧只需要在切换后调用 L2 re-gather。
