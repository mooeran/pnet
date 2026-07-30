# pnet 系统级 VPN（TUN）开发文档

本文档记录 VPN 功能的设计、**P2P 路由死循环防护**、实现进度与运维说明。

---

## 1. 目标

| 项 | 说明 |
|----|------|
| 形态 | Linux 全功能；macOS/Windows TUN + 分流路由；其它 GOOS 编译可过、运行报错 |
| 网关 | `gateway_peername` 指定对端 peername |
| 分流 | 仅安装 `routes` 中的前缀，**禁止**默认 `0.0.0.0/0`（除非显式 `allow_default_route: true`） |
| 网卡名 | `interface` 配置项（Linux 下如 `pnet0`） |
| 传输 | 复用 libp2p + mTLS + relay；数据面协议 `/pnet/vpn/1.0.0` |

---

## 2. P2P 流量不得经 TUN（死循环防护）

### 2.1 问题

客户端安装 `routes`（例如 `10.0.0.0/8 dev pnet0`）后，若 **libp2p 拨号地址**（boot、网关、relay 的 `/ip4/...`）落在该前缀内，内核会把「连 peer 的 TCP/QUIC」也送进 TUN → VPN 隧道 → 再次需要 libp2p，形成 **死循环**。

### 2.2 策略（已实现）

1. **`auto_exclude_p2p`（默认 `true`）**
   启动 VPN 前收集所有 P2P 相关 IP，为每个地址安装 **更具体的主机路由**（`/32` 或 `/128`），下一跳走 **VPN 安装前** 的系统默认网关、物理接口，从而优先于较粗的 `routes` 前缀。

2. **自动收集来源**
   - `p2p.boot_addrs` 中的 `/ip4`、`/ip6`
   - `p2p.external_addrs`、`p2p.listen_addrs` 中的公网/本机地址
   - `host.Addrs()`（本节点已通告地址）
   - 解析 `gateway_peername` 得到的全部 multiaddr
   - 配置项 `exclude_routes`（CIDR 或单 IP，手动补充）

3. **最长前缀匹配**
   Linux 路由表中 `/32 via eth0` 优先于 `/8 dev pnet0`，保证拨号流量仍走物理网卡。

4. **配置校验**
   - 默认拒绝 `0.0.0.0/0`、`::/0`
   - 建议 `routes` 使用内网前缀；文档说明勿将「含 peer 公网 IP 的宽前缀」与未排除的 peer 混用

5. **动态与全隧道（Linux）**
   - registry 变更时刷新 exclude：见 `registry_exclude_refresh`（[§3.6](#36-安全全隧道已实现linux)）
   - 全隧道：见 `allow_default_route` + `policy_routing`（[§3 全隧道风险](#3-全隧道风险)）

### 2.3 运维检查

```bash
# 应对每个 P2P 节点 IP 看到 /32（或 /128）走 eth0/WAN，而不是 pnet0
ip route show
```

---

## 3. 全隧道风险

本节说明为何 **不建议** 把系统默认路由（全流量 VPN）与 pnet 的 libp2p 栈叠用；这也是配置层默认拒绝 `0.0.0.0/0` 的原因。

### 3.1 全隧道时路由表长什么样

开启全隧道后，客户端通常会安装：

```text
0.0.0.0/0  →  dev pnet0   # 所有 IPv4 流量先进 TUN
```

此后，**任意** 目的 IP 的出站包（浏览器、DNS、**libp2p 连 peer**）都会先被内核交给 TUN，除非另有更具体的路由或策略路由例外。

### 3.2 为何几乎必然死循环或断连

libp2p 与 VPN 隧道共用同一台主机的 **内核 IP 路由**。全隧道时，「建 VPN 隧道所需的 TCP/QUIC」也会被 `0.0.0.0/0` 送进 TUN：

```mermaid
flowchart LR
  A[要 Connect 网关/peer] --> B[内核查路由 0.0.0.0/0]
  B --> C[包进入 TUN]
  C --> D[VPN 客户端封帧待发]
  D --> E[又需要 libp2p 连接]
  E --> A
```

典型现象：VPN 起不来、peer 一直 Connecting、仅网关/boot 偶尔能通（若其 IP 曾被手工 exclude）。

这与是否 **新接入节点** 无关；新节点只会让更多「后来才出现的 peer IP」无法靠启动时的一次性 exclude 覆盖，**全隧道下问题被放大**，而不是根因不同。

### 3.3 为何 `auto_exclude_p2p` 救不了全隧道

分流（split tunnel）时，`auto_exclude_p2p` 为 boot、网关、本机地址等安装 `/32`，可压过较粗的 `10.0.0.0/8` 等前缀，从而保住 P2P 拨号。

全隧道时：

| 因素 | 说明 |
|------|------|
| 默认路由 | 所有 IP 已匹配 `0.0.0.0/0`，除非有更具体的 `/32` |
| exclude 范围 | 启动时只能收集配置与当时解析到的地址，**无法** 枚举未来 registry 中的 peer、任意公网 relay、DNS 解析结果 |
| 维护成本 | 为每个可能拨号的 IP 写 exclude 在实践中不可行 |

因此：**全隧道 + 仅依赖当前 exclude 机制 ≈ 不安全**；不要指望调大 `exclude_routes` 列表解决。

### 3.4 与「新节点接入」的关系

- **分流 VPN**：新 peer 的拨号 IP 若落在 `routes` 内且未 exclude，可能出现 **P2P 误进 TUN**（见 §2）；若 peer 公网 IP 不在 `routes` 内，通常无影响。
- **全隧道 VPN**：任何 peer（含新接入）的拨号 IP 默认都匹配 `0.0.0.0/0`，**几乎一定误进 TUN**，除非为该 IP 单独加更具体路由或使用策略路由。

### 3.5 pnet 当前立场与配置

1. **`vpn.routes` 默认不得包含 `0.0.0.0/0`、`::/0`**（`allow_default_route: false` 时校验拒绝）。
2. **推荐**：只把内网前缀写进 `routes`（split tunnel），例如 `10.0.0.0/8`、`172.16.0.0/12`。
3. **勿** 为「访问互联网」在 pnet VPN 上开全隧道；公网出口应走本机默认网关或其它专用方案，而非 `0.0.0.0/0 → pnet0`。

若业务强需求「全流量经 VPN 出口」，须先实现 **与 TUN 解耦的 P2P 出口**（规划见下），再考虑放开默认路由。

### 3.6 安全全隧道（已实现，Linux）

| 能力 | 说明 | 配置项 |
|------|------|--------|
| **fwmark + policy routing** | 启动 VPN 前把原默认路由复制到独立路由表；`ip rule` 让带 mark 的 P2P 流量走该表 | `policy_routing: true`（`allow_default_route` 时默认开启） |
| **TCP SO_MARK** | libp2p TCP 拨号经 `WithDialerForAddr` 打标 | `p2p_fwmark`（默认 `0x504e54`） |
| **iptables mangle** | 未打标的出站 TCP/UDP 打标（覆盖 QUIC），跳过 `-o <tun>` | `iptables_p2p_mark: true`（默认随 policy_routing） |
| **registry 动态 exclude** | member-sync 更新 registry 后增量刷新 `/32` | `registry_exclude_refresh: true`（默认随 auto_exclude_p2p） |
| **全隧道路由** | 自动补 `0.0.0.0/0` 进 TUN | `allow_default_route: true` + 必须 `policy_routing: true` |

全隧道示例（**仅 Linux 建议生产试用**）：

```yaml
vpn:
  enabled: true
  role: client
  interface: pnet0
  address: 10.88.0.2/32
  gateway_peername: corp-gw
  allow_default_route: true
  policy_routing: true
  p2p_fwmark: 0x504e54
  routing_table: 2022
  auto_exclude_p2p: true
  registry_exclude_refresh: true
```

macOS/Windows 可使用 TUN + 分流路由；**策略路由与 iptables 标记仅 Linux 实现**。

### 3.7 运维对照

```bash
# 危险：全隧道
ip route | grep '^default.*pnet0'
0.0.0.0/0 dev pnet0 ...

# 相对安全：仅内网分流 + P2P exclude
ip route | grep pnet0
10.0.0.0/8 dev pnet0 ...
203.0.113.10 via 192.168.1.1 dev eth0   # boot/网关 /32 exclude
```

---

## 4. 架构

```
[应用] → 内核路由(matches routes) → TUN(pnet0)
         → vpn client 封帧 → libp2p stream → gateway peername
         → gateway 写 TUN / NAT → 内网或公网

libp2p 拨号 IP → exclude /32 via 原默认网关（不进入 TUN）
```

协议：`| u32 len | IP packet |`，握手 JSON 见 `vpn/protocol.go`。

---

## 5. 配置示例

**客户端**

```yaml
vpn:
  enabled: true
  role: client
  interface: pnet0
  mtu: 1420
  address: 10.88.0.2/32
  gateway_peername: corp-gw
  routes:
    - 10.0.0.0/8
  auto_exclude_p2p: true
  exclude_routes:
    - 203.0.113.50/32   # 可选：额外排除
  allow_default_route: false
```

**网关**

```yaml
vpn:
  enabled: true
  role: gateway
  interface: pnet-vpn
  mtu: 1420
  network: 10.88.0.0/24
  address: 10.88.0.1/24
  nat: true
  allowed_peernames: [node-a, node-b]
```

权限：Linux 需 `CAP_NET_ADMIN` 或 root；网关 `nat: true` 时需能执行 `sysctl`/`iptables`（见 `vpn/nat_linux.go`）。

---

## 6. 开源依赖

| 用途 | 库 | 许可 |
|------|-----|------|
| TUN | `golang.zx2c4.com/wireguard/tun` | MIT |
| 路由 | `github.com/vishvananda/netlink` | Apache-2.0 |

---

## 7. 分阶段计划与进度

| 阶段 | 内容 | 状态 |
|------|------|------|
| P0 | 设计、本文档、死循环策略 | ✅ 完成 |
| P1 | `config.VpnConfig`、校验、configmerge | ✅ 完成 |
| P2 | `vpn/` 协议、帧、TUN、Linux 路由与 exclude | ✅ 完成 |
| P3 | Client：连 gateway_peername、分流路由 | ✅ 完成 |
| P4 | Gateway：多客户端、TUN 转发、NAT 钩子 | ✅ 完成 |
| P5 | `proxyManager` 热重载、`run.go` 注册协议 | ✅ 完成 |
| P6 | 单元测试（帧、multiaddr IP、路由校验） | ✅ 完成 |
| P7 | macOS / Windows TUN + 基础路由 | ✅ 完成（`tun_unix`/`tun_windows`，`route_darwin`/`route_windows`） |
| P8 | exclude 路由随 registry 自动刷新 | ✅ 完成（`RefreshVPNExcludes`，member-sync 钩子） |
| P9 | `doc/pnet.md` 主手册章节链接 | ✅ 完成（见目录第 14 节） |
| P10 | 全隧道：fwmark + 策略路由（见 §3.6） | ✅ 完成（Linux：`policy_linux.go`、`mark_linux.go`、TCP/iptables） |

**最后更新**：2026-06-03

---

## 8. 代码结构

```
vpn/
  protocol.go      # /pnet/vpn/1.0.0、握手
  frame.go         # 长度前缀读写
  addrs.go         # multiaddr → IP，CollectP2PExcludeIPs
  tun_linux.go     # CreateTUN
  tun_stub.go      # 非 Linux
  route_linux.go   # 地址、split routes、exclude 主机路由、syncExcludeHosts
  route_darwin.go / route_windows.go / route_other.go
  policy_linux.go  # fwmark 策略路由表
  mark_linux.go    # TCP SO_MARK dialer
  nat_linux.go     # ip_forward + MASQUERADE（网关）
  client.go        # 客户端会话
  gateway.go       # 网关 stream handler
  service.go       # Register + Start
service/vpn.go       # proxyManager 集成
```

---

## 9. 测试

```bash
# 不依赖 root 的包测试
go test ./vpn/...

# 完整编译
go build -o /dev/null .
```

集成测试（需 root + 两节点）见 `doc/pnet.md` 第 14 节链接。
