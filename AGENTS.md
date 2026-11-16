# pnet — AI 工程引导

> **AI 助手请先读本文**，再动手改代码。本文由 `script/gen-ai-guide.sh` 自动维护「代码结构快照」段落；人工维护概述、架构与开发约定。

## 项目是什么

**pnet** 是基于 **libp2p** 的点对点隧道运行时（Go 1.25+）。节点通过 mTLS 证书互认，经命名服务解析对端后建立直连或中继，再经隧道协议访问远端 **resource**（TCP/Unix/虚拟端口）。

| 能力 | 说明 |
|------|------|
| 对等节点 | 无专属 center；任意节点可作 `boot_addrs` 上游 |
| 命名服务 | peerName → (peerID, addrs)，TTL 90s / 30s 刷新 |
| 隧道资源 | `tunnel.Dial` 访问 `$peer.resource`，支持 ACL |
| 本地代理 | SOCKS5 / HTTP CONNECT / SNI / ftun 端口转发 |
| 虚拟端口 | `@name` 进程内寻址，配合 SSH 可无真实端口暴露 |
| 中继 | circuit-relay v2，`relay_peernames` 自动预约 |
| 系统 VPN | TUN 分流，`/pnet/vpn/1.0.0`，见 `doc/vpn.md` |
| 自动入网 | `pnet join` + `enroll_server` 审批签发、自动续期、CRL gossip，见 `doc/enroll.md` |

**用户文档**：`doc/pnet.md`（使用手册）、`doc/vpn.md`（VPN 设计与运维）、`doc/enroll.md`（入网/续期/吊销）。

## 入口与命令

```
main.go          → urfave/cli：默认启动节点，子命令 cert / ping
service.Run      → 加载配置、建 libp2p host、注册协议、启动代理与 VPN
cli/cert.go      → CA 签发、CSR、CRL、peerid 等证书工具
```

```bash
make pnet              # 编译 → ./bin/pnet
make test              # go test ./...
make e2e               # go test -tags e2e ./service
make vpn-docker-test   # Docker 集成 VPN 测试
make ai-guide          # 刷新本文「代码结构快照」段落
```

## 架构（数据流）

```
配置 YAML → config.Load/Validate → service.Run
  → libp2p host (TCP+QUIC, mTLS/pki)
  → member_sync（注册/解析/配置同步）
  → tunnel.Service（/pnet/tunnel/1.0.0）
  → proxymgr（ftun/socks5/http/sni/ssh/vpn 热重载）
```

**改功能时优先定位的包**：

| 需求 | 先看 |
|------|------|
| 配置字段 / 校验 | `config/`, `configmerge/` |
| P2P 节点、注册、策略 | `service/node.go`, `service/member_sync.go` |
| 隧道拨号与 ACL | `tunnel/tunnel.go` |
| 证书与身份 | `pki/`, `security/bizidentity/`, `security/biztls/`, `security/certholder/`（可热替换的本机证书） |
| 入网 / 续期 / 吊销 | `enroll/`（server/client/join）, `service/enroll.go`, `service/crl.go`, `cli/enroll.go` |
| 各类代理 | `service/ftun.go`, `socksproxy.go`, `httpproxy.go`, `sniproxy.go` |
| SSH 服务 | `service/sshsrv.go`, `service/virtnet.go` |
| 中继 | `relaysvc/`, `service/relay_tracker.go` |
| TUN VPN | `vpn/`, `service/vpn.go`, `config/vpn.go` |
| 代理生命周期 | `service/proxymgr.go`, `service/run.go` |

### VPN 定位地图（避免扫全库）

处理 VPN 需求时先看本节，除非任务明确跨到证书、member-sync 或 libp2p transport，否则不要通读其它包。

**运行路径**

```
config.VpnConfig.Validate
  → service.startVpn（把 nodeRuntime 的 host / resolver / registry 适配给 vpn）
  → vpn.Start
    → client: startClient → openTUN → resolve gateway → host.NewStream(/pnet/vpn/1.0.0) → setupTUNRouting
    → gateway: startGateway → openTUN → SetStreamHandler → runGatewayStream
```

**VPN 任务优先打开文件**

| 任务 | 先看 | 通常不必看 |
|------|------|------------|
| 配置字段、默认值、校验 | `config/config.go` 的 `VpnConfig`、`config/vpn.go`、`config/vpn_test.go` | `service/` 其它代理 |
| VPN 启停 / 热重载接入 | `service/vpn.go`、`service/proxymgr.go`、`vpn/service.go` | `main.go`、CLI |
| client 拨 gateway / 数据转发 | `vpn/client.go`、`vpn/protocol.go`、`vpn/frame.go` | `tunnel/` |
| gateway 鉴权 / 多客户端 | `vpn/gateway.go`、`pki.Identity` 调用点在 `service/vpn.go` | `security/biztls/`，除非改握手身份 |
| 路由、exclude、默认路由 | `vpn/addrs.go`、`vpn/route_linux.go`、`vpn/route_darwin.go`、`vpn/route_windows.go` | member-sync 实现细节 |
| 全隧道 / fwmark / QUIC 防回环 | `vpn/policy_linux.go`、`vpn/mark_linux.go`、`service/p2p_policy_linux.go` | 非 Linux route 文件 |
| TUN 创建 / 平台兼容 | `vpn/tun.go`、`vpn/tun_linux.go`、`vpn/tun_unix.go`、`vpn/tun_windows.go`、`vpn/tun_other.go` | NAT / policy |
| 网关 NAT | `vpn/nat_linux.go`、`vpn/nat_stub.go` | client 路由循环 |
| 单元测试 | `vpn/*_test.go`、`config/vpn_test.go` | `service/e2e_*`，除非改启动链路 |
| 运维/设计文档 | `doc/vpn.md` 第 2、3、8 节 | `doc/pnet.md` 全文 |

**VPN 关键约束**

1. **默认只做分流**：`vpn.routes` 不允许 `0.0.0.0/0` / `::/0`；若 `allow_default_route: true`，必须启用 `policy_routing`。
2. **P2P 不得进 TUN**：`auto_exclude_p2p` 默认开启，`CollectP2PExcludeIPs` 从 boot/listen/external/host/gateway/registry/`exclude_routes` 收集 IP，再由 `FilterExcludeConflicts` 避免把 VPN 网段地址排除掉。
3. **全隧道仅 Linux 完整支持**：`policy_linux.go` 复制原默认路由到独立表，`mark_linux.go` 给 TCP SO_MARK，`service/p2p_policy_linux.go` 把标记 dialer 注入 libp2p TCP；`iptables_p2p_mark` 覆盖 UDP/QUIC。
4. **registry 动态刷新**：member registry 变化后经 `service/proxymgr.go` 调 `vpnService.refreshRegistryExcludes()`，最终到 `routeSetup.syncExcludeHosts` 增删 `/32`/`/128`。
5. **gateway 只信已验证身份**：`runGatewayStream` 通过 `peerIdentity` 取证书身份，再检查 `allowed_peernames`；不要在 VPN 层重新发明认证。
6. **当前数据面偏 IPv4**：gateway session 分发和源地址校验读取 IPv4 header；改 IPv6 时先查 `vpn/gateway.go` 的 `packetDestIPv4` / `packetFromClient`。
7. **平台分文件必须保编译**：Linux 是完整实现；Darwin/Windows 有 TUN + 基础路由；其它平台 stub 返回错误。新增能力要同步 stub。

## 开发约定

1. **语言**：Go；日志用 `logrus`；CLI 用 `urfave/cli/v2`；配置 YAML `gopkg.in/yaml.v3`。
2. **平台分文件**：Linux 实现 `*_linux.go`；其它 OS 用 `*_stub.go` / `*_darwin.go` / `*_windows.go`，保持可编译。
3. **libp2p**：使用公开 fork `github.com/mooeran/go-libp2p` 的固定标签；提交的 `go.mod` 不得改回本地相对路径。改 transport 时注意与 `streams_per_peer`、QUIC 限额联动。
4. **测试**：单元测试同包 `*_test.go`；端到端在 `service/e2e_*_test.go`，构建标签 `//go:build e2e`。
5. **配置合并**：远程配置 `configmerge` 为 **local-wins** 语义，改同步逻辑先读 `configmerge/merge.go`。
6. **最小改动**：匹配现有命名与错误处理；不扩 scope；注释只写非显而易见逻辑。
7. **安全**：证书 CN = peername；peerID 写入 X.509 扩展；CRL / denied_peernames 在握手与注册层生效。本机证书经 `certholder.Holder` 读取（勿在 transport 中缓存 `tls.Certificate`）；运行期 CRL 走 `pki.CRLSet`。在线签发（enroll）不得写入 roles。
8. **半关闭语义**：参与双向代理的连接（包括 `VirtConn`）必须支持或正确传播 `CloseWrite`；单向 EOF 不得关闭反向数据，否则会截断仍在返回的长响应。
9. **代理内存边界**：代理连接的用户态缓冲必须有硬上限并向写端传播反压；禁止用无界 `bytes.Buffer` 解耦上下游速率。

## 常见任务速查

| 任务 | 步骤 |
|------|------|
| 新增配置项 | `config/*.go` 字段 + `Validate()` → `configmerge` 若需合并 → `doc/pnet.md` |
| 新 libp2p 协议 | 定义 `ProtocolID` → `service/run.go` 注册 handler → 测试 |
| 新代理类型 | 实现 `proxymgr` 可热重载接口 → `service/run.go` 挂载 |
| VPN 配置 | `config/config.go` 的 `VpnConfig` → `config/vpn.go` → `config/vpn_test.go` → `doc/vpn.md` |
| VPN 路由/排除 | `vpn/addrs.go`, `vpn/route_*.go`；registry 刷新看 `service/proxymgr.go` |
| VPN 全隧道 | `vpn/policy_linux.go`, `vpn/mark_linux.go`, `service/p2p_policy_linux.go`；仅 Linux 完整支持 |
| VPN client/gateway | client 看 `vpn/client.go`；gateway 看 `vpn/gateway.go`；接入看 `service/vpn.go` |
| 证书能力 | `pki/pki.go`, `cli/cert.go` |

## AI 工作流（避免重复扫仓）

1. **先读本文 + 上表定位包**，仅打开相关文件。
2. 用户文档细节查 `doc/pnet.md` / `doc/vpn.md`，勿重复通读全库。
3. VPN 任务优先执行 `go test ./vpn/... ./config/...`；改 `service/vpn.go`、`proxymgr` 或启动链路时再跑 `make test` / `make e2e`。
4. 只有在新增/删除包、移动大量文件、或依赖/协议入口变化时，才运行 `make ai-guide` 更新下方快照。
5. 回答前说明本次只检查了哪些包；若跳过全库扫描，明确是按本引导的定位地图收敛范围。

---

<!-- AUTO-GENERATED:BEGIN -->
<!-- 以下内容由 script/gen-ai-guide.sh 生成，请勿手工编辑 -->

## 代码结构快照

| 项 | 值 |
|----|-----|
| 最后更新 | 2026-11-16 06:04:45 UTC |
| Git HEAD | `db1f09d` |
| Go 版本 | 1.25.7 |
| Go 源文件 | 140 |

### 包目录

```
(root)/                       1 .go files
build/                        1 .go files
cli/                          3 .go files
config/                       5 .go files
configmerge/                  1 .go files
enroll/                       7 .go files
httptun/                      6 .go files
internal/idlepressure/        1 .go files
internal/netdefgw/            4 .go files
pki/                          3 .go files
relaysvc/                     1 .go files
security/bizidentity/         1 .go files
security/biztls/              1 .go files
security/certholder/          1 .go files
service/                     32 .go files
tunnel/                       1 .go files
vpn/                         21 .go files
```

### 主要依赖（go.mod）

```
	github.com/creack/pty v1.1.24
	github.com/gliderlabs/ssh v0.3.8
	github.com/gorilla/websocket v1.5.3
	github.com/libp2p/go-libp2p v0.48.0
	github.com/multiformats/go-multiaddr v0.16.1
	github.com/quic-go/quic-go v0.59.1
	github.com/sirupsen/logrus v1.9.4
	github.com/urfave/cli/v2 v2.27.7
	github.com/vishvananda/netlink v1.3.0
	golang.org/x/crypto v0.51.0
	golang.org/x/net v0.54.0
	golang.org/x/sys v0.44.0
	golang.zx2c4.com/wireguard v0.0.0-20260522210424-ecfc5a8d5446
	gopkg.in/natefinch/lumberjack.v2 v2.2.1
	gopkg.in/yaml.v3 v3.0.1
```

### 测试入口

```bash
make test                              # 单元测试
make e2e                               # service 端到端（-tags e2e）
go test ./vpn/...                      # VPN 包（无需 root）
make vpn-docker-test                   # Docker VPN 集成
```

### 近期变更文件（git diff --name-only HEAD~1 HEAD 或工作区）

```
README.md
config/config.go
doc/pnet.md
main.go
pki/pki.go
security/bizidentity/identity.go
security/biztls/transport.go
service/member_sync.go
service/member_sync_types.go
service/node.go
service/peers.go
service/peers_ipc.go
service/peers_ipc_test.go
service/peers_run_test.go
service/run.go
```

### 关键协议 ID

| 协议 | 常量位置 |
|------|----------|
| `/pnet/tunnel/1.0.0` | `tunnel/tunnel.go:32` |
| `/pnet/vpn/1.0.0` | `vpn/protocol.go:11` |
<!-- AUTO-GENERATED:END -->
