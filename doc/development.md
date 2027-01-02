# pnet 开发指南

配置字段和部署示例见 [使用手册](pnet.md)。协议和运维细节见 [HTTP 隧道](httptun.md)、[VPN](vpn.md) 和 [证书入网](enroll.md)。

## 入口与命令

```
main.go          → urfave/cli：默认启动节点，注册 CLI 子命令
service.Run      → 加载配置、建 libp2p host、注册协议、启动代理与 VPN
cli/cert.go      → CA 签发、CSR、CRL、peerid 等证书工具
```

```bash
make pnet              # 编译 → ./bin/pnet
make test              # go test ./...
make e2e               # go test -tags e2e ./service
make vpn-docker-test   # Docker 集成 VPN 测试
```

## 架构（数据流）

```
配置 YAML → config.Load/Validate → service.Run
  → libp2p host (TCP+QUIC, mTLS/pki)
  → member_sync（注册/解析/配置同步）
  → tunnel.Service（/pnet/tunnel/1.0.0）
  → proxymgr（ftun/socks5/http/httptun/sni/ssh/vpn 热重载）
```

**改功能时优先定位的包**：

| 需求 | 先看 |
|------|------|
| 配置字段 / 校验 | `config/`, `configmerge/` |
| P2P 节点、注册、策略 | `service/node.go`, `service/member_sync.go` |
| 隧道拨号与 ACL | `tunnel/tunnel.go` |
| 证书与身份 | `pki/`, `security/bizidentity/`, `security/biztls/`, `security/certholder/`（可热替换的本机证书） |
| 入网 / 续期 / 吊销 | `enroll/`（server/client/join）, `service/enroll.go`, `service/crl.go`, `cli/enroll.go` |
| HTTP 隧道 | `httptun/`、`service/httptun.go`、`config/httptun.go` |
| 各类代理 | `service/ftun.go`, `socksproxy.go`, `httpproxy.go`, `sniproxy.go` |
| SSH 服务 | `service/sshsrv.go`, `service/virtnet.go` |
| 中继 | `relaysvc/`, `service/relay_tracker.go` |
| TUN VPN | `vpn/`, `service/vpn.go`, `config/vpn.go` |
| 代理生命周期 | `service/proxymgr.go`, `service/run.go` |

### VPN 模块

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

## 隔离 QUIC 本地联调

默认构建继续使用 `go.mod` 中固定的公开 fork。使用相邻的本地 fork 修改复测阶段三、四时，从 pnet 仓库根目录执行以下命令。第二个参数可选，指定输出时将联调二进制保留在该路径。

```bash
./script/test-local-connection-fork.sh ../go-libp2p
./script/test-local-connection-fork.sh ../go-libp2p ./bin/pnet-local-path
```

脚本创建并清理临时 `go.work`，在其中替换 `github.com/libp2p/go-libp2p`。它构建二进制，运行 fork 相关竞态套件、pnet 全包常规测试和本地 service 端到端竞态套件。默认构建使用仓库中的固定公开标签。检查固定标签兼容性可执行 `GOWORK=off go test ./...` 和 `GOWORK=off make e2e`。从 `v0.48.1-pnet.2` 起，固定标签支持隔离路径，相关端到端用例应全部执行。

pnet 1.9.0 使用 `github.com/mooeran/go-libp2p v0.48.1-pnet.2`，包含隔离 ALPN、指定连接开流、接收限制、内层证书读取和逐地址拨号事件。后续升级 fork 时应同步更新公开 `replace` 和 `go.sum`。本地测试需分别覆盖新标签双方、旧标签一侧、普通 QUIC 和原生 DCUtR。运行时通过可选接口判断能力，任一端缺少能力就安全降级，升级后的首次使用仍由本地开关控制。需要切回旧构建时，先关闭主动与接收能力，观察受管连接排空后再更换进程。

当前没有内置 `/metrics` HTTP 端点。进程内的 Prometheus 默认 registry 收集 `pnet_path_tasks_total`、`pnet_path_task_duration_seconds`、`pnet_path_queue_rejected_total`、`pnet_path_preference_hits_total`、`pnet_path_fallbacks_total`、`pnet_path_connections` 和 `pnet_path_drain_duration_seconds`。标签只使用固定的动作、来源、传输和结果类别。节点级决策、样本和回退原因在本机 Web UI 历史查看。
