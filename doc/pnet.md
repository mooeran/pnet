# pnet 使用手册

## 目录

1. [概述](#概述)
2. [架构](#架构)
3. [快速开始](#快速开始)
4. [证书体系](#证书体系)
5. [配置参考](#配置参考)
6. [部署模式](#部署模式)
7. [访问代理](#访问代理)
8. [虚拟端口 (virtnet)](#虚拟端口-virtnet)
9. [内置 SSH 服务](#内置-ssh-服务)
10. [中继服务](#中继服务)
11. [接入控制与吊销](#接入控制与吊销)
12. [命令参考](#命令参考)
13. [Docker 部署](#docker-部署)
14. [系统级 VPN (TUN)](vpn.md)
15. [节点自动入网 (enroll)](enroll.md)

---

## 概述

pnet 是一个基于 **libp2p** 的点对点隧道运行时。节点通过 mTLS 证书相互认证，经由 **命名服务节点** 解析对端地址后建立直连或中继连接，再通过隧道协议访问对端暴露的 **resource**（TCP/Unix socket）。

核心特性：

- **对等节点设计**：所有节点角色相同，均可提供命名注册、解析和配置分发服务。没有专属的 "center" 角色，任意节点都可以作为其他节点的 `boot_addrs` 上游。
- **mTLS 认证**：所有连接使用 CA 签发的 X.509 证书，不依赖 PKI 以外的任何中心化认证服务。
- **命名服务**：节点维护 peerName → (peerID, addrs) 的动态注册表，节点定期心跳刷新（TTL 90s，30s 刷新）。空 `boot_addrs` = 根节点（不向上游注册，只接受其他节点注册）。
- **配置同步**：配置 `config_sync_peer` 后，节点定期从指定节点拉取配置（`local-wins` 合并语义）。
- **隧道资源**：节点通过 `resources` 暴露 TCP / Unix socket / 虚拟端口，其他节点通过 `tunnel.Dial` 访问，支持 allow/deny 粒度的 ACL。
- **本地端口转发（ftun）**：监听本地 TCP 端口并将流量透明转发至远端 resource；也可用 `udp://host:port` 做固定目标的 UDP 转发，并可经 SOCKS5 出口。
- **代理网关**：内置 SOCKS5、HTTP CONNECT、SNI 三种代理模式；其中 SOCKS5 支持 TCP CONNECT 与 UDP ASSOCIATE，TCP CONNECT 可按 `*.pnet` 自动走 p2p，非 `*.pnet` UDP 目标直连，HTTP CONNECT 支持直连或转发到上游 SOCKS5，SNI 代理按显式路由转发。
- **虚拟端口 (virtnet)**：进程内虚拟监听端口，以 `@name` 寻址，不占用真实 TCP 端口。SSH 服务、ftun 目标等均可使用虚拟端口，实现 "无端口暴露" 访问。
- **内置 SSH 服务**：节点内建 SSH 服务器，支持公钥与密码认证、PTY 交互、命令执行、scp/rsync、端口转发（`-L`/`-R`/`-D`）。配合虚拟端口可做到 SSH 访问完全不暴露任何本机端口。
- **Circuit Relay**：任意节点可开启 relay service；其他节点在 `relay_peernames` 中配置中继后，自动预约 circuit-v2 slot 并将中继地址注册到命名服务，使 NAT 后节点可达。
- **解析代理（proxy resolve）**：若节点收到无法本地解析的 peername 查询，会向其配置的 `boot_addrs` 上游代理查询（最多 2 跳，防止环路）。

---

## 架构

```
 ┌─────────────────────────────────────┐
 │          boot node（根节点）         │
 │   boot_addrs: []（空=根节点）        │
 │   ┌───────────────────────────────┐ │
 │   │  命名注册表 (peerName→addrs)  │ │
 │   │  配置分发 (config_dir/)       │ │
 │   │  [可选] relay service         │ │
 │   └───────────────────────────────┘ │
 └────────────┬────────────────────────┘
              │ TCP/QUIC (mTLS)
     ┌────────┴────────┐
     │                 │
 ┌───▼────┐        ┌───▼────┐
 │ node A │        │ node B │
 │resource│◄──────►│ ftun   │
 │ echo   │ 隧道  │ socks5 │
 └────────┘        └────────┘
```

节点启动流程：

1. 加载配置，校验证书链
2. 建立 libp2p host（TCP + QUIC 双栈）
3. 若 `boot_addrs` 非空：向所有上游节点注册（registerProtocol），任一成功即可
4. 若配置 `config_sync_peer`：立即拉取一次远程配置并合并，之后定期同步
5. （若配置 `relay_peernames`）启动 relay tracker，预约中继 slot 并重新注册含中继地址
6. 启动 ftun / socks5 / http / sni 代理监听

---

## 快速开始

### 1. 生成 CA 证书并为根节点签发叶子证书

**第一步：生成 CA**

```bash
pnet cert gen-ca \
  --peername center \
  --group myorg \
  --days 3650 \
  --out-cert ca.crt \
  --out-key ca.key
```

**第二步：为根节点签发叶子证书**（推荐，CA 私钥可独立保管）

```bash
pnet cert issue \
  --peername center \
  --ca-cert ca.crt \
  --ca-key  ca.key \
  --out-key  center.key \
  --out-cert center.crt \
  --group myorg \
  --days 3650
```

输出 JSON 中的 `peerid` 即为根节点的 libp2p peerID，写入其他节点配置的 `boot_addrs` 时 `/p2p/` 后面必须使用这个值。若已有 `center.key` 文件，也可单独查询：

```bash
pnet cert peerid --key center.key
```

### 2. 为普通节点签发证书（推荐：一步完成）

使用 `cert issue` 命令，一次完成私钥生成 + CSR 构造 + 证书签发，无需手动处理中间文件：

```bash
pnet cert issue \
  --peername node1 \
  --ca-cert ca.crt \
  --ca-key  ca.key \
  --out-key  node1.key \
  --out-cert node1.crt \
  --group myorg \
  --days 365
```

输出 JSON 示例：

```json
{
  "peername": "node1",
  "peerid":   "12D3KooW...",
  "cert_file": "node1.crt",
  "key_file":  "node1.key"
}
```

如果需要保留 CSR 文件（例如离线签发场景），可以改用手动三步流程：

<details>
<summary>手动三步流程（keygen + csr + sign）</summary>

```bash
# 1. 生成节点私钥
pnet cert keygen --out node1.key

# 2. 生成 CSR
pnet cert csr \
  --key node1.key \
  --peername node1 \
  --group myorg \
  --out node1.csr

# 3. 用 CA 签发
pnet cert sign \
  --ca-cert ca.crt \
  --ca-key ca.key \
  --csr node1.csr \
  --days 365 \
  --out node1.crt
```

</details>

### 3. 验证证书

```bash
pnet cert verify \
  --cert node1.crt \
  --ca ca.crt \
  --key node1.key \
  --peername node1
```

### 4. 启动根节点（boot node）

根节点 `boot_addrs` 为空（不填或省略），表示它是最顶层节点，不向任何上游注册。根节点使用第1步签发的叶子证书（`center.crt/center.key`），CA 私钥（`ca.key`）签发完成后可离线保管。

```yaml
# center.yml
p2p:
  peername: center
  ca_files: [ca.crt]
  node_cert_file: center.crt
  node_key_file: center.key
  listen_addrs:
    - /ip4/0.0.0.0/tcp/4101
    - /ip4/0.0.0.0/udp/4101/quic-v1
  # 可选：存放各节点配置的目录（用于配置分发）
  # config_dir: /etc/pnet/node-configs/
```

```bash
pnet -c center.yml
```

可用 `--print-identity` 确认 peerID（不启动节点、不占用监听端口）：

```bash
pnet -c center.yml --print-identity
# 输出示例：
# peername=center
# peerid=<CENTER_PEER_ID>
```

### 5. 启动普通节点

`boot_addrs` 填入根节点的完整 multiaddr，`/p2p/` 后面必须是 **peerID**（libp2p 密钥哈希，以 `12D3KooW` 开头）：

```yaml
# node1.yml
p2p:
  peername: node1
  boot_addrs:
    - /ip4/<center-ip>/tcp/4101/p2p/<CENTER_PEER_ID>
  ca_files: [ca.crt]
  node_cert_file: node1.crt
  node_key_file: node1.key
  listen_addrs:
    - /ip4/0.0.0.0/tcp/4102
    - /ip4/0.0.0.0/udp/4102/quic-v1
  # 可选：从 center 节点定期同步配置
  # config_sync_peer: center

resources:
  - name: ssh
    type: tcp
    target: 127.0.0.1:22
```

> **向后兼容**：旧配置中的 `boot_addr`（单个字符串）在读取时自动转换为 `boot_addrs` 列表，仍然有效，新配置请使用 `boot_addrs`。

### 6. 多上游节点

`boot_addrs` 支持填写多个上游节点，注册时遍历所有，全部失败才报错：

```yaml
boot_addrs:
  - /ip4/10.0.0.1/tcp/4101/p2p/12D3KooW...
  - /ip4/10.0.0.2/tcp/4101/p2p/12D3KooW...
```

相同目标 PeerID 的条目会合并为一组并去重。每组共享 5 秒连接与同步预算，libp2p 在同时可用的候选之间排序和回退。节点已经连通时补充该组地址，并继续使用现有连接。排序沿用 libp2p 默认规则。同一 IP 和 TCP 端口同时配置裸 TCP 与 WS/WSS 时，WS/WSS 可能被折叠，可靠回退应使用不同端口或不冲突的地址。

---

## 证书体系

### 字段约定

| 字段 | 含义 |
|------|------|
| Subject CN | peername（节点名） |
| Organization | 分组名（groups），支持多值，用于分组级 ACL |
| X.509 扩展 `peerid` | 与私钥绑定的 libp2p peerID |

### CA 特殊性

CA 证书仅用于签发和验证节点证书，**不作为节点自身的运行证书**。根节点应使用由 CA 签发的叶子证书（`center.crt/center.key`）作为 `node_cert_file`/`node_key_file`，CA 私钥（`ca.key`）签发完成后可离线保管，降低泄露风险。

叶子节点证书嵌入 peerID 和 peername 的自定义 OID 扩展；若直接使用 CA cert 作为节点证书（旧做法），由于 CA cert 无 OID 扩展，peername 从 Subject CN 读取、peerID 从公钥派生，功能上仍然正常，但安全隔离较差（CA 签名私钥 = 节点运行身份）。

### 证书命令速查

```bash
# 生成 CA
pnet cert gen-ca --peername <name> --out-cert ca.crt --out-key ca.key

# ★ 为根节点签发叶子证书（推荐，CA 私钥之后可离线保管）
pnet cert issue \
  --peername center --group <group> --days 3650 \
  --ca-cert ca.crt --ca-key ca.key \
  --out-key center.key --out-cert center.crt

# ★ 一步签发普通节点证书（推荐）
pnet cert issue \
  --peername <name> --group <group> --days 365 \
  --ca-cert ca.crt --ca-key ca.key \
  --out-key node.key --out-cert node.crt

# 生成节点私钥（单步，离线流程使用）
pnet cert keygen --out node.key

# 查看私钥对应 peerID
pnet cert peerid --key node.key

# 生成 CSR（离线流程使用）
pnet cert csr --key node.key --peername <name> --group <group> --out node.csr

# 用 CA 签发 CSR（离线流程使用）
pnet cert sign --ca-cert ca.crt --ca-key ca.key --csr node.csr --out node.crt --days 365

# 检查证书信息（含 peerid 字段）
pnet cert inspect --cert node.crt

# 验证证书链 + CRL + peerID 绑定
pnet cert verify --cert node.crt --ca ca.crt [--crl node.crl] [--key node.key] [--peername node1]

# 生成 CRL（吊销证书）
pnet cert gen-crl --ca-cert ca.crt --ca-key ca.key \
  --serial <十进制序列号> --out revoked.crl

# 检查证书是否被 CRL 吊销
pnet cert crl-check --cert node.crt --crl revoked.crl
```

---

## 配置参考

### 完整配置示例

```yaml
p2p:
  # 节点名称，必须与证书 Subject CN 一致
  peername: node1

  # 上游节点地址列表（空列表 = 根节点，不向上游注册）
  # 每条必须是完整 libp2p multiaddr，/p2p/ 后面必须是 peerID（12D3KooW...）
  boot_addrs:
    - /ip4/<center-ip>/tcp/4101/p2p/<CENTER_PEER_ID>

  # 配置同步对端的 peername（留空则不拉取远程配置）
  # 该节点必须通过 boot_addrs 可达，且其 config_dir 中有对应本节点的配置文件
  config_sync_peer: center

  # CA 证书（可多个，支持证书轮换）
  ca_files:
    - /etc/pnet/ca.crt

  # 本节点证书与私钥
  node_cert_file: /etc/pnet/node1.crt
  node_key_file:  /etc/pnet/node1.key

  # 监听地址（默认 TCP 4101 + QUIC 4101/udp）
  listen_addrs:
    - /ip4/0.0.0.0/tcp/4102
    - /ip4/0.0.0.0/udp/4102/quic-v1

  # 每个 peer 的目标并发 stream 预算。
  # pnet 会用它统一派生协议资源限额，并同步抬高 QUIC transport 上限，
  # 避免 QUIC 比 TCP 更早撞限。
  streams_per_peer: 1024
  # 整个 libp2p host 每个方向的 stream 下限；总量自动为该值的 2 倍。
  # 省略或设为 0 时继续使用 libp2p 根据内存自动缩放的默认值。
  system_streams: 4096
  # tunnel 无流量时的分级回收策略。正常时容忍 CDN 短暂中断；
  # 并发达到 70% / 90% 后缩短超时。达到 90% 或新建 stream 撞限时，
  # pnet 还会在同一 peer、同一方向内回收最老且连续 30 秒无数据的连接。
  tunnel_idle_timeout: 10m
  tunnel_idle_pressure_timeout: 2m
  tunnel_idle_critical_timeout: 1m
  tunnel_idle_pressure_ratio: 0.70
  tunnel_idle_critical_ratio: 0.90

  # 中继节点名称列表（配置后自动预约 circuit-relay slot 并公告地址）
  relay_peernames:
    - center

  # 接入策略（配置后对本节点生效；配合 config_dir 可通过配置同步让其他节点也生效）
  policy:
    denied_peernames: []
    denied_groups: []
    crl_files:
      - /etc/pnet/revoked.crl

  # Relay 服务（任意节点均可开启；配置了 relay_peernames 的节点会自动向其预约 slot）
  relay_service:
    enabled: false
    reservation_ttl: 24h
    max_reservations: 1024
    max_circuits: 512
    max_reservations_per_ip: 64
    max_reservations_per_asn: 256
    buffer_size: 32768
    duration_limit: 240h
    data_limit_mib: 102400

  # 配置分发目录（仅根节点/配置分发节点需填）
  # 目录下 <peername>.yml 会在对应节点发起 config 请求时返回
  config_dir: /etc/pnet/node-configs/

# 暴露给其他节点访问的资源
resources:
  - name: postgres
    type: tcp
    target: 127.0.0.1:5432
    allowed_peernames: [app-server]  # 留空=全放行

  - name: redis
    type: tcp
    target: /run/redis/redis.sock    # Unix socket
    deny_peernames: [untrusted]

  - name: ssh
    type: virt                       # 虚拟端口（配合 ssh_service.listen: "@ssh"）
    target: "@ssh"

# 本地端口转发（将本机端口映射到远端资源）
ftun:
  - listen: 127.0.0.1:15432
    target: $db-node/postgres        # $<peername>/<resourcename>

  - listen: 127.0.0.1:16379
    target: $cache-node/redis

  # 也支持直接 TCP 转发（无 p2p，单纯端口转发）
  - listen: 127.0.0.1:18080
    target: 10.0.0.2:8080

  # UDP 转发：listen 使用 udp:// 前缀，target 必须是 host:port
  - listen: udp://127.0.0.1:5353
    target: 1.1.1.1:53

# SOCKS5 代理（*.pnet 走 p2p，其余直连）
socks5:
  enabled: true
  listen: 127.0.0.1:1080
  # 两者都填写后只接受用户名密码。留空则只接受无认证。
  # username: alice
  # password: replace-with-a-secret
  # 经另一个 pnet SOCKS5 出口转发 TCP 和 UDP。upstream 可以是 host:port、@虚拟端口或 $peer/resource。
  # upstream: "@exit-socks"
  # upstream_username: exit
  # upstream_password: replace-with-the-exit-secret

# HTTP 代理（支持普通 HTTP 转发和 CONNECT，可选上游 SOCKS5）
http_proxy:
  enabled: true
  listen: 127.0.0.1:8080
  # 可选：把 HTTP/CONNECT 目标经上游 SOCKS5 转发
  # 支持 "host:port"、"@name"、"$peer_name/resource_name"
  socks5_proxy: 127.0.0.1:1080

# HTTP 反向代理（按 Host + 路径正则路由到后端）
reverse_proxy:
  enabled: false
  listen: 127.0.0.1:18080
  routes:
    "*":
      - path: "^/api/"
        target: "/api/"
        backends:
          - "127.0.0.1:8080"
        # 可选路由日志；仅记录不含 query 的请求行和安全头白名单，文件强制为 0600。
        # log_file: /var/log/pnet/reverse-api.log
      # HTTPS 后端（自签/内网证书）
      - path: "^/internal/"
        target: "/"
        tls_backend: true
        tls_insecure_skip_verify: true
        backends:
          - "127.0.0.1:8443"
      # HTTPS 后端（私有 CA 校验）
      - path: "^/secure/"
        target: "/"
        tls_backend: true
        tls_cert: /etc/certs/internal-ca.pem
        backends:
          - "backend.internal:443"
  # backends 支持 host:port、Unix socket、@virtual、$peer/resource
  # tls_backend 为 true 时在已有连接上再做 TLS 握手（HTTP 与 WebSocket 均支持）
  # tls_insecure_skip_verify 与 tls_cert 互斥；均未设置时使用系统根 CA 校验

# @虚拟端口的单方向缓冲。默认 262144；
# 每条虚拟连接最多占用约 buffer_size * 2，需结合最大并发评估，修改后需重启。
virtual_network:
  buffer_size: 262144

# HTTP 隧道客户端（HTTPS 默认后台探测 HTTP/3，其余请求由 TLS 协商 HTTP/2 或 HTTP/1.1）
httptun:
  enabled: true
  clients:
    - name: remote-db
      listen: 127.0.0.1:25432  # 也支持 Unix socket（/path 或 unix:///path）和进程内 @name
      server_url: https://tunnel.example.com
      tunnel_path: /_tunnel/db
      target: 127.0.0.1:5432  # 也支持服务端 allow_targets 中允许的 @虚拟端口
      enable_http3: true
      # 默认 session。HTTP/2 和 HTTP/3 每个会话独立握手，到入口的业务连接数等于会话数。
      # HTTP/1.1 的短请求使用专属连接，空闲回收后按需重连。每条下行 GET 另外建连。
      # shared 可节省握手，但共享连接故障会影响其承载的所有会话。
      connection_sharing: session
      # 上行 POST 请求体上限，默认 1 MiB。
      max_upload_size: 1048576

# httptun 服务端可设 max_upload_size、rotate_interval（默认 75s）与 upload_timeout。
# upload_timeout 默认 20s，大于零且不超过 10m，限制 AUTH 校验通过后读取剩余上行请求体。
# 客户端上行取两端 max_upload_size 的较小值。

# SNI TCP 代理（根据 TLS SNI 路由）
sni_proxy:
  enabled: false
  listen: 0.0.0.0:8443
  # listen 也支持 "@name" 虚拟端口和 Unix socket
  # 可选：给所有 TLS 终止路由提供默认 TLS / mTLS 配置
  # tls_cert: /etc/certs/default.crt
  # tls_key: /etc/certs/default.key
  # tls_client_ca: /etc/certs/client-root-ca.crt  # 仅对 plain_backend/tls_bridge 路由生效
  # 未匹配到 route 时会直接拒绝连接，不会默认透传到 sni:443
  routes: []
    # 示例：TLS passthrough 到自定义端口（后端自己处理 TLS）
    # - sni: "db.example.com"
    #   backend: "192.168.1.10:5432"
    # 示例：转发到虚拟端口
    # - sni: "virt.example.com"
    #   backend: "@local-tls"
    # 示例：显式转发到远端节点资源
    # - sni: "db.example.com"
    #   backend: "$prod-db/mysql"
    # 示例：TLS 终止 + 转发到普通 HTTP 后端（每个 SNI 独立配置证书）
    # - sni: "app.example.com"
    #   backend: "127.0.0.1:3000"
    #   plain_backend: true   # pnet 完成 TLS 握手，后端收到明文
    #   tls_cert: /etc/certs/app.crt
    #   tls_key:  /etc/certs/app.key
    #   tls_client_ca: /etc/certs/client-root-ca.crt  # 可选：开启 mTLS，校验客户端证书
    # - sni: "api.example.com"
    #   backend: "127.0.0.1:4000"
    #   tls_bridge: true      # pnet 终止前端 TLS，再用 TLS 连后端
    #   tls_cert: /etc/certs/api.crt  # 不同域名使用不同证书
    #   tls_key:  /etc/certs/api.key

# 内置 SSH 服务
ssh_service:
  enabled: false
  # 监听地址；支持 "@name" 虚拟端口（推荐，不占用真实 TCP）
  listen: "@ssh"
  # 可选：额外的 SSH host key 文件（默认使用 node_key_file）
  host_keys: []
  users:
    - user: alice
      # bcrypt hash（cost >= 10）；留空则禁用密码登录，推荐优先使用 auth_keys
      password: ""
      auth_keys:
        - "ssh-ed25519 AAAA... user@host"

# 内置 Web UI 管理面板（单二进制 go:embed，默认关闭）
web_ui:
  enabled: false
  # 监听地址；支持 TCP (默认 127.0.0.1:8090)、Unix socket (/path 或 unix:///path)、或虚拟端口 (@webui)
  listen: "127.0.0.1:8090"
  # 启用时 password_hash 与 token 至少配置一项（可用 `pnet webui hash-password` / `pnet webui gen-token` 生成）
  password_hash: ""
  token: ""
  # 登录会话有效期，默认 24h
  session_ttl: "24h"
```

### HTTP 隧道客户端边缘优选

| `httptun.clients[]` 字段 | 说明 |
| --- | --- |
| `edge_prefer` | 默认关闭。开启时要求 `server_url` 使用 HTTPS 域名，并且 `socks5_proxy` 为空。探测的 `HEAD {tunnel_path}/open` 必须到达 pnet 并返回 405。TCP 和 QUIC 使用同一个优选 IP，TLS SNI 与 HTTP Host 保持原域名。 |
| `edge_ips` | 可选，最多 8 个 IPv4 地址。开启优选且未配置地址时，进程启动后在后台直连 Cloudflare 公开接口拉取一次 IPv4 网段，5 秒超时或失败时使用内置 15 段。指定地址时跳过网段拉取和抽样。 |
| `connection_sharing` | 默认为 `session`，每个会话在建立时锁定当时的边缘 IP 或 DNS 路径，下行轮换及 HTTP/3 回落 TCP 时继续使用。`shared` 在新建底层连接时读取当前边缘 IP。 |

### 在 Web UI 查看节点之间的连接

在「节点」页找到 A，点「查看连接」，再搜索 B 的节点名或 PeerID。打开「两端详情」可以分别读取 A、B 的快照。页面按连接配对，并显示各侧采集时间、缺失原因和无法配对的记录。列表摘要只表示观察者看到哪些连接。

- `A → B` 表示 A 主动连接 B。`A ← R ← B` 表示 B 通过 R 向 A 发起连接。箭头表示建连方向，连接建立后可以双向传输。无法识别中继名称时显示缩短的 PeerID 或「中继节点」。
- 每条连接分别展示实连地址、外层 WS/WSS、节点 mTLS、Limited 状态、当前协议流和已接通业务。WSS 经反向代理终止后转接 WS 时，两端报告可能不同。公告候选、peerstore、阶段性拨号记录与实际流分别显示。
- 原生 DCUtR 事件按节点对记录。没有事件时显示历史未知。查询远端本身可能产生连接和诊断流。点「刷新」重新采集。

查看本机连接只需登录 Web UI。远程查询要求 Web UI 所在节点的证书带有 `config-admin` 角色，且目标节点允许其使用 `control` 能力。目标节点须支持 `/pnet/connections/1.0.0`，无需开启 Web UI。无法查询远端时，可从本机查看与该节点的连接。

### 探测与优化新业务流

```yaml
p2p:
  connection_diagnostics: true
  path_optimization:
    enabled: false
    accept: false
    mode: off
```

| 字段 | 行为 |
| --- | --- |
| `connection_diagnostics` | 默认采集配对和原生 DCUtR 事件。设为 `false` 并重启后只保留基础快照、流证据和单端诊断。 |
| `path_optimization.enabled` | 允许本机证书含 `config-admin` 的节点主动操作。Web 手动操作另需登录。 |
| `path_optimization.accept` | 在本机 QUIC 监听上开启隔离会话接收。接收端可使用普通节点证书，发起端必须拥有 `config-admin`，并通过接收端的入站与 `control` ACL。 |
| `path_optimization.mode` | `off` 默认只允许显式开启后的手动操作。 `observe` 只记录自动条件。 `auto` 允许后台比较和为新流提交偏好。 |
| `path_optimization.peers` | 可选，以完整 PeerID 为键。 `allow_private: true` 允许该节点的私网 IP。 `allow_addrs` 可把合格端点进一步限制到精确交集。填写带 IP、非零 UDP 端口和 `/quic-v1` 的 multiaddr，省略 `/p2p` 后缀。 |

主动路径只采用同一身份的本地 boot 地址或最新有效的签名公告。公网 QUIC 公告可单独作为候选。DNS、回环、链路本地、特殊用途地址及指向本机的地址不参与。接收端 UDP 端口变更后应发布新签名公告，由发起端在去抖和退避之后重新评估。签名证明公告来源。错误端点仍可能在身份校验前收到握手。VPN 启用时 Linux 复查实际路由，其他平台无法确认绕过 TUN 时跳过。

只有从本机观察该 peer 时才会看到操作入口。「只探测 QUIC」完成同连接的身份验证和测量后释放连接。「优化新流」用近期确实承载本机出站业务的基线做比较，两窗都达到中位 RTT 绝对与相对收益且尾样本合格才设偏好。「已命中」等首次成功建立的新隧道或 VPN 会话确认。现存业务继续使用原连接，控制流沿用原生选路。任务和测量保存在本机内存。

「恢复默认」停止该 peer 的自动选优并排空该节点持有的受管连接。「恢复自动」解除本次运行内的暂停。Unix 可修改主配置后向运行中的进程发送 `SIGHUP`，仅重读 `path_optimization`，进程继续运行。 `mode: off` 撤销自动偏好， `enabled: false` 停止本机主动任务并撤销手动和自动偏好， `accept: false` 停止接收新业务并通知发起端。首次开启接收能力需要随 QUIC 监听启动，`accept: true` 启动后可用信号暂时关闭或恢复。Windows 使用重启应用本地配置。证书撤销或 ACL 拒绝按安全策略清退。

pnet 1.9.0 的标准构建支持连接诊断、boot 分组、手动探测和自动优化。隔离探测需要双方都支持该功能。若对端未升级或未开启接收，仍可使用普通连接。开发联调步骤见 [开发说明](development.md#隔离-quic-本地联调)。

### 下载当前可执行文件

Web UI 开启后，`GET /api/v1/binary` 返回本进程正在运行的 pnet 可执行文件，不需要登录。

在新机器上拉取与这台节点相同的程序：

```bash
curl -fL http://127.0.0.1:8090/api/v1/binary -o pnet
chmod +x pnet
```

Linux 从 `/proc/self/exe` 读取当前进程镜像。其它系统打开启动该进程的可执行文件。响应文件名是该路径的基名（例如 `pnet`、`pnet.exe`），只保留字母、数字、`.`、`_`、`-`。支持 `Range`，便于中断后继续下载。

### 监听地址格式

| 格式 | 说明 |
|------|------|
| `/ip4/0.0.0.0/tcp/4101` | TCP IPv4 |
| `/ip6/::/tcp/4101` | TCP IPv6 |
| `/ip4/0.0.0.0/udp/4101/quic-v1` | QUIC-v1 |
| `/ip4/0.0.0.0/tcp/4101/ws` | WebSocket |
| `/ip4/0.0.0.0/tcp/4101/wss` | WebSocket over TLS |
| `/ip4/0.0.0.0/tcp/4101/ws/http-path/my%2Fpath` | WebSocket，HTTP 路径为 `/my/path`（`http-path` 值按 URL 编码，斜杠写 `%2F`） |

WebSocket 地址可附加 `/http-path/<encoded>` 指定 HTTP 升级路径，便于与反向代理/CDN 按路径分流或与其它 Web 服务共用 443 端口。路径会随 `listen_addrs`、`external_addrs`、`boot_addrs` 及命名服务注册表传播；对端拨号时需使用相同路径。

### 资源类型 (resource type)

| type | target 格式 | 说明 |
|------|-------------|------|
| `tcp` | `host:port` 或 `/path/to.sock` | TCP 或 Unix socket |
| `unix` | `/path/to.sock` | Unix domain socket（与 `tcp` 等价，显式声明） |
| `virt` | `@name` | 虚拟端口（进程内，不占真实端口） |

### 资源 (resource) ACL 优先级

1. `deny_peernames` / `deny_groups`：命中即拒绝（优先级最高）
2. `allowed_peernames` / `allowed_groups`：两个列表均为空 → 全放行；有值 → 仅命中者放行
3. 未命中 allowed → 拒绝

---

## 部署模式

### 模式一：双节点直连

```
node-A（暴露资源）←──── boot-node（命名服务）────► node-B（通过 ftun 访问）
```

两个节点都向同一个 boot-node 注册。node-B 通过 `ftun` 把本地端口映射到 node-A 的资源。boot-node 本身不需要特殊配置，只需 `boot_addrs` 为空（省略即可）。

**boot-node（center.yml）**：
```yaml
p2p:
  peername: center
  ca_files: [ca.crt]
  node_cert_file: center.crt
  node_key_file: center.key
  listen_addrs:
    - /ip4/0.0.0.0/tcp/4101
```

**node-A（node-a.yml）**：
```yaml
p2p:
  peername: node-a
  boot_addrs:
    - /ip4/<boot-ip>/tcp/4101/p2p/12D3KooW...
  ca_files: [ca.crt]
  node_cert_file: node-a.crt
  node_key_file: node-a.key
  listen_addrs: [/ip4/0.0.0.0/tcp/4102]
resources:
  - name: db
    type: tcp
    target: 127.0.0.1:5432
```

**node-B（node-b.yml）**：
```yaml
p2p:
  peername: node-b
  boot_addrs:
    - /ip4/<boot-ip>/tcp/4101/p2p/12D3KooW...
  ca_files: [ca.crt]
  node_cert_file: node-b.crt
  node_key_file: node-b.key
  listen_addrs: [/ip4/0.0.0.0/tcp/4103]
ftun:
  - listen: 127.0.0.1:15432
    target: $node-a/db
```

### 模式二：NAT 穿透（relay）

当 node-A 在 NAT 后无直接公网地址时，由 boot-node 同时充当 relay：

```yaml
# center.yml 增加
p2p:
  relay_service:
    enabled: true
```

```yaml
# node-a.yml 增加
p2p:
  relay_peernames: [center]   # node-A 向 center 预约 relay slot
```

node-A 启动后，relay tracker 自动：
1. 向 center 预约 circuit-v2 slot
2. 将 `/ip4/.../p2p/<center-id>/p2p-circuit` 中继地址注册到 center 命名表
3. node-B 解析 node-A 时即可得到中继地址并通过 relay 访问

### 模式三：配置分发（config_dir + config_sync_peer）

boot-node 设置 `config_dir`，目录下放置各节点的配置补丁文件（`<peername>.yml`）。普通节点设置 `config_sync_peer` 后，定期从 boot-node 拉取并合并配置（local-wins 语义）。

**boot-node（center.yml）**：
```yaml
p2p:
  peername: center
  config_dir: /etc/pnet/node-configs/
  # ...
```

**/etc/pnet/node-configs/node1.yml**（下发给 node1 的补丁）：
```yaml
ftun:
  - listen: 127.0.0.1:15432
    target: $db-node/postgres
```

**node1.yml**：
```yaml
p2p:
  peername: node1
  boot_addrs:
    - /ip4/<center-ip>/tcp/4101/p2p/12D3KooW...
  config_sync_peer: center
  # ...
```

### 模式四：全流量代理

在工作机上启动 pnet + SOCKS5：

```yaml
socks5:
  enabled: true
  listen: 127.0.0.1:1080
```

配置浏览器/系统代理指向 `127.0.0.1:1080`。访问 `<peername>.pnet:<port>` 时 pnet 自动解析 peername 并通过 p2p 隧道访问对应资源。

---

## 访问代理

### SOCKS5

单节点可以用 `socks5.listeners` 为多个 httptun 客户端分别提供本地 TCP 和 UDP 入口。每项的 `upstream` 对应一个 `httptun.clients[].listen`，例如：

```yaml
socks5:
  enabled: true
  listeners:
    - listen: 127.0.0.1:1081
      upstream: "@exit-a"
    - listen: 127.0.0.1:1082
      upstream: "@exit-b"
    - listen: 127.0.0.1:1083
      upstream: "@exit-c"
```

列表非空，每项必须填写唯一的 `listen`，可分别设置下述认证和上游参数。使用列表时，`socks5` 下只保留 `enabled` 和 `listeners`。原单入口配置继续可用。本地已启用的 SOCKS5 配置整体优先于远程配置。热重载时任一入口启动失败会关闭本轮新建的入口并尝试恢复原配置。

- 监听：`127.0.0.1:1080`（默认）
- 认证：`username` 与 `password` 都留空时只接受无认证。两者都填写后只接受 RFC 1929 用户名密码。只填其中一项会导致配置校验失败。两项各 1–255 字节，用户名首尾不能有空白，密码按客户端发送的原始字节比较
- 路由规则：TCP CONNECT 目标主机以 `.pnet` 结尾 → p2p 隧道；配置了 `upstream` 时，其余 TCP 和 UDP 经该上游 SOCKS5 转发；否则直接拨号。UDP `.pnet` 目标不支持
- 未配置 `upstream` 时，UDP ASSOCIATE 使用独立 UDP 套接字。监听地址是 `@虚拟端口` 或 Unix socket 时，这个套接字绑在 `127.0.0.1`，只对本机客户端可达
- 配置 `upstream` 后，客户端仍按 RFC 1928 把数据报发到本机 UDP 口。pnet 把这些数据报封装进一条到上游的 TCP 连接，由上游发出真正的 UDP，并把响应原路送回。一条 UDP ASSOCIATE 共用这一条上游连接。配置了 `upstream` 的监听器拒绝入站 UDP over TCP 帧模式请求，因此接收该模式的出口监听器必须省略 `upstream`。经 httptun 使用时，把 httptun 客户端 `listen` 设成同一个 `@name`，`target` 指向上游的 SOCKS 虚拟端口
- 主机名格式：`<peername>.pnet` 或 `<peername>.<resourcename>.pnet`
- 固定域名 `host.pnet` → 当前默认网关 IP（Docker/WSL 访问宿主机），经本代理或 ftun 拨号时自动替换

### HTTP

- 监听：`127.0.0.1:8080`（默认）
- 支持普通 HTTP 转发和 CONNECT 隧道
- 路由规则：默认直接 TCP 拨号；配置 `http_proxy.socks5_proxy` 后通过上游 SOCKS5 拨号
- 适合配置为系统 HTTP 代理或 curl/wget 的 `http_proxy`

### HTTP 反向代理（reverse_proxy）

- 监听：`127.0.0.1:18080`（默认）
- 按请求 `Host`（支持 `*` 精确匹配、`~` 正则）与 `path` 正则匹配路由
- 支持路径重写（`target`）、请求头增删（`over_headers` / `remove_headers`）、多后端轮询、WebSocket 与 H2C
- 后端地址支持 `host:port`、Unix socket、`@virtual`、`$peer/resource`

**HTTPS 后端**（`tls_backend: true`）在拨号后发起 TLS 握手，适用于后端只提供 HTTPS 的场景：

| `tls_cert` | `tls_insecure_skip_verify` | 行为 |
|------------|----------------------------|------|
| 未设置 | `true` | 跳过证书校验（自签/内网） |
| 设置 PEM | 未设置 | 用 `tls_cert` 作为 CA 校验后端 |
| 未设置 | 未设置 | 使用系统根 CA 校验 |

`tls_insecure_skip_verify` 与 `tls_cert` 不能同时设置。TLS SNI 默认取发往后端的 `Host`（可用 `over_headers: Host=...` 覆盖）。

### SNI 代理

- 监听：`0.0.0.0:8443`（默认）
- 根据 TLS ClientHello 中的 SNI 字段路由，无需解密流量
- 适合反向代理场景：将不同域名的 TLS 流量分发到不同内网节点

### ftun 端口转发

最简单的访问方式，本地端口 → 远端资源，对应用完全透明：

```yaml
ftun:
  - listen: 127.0.0.1:15432
    target: $db-prod/postgres
```

之后直接 `psql -h 127.0.0.1 -p 15432` 即可。

访问宿主机（Docker / WSL2 等动态网关环境）时，可将目标写成 `host.pnet:port`，pnet 在进程内拨号前替换为当前默认网关 IP：

```yaml
ftun:
  - listen: 127.0.0.1:3000
    target: host.pnet:3000
```

或经 SOCKS5：`curl --proxy socks5://127.0.0.1:1080 http://host.pnet:3000`。须走 pnet 代理或 ftun；无额外配置，始终启用。

UDP 转发把 `listen` 写成 `udp://host:port`，`target` 必须是固定的 `host:port`。每个客户端地址对应一条会话，空闲 60 秒后回收。`socks5_proxy` 的地址格式与 TCP 相同：`host:port` 走标准 SOCKS5 UDP ASSOCIATE；`@name` 或 `$peer/resource` 走 pnet 的 UDP-over-TCP。隧道 resource 仍只承载 TCP / Unix / 虚拟端口，因此访问对端可达的 UDP 服务时，在对端把 SOCKS5 暴露成 resource，本端把 `socks5_proxy` 指到该 resource。出口 SOCKS5 须省略 `upstream`，否则会拒绝 UDP-over-TCP。UDP 目标不能写 `$peer/resource` 或 `*.pnet`（宿主机别名 `host.pnet` 除外）。

```yaml
# 对端
socks5:
  enabled: true
  listen: "@socks"
resources:
  - name: socks
    type: virt
    target: "@socks"

# 本端：把本地 UDP 转到对端看到的 127.0.0.1:53
ftun:
  - listen: udp://127.0.0.1:5353
    target: 127.0.0.1:53
    socks5_proxy: $exit-node/socks
```

---

## 虚拟端口 (virtnet)

虚拟端口是进程内的虚拟监听/拨号机制，以 `@name` 形式寻址，不占用任何真实 TCP 端口。它适合在同一个 pnet 节点内部把多个服务连接在一起，无需为每个服务暴露额外的本机端口。

### 使用场景

- **SSH 服务无端口暴露**：SSH 服务监听 `@ssh`，通过 p2p 资源暴露，外部完全不可见。
- **ftun 虚拟监听**：`ftun.listen: "@myservice"` 配合其他代理实现内部转发链。
- **ftun 虚拟目标**：`ftun.target: "@localservice"` 将远端隧道流量转发到进程内服务。

### 地址格式

| 格式 | 含义 |
|------|------|
| `@ssh` | 虚拟端口，名称为 `ssh` |
| `@myservice` | 虚拟端口，名称为 `myservice` |
| `host:port` | 普通 TCP（非虚拟） |
| `/path/to.sock` | Unix socket（非虚拟） |

### 完整示例：SSH 服务 + 虚拟端口

**远端节点（被访问方）配置**：

```yaml
ssh_service:
  enabled: true
  listen: "@ssh"          # 监听虚拟端口，不暴露任何 TCP 端口
  users:
    - user: admin
      password: "<bcrypt-hash-for-mypassword>"
      auth_keys:
        - "ssh-ed25519 AAAA... user@host"

resources:
  - name: ssh
    type: virt
    target: "@ssh"        # 把虚拟端口暴露为 p2p resource
    allowed_peernames: [laptop]
```

**本地节点（访问方）配置**：

```yaml
ftun:
  - listen: "127.0.0.1:2222"
    target: "$remote-node/ssh"  # 通过 p2p 隧道访问远端虚拟 SSH 端口
```

之后直接 `ssh -p 2222 admin@127.0.0.1` 即可访问远端节点的 SSH 服务，全程无需在远端暴露任何真实端口。

---

## 内置 SSH 服务

pnet 节点内建完整的 SSH 服务器，适合在 NAT 后或防火墙受限环境中通过 p2p 隧道访问节点 shell。

### 功能列表

| 功能 | 支持 | 说明 |
|------|------|------|
| 公钥认证 | ✅ | OpenSSH `authorized_keys` 格式行 |
| 密码认证 | ✅ | bcrypt（cost >= 10） |
| PTY 交互 shell | ✅ | bash（优先）/ sh |
| 非交互命令执行 | ✅ | `ssh host cmd args...` |
| scp 文件传输 | ✅ | 依赖非 PTY 命令路径 |
| rsync | ✅ | 依赖非 PTY 命令路径 |
| sftp | ✅ | 需要目标节点安装 `sftp-server` |
| SSH agent 转发 | ✅ | `ssh -A` |
| 本地端口转发 (`-L`) | ✅ | |
| 远程端口转发 (`-R`) | ✅ | |
| 动态转发 SOCKS5 (`-D`) | ✅ | |
| 虚拟端口监听 (`@name`) | ✅ | 不暴露真实 TCP 端口 |

### 配置说明

```yaml
ssh_service:
  enabled: true

  # 监听地址。支持：
  #   "127.0.0.1:2222"  — 真实 TCP 端口（仅本机可访问）
  #   "0.0.0.0:2222"    — 真实 TCP 端口（网络可访问，谨慎使用）
  #   "@ssh"            — 虚拟端口（推荐，配合 type:virt 资源暴露）
  # 默认值："127.0.0.1:2222"
  listen: "@ssh"

  # SSH host key 文件列表（PEM 格式 ECDSA/Ed25519/RSA 私钥）。
  # 留空时默认使用 node_key_file，指纹与节点身份绑定，重启不变。
  host_keys: []

  users:
    - user: alice
      # bcrypt hash，cost 必须至少为 10。以下命令需要 Apache htpasswd：
      # htpasswd -bnBC 12 "" 'your-password' | tr -d ':\n'
      # 留空表示该用户不允许密码登录。
      password: "<paste-bcrypt-hash-here>"

      # OpenSSH authorized_keys 格式的公钥行列表（每行一把公钥）
      auth_keys:
        - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5... user@laptop"
        - "ssh-rsa AAAAB3NzaC1yc2EAAA... backup-key"

    - user: bob
      auth_keys:
        - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5... bob@workstation"
```

> **注意**：密码不再与用户名拼接，也不接受旧 MD5 值。可用
> `htpasswd -bnBC 12 "" 'your-password' | tr -d ':\n'` 生成 bcrypt hash；生产环境优先使用公钥认证。

### host key 说明

- 默认使用节点的 `node_key_file`（pnet mTLS 私钥）作为 SSH host key。
  - 优点：重启/升级后 host key 不变，不会触发客户端 `WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED`。
  - 若需要专用 host key（如 RSA 算法），在 `host_keys` 中指定独立文件。
- 支持多个 host key，实现算法多样性（Ed25519 + RSA 等）。

### 连接示例

假设 `127.0.0.1:2222` 通过 ftun 转发到远端节点 SSH 服务：

```bash
# 交互式 shell
ssh -p 2222 admin@127.0.0.1

# 执行命令
ssh -p 2222 admin@127.0.0.1 "df -h"

# scp 上传
scp -P 2222 local.txt admin@127.0.0.1:/tmp/

# scp 下载
scp -P 2222 admin@127.0.0.1:/tmp/remote.txt ./

# rsync（需远端有 rsync 命令）
rsync -avz -e 'ssh -p 2222' ./src/ admin@127.0.0.1:/dst/

# sftp（需远端有 sftp-server，通常在 /usr/lib/openssh/sftp-server）
sftp -P 2222 admin@127.0.0.1

# 本地端口转发：将本机 8080 转发到远端 127.0.0.1:80
ssh -p 2222 -L 8080:127.0.0.1:80 -N admin@127.0.0.1

# 动态 SOCKS5 代理
ssh -p 2222 -D 1080 -N admin@127.0.0.1
```

---

## 中继服务

### 开启任意节点作为中继

```yaml
# center.yml
p2p:
  relay_service:
    enabled: true
    reservation_ttl: 24h       # 单次预约有效期
    max_reservations: 1024     # 最大并发预约数
    max_circuits: 512          # 最大并发中继电路数
    data_limit_mib: 102400     # 单电路数据上限 100 GiB
```

### 客户端配置

```yaml
p2p:
  relay_peernames:
    - center       # 或其他已开启 relay_service 的节点名
```

pnet 启动后 relay tracker 会：
- 立即执行一次预约
- 每 5 分钟续约
- 配置合并后立即重新预约（不等 5 分钟）

---

## 接入控制与吊销

### 全局 ACL（`config_dir/_acl.yml`，接收端强制校验）

在 `config-admin` 控制节点的 `p2p.config_dir` 下放置 `_acl.yml`（或通过 Web UI「配置编辑 → 全局 ACL」在线编辑），控制节点会将其与本机规则合并并经 `member-sync` 加密分发给所有节点（即使目标节点没有单独的 `<peername>.yml` 也会收到）。

- **纯接收端强制**：出站拨号不按组或 ACL 自拦截（仍受黑名单和 CRL 约束）；入站连接、隧道资源流（`/pnet/tunnel/1.0.0`）与 VPN 网关流（`/pnet/vpn/1.0.0`）全部在接收端按方向独立校验，防止复用连接上的反向越权访问。
- **规则优先级**：`deny` → `accept` → `default_policy`（默认 `same-group` 同组互通；设为 `deny` 则默认拒绝，仅显式 `accept` 放行）。
- **选择器语法**：
  - `src`：`*`、`group:<name>`、`peer:<name>`
  - `dst`：`*`、`*:<cap>`、`group:<name>:<cap>`、`peer:<name>:<cap>`
  - 能力 `<cap>`：`*`（全部）、`control`（控制面连接与同步）、`vpn`（VPN 网关）、`<resource_name>`（具体隧道资源名）
- **动态分组**：`groups:` 定义的逻辑分组会与证书 `groups` 合并生效，无需重签证书。删除 `_acl.yml` 后自动回退为默认同组互通模式。

```yaml
# config_dir/_acl.yml
default_policy: same-group   # same-group | deny

groups:
  temp:
    - temp.example.test

acls:
  - action: accept
    src:
      - group:temp
    dst:
      - peer:center:control
      - peer:center:web-api
  - action: deny
    src:
      - group:temp
    dst:
      - peer:center:db-prod
```

### 节点级拒绝（全局）

在提供配置分发的节点（boot-node）配置 policy，通过 `config_sync_peer` 自动同步到各节点：

```yaml
# center.yml
p2p:
  policy:
    denied_peernames:
      - badactor
    denied_groups:
      - untrusted-org
```

被拒绝节点的注册会被 center 拒绝，已连接节点会被主动断开。

### 资源级 ACL（节点本地）

```yaml
resources:
  - name: db
    type: tcp
    target: 127.0.0.1:5432
    allowed_peernames: [app1, app2]   # 白名单
    deny_peernames: [monitoring]      # 黑名单（优先于白名单）
```

### CRL 证书吊销

```bash
# 1. 查看要吊销证书的序列号
pnet cert inspect --cert bad-node.crt
# 输出 serial_dec: <十进制序列号>

# 2. 生成 CRL
pnet cert gen-crl \
  --ca-cert ca.crt \
  --ca-key ca.key \
  --serial <十进制序列号> \
  --out revoked.crl

# 3. center 配置中引用 CRL
```

```yaml
# center.yml
p2p:
  policy:
    crl_files:
      - /etc/pnet/revoked.crl
```

被吊销节点的 TLS 握手会被拒绝（`tls: bad certificate`），无需重启 center 立即生效（CRL 在每次连接时检查）。

签发者在 `ca_files` 中的 CRL 还会通过 member-sync 自动同步到其他节点，并缓存到 `p2p.crl_cache_dir`。用 `enroll_server` 接入的节点可以直接执行 `pnet enroll revoke <peername>`，详见 [enroll.md](enroll.md#6-吊销)。

---

## 命令参考

### 主命令

```
pnet [options]                   # 启动节点（默认 action）
  -c, --config FILE                 # 配置文件路径（默认 pnet.yml）
  --cert-file FILE                  # 覆盖配置中的 node_cert_file
  --key-file FILE                   # 覆盖配置中的 node_key_file
  --print-identity                  # 打印 peername/peerid 后退出

pnet ping -t <peername>          # 解析 peername 并 ping 延迟
  -t, --target PEERNAME             # 目标节点名（必填）
  -c, --config FILE

pnet join [--dir DIR] [--name NAME] [--authkey KEY] [--force-config] <token>   # 入网（见 enroll.md）
pnet enroll list|nodes|token [-c FILE] [--json]
pnet enroll approve [--group G]... [--force] <code|id>   # flag 须在参数前
pnet enroll reject [--reason TEXT] <code|id>
pnet enroll revoke <peername>
pnet enroll authkey create [--group G]... [--reusable] [--ttl 24h] [--desc TEXT]
pnet enroll authkey list | delete <id>

# Web UI 凭据生成
pnet webui hash-password [--password TEXT]   # 从参数或 stdin 读取密码，输出 bcrypt hash
pnet webui gen-token                         # 生成 256-bit 随机静态访问令牌
# 下载当前正在运行的可执行文件（需 web_ui 已启用，无需登录）
curl -fL http://127.0.0.1:8090/api/v1/binary -o pnet
```

### cert 子命令

```
pnet cert issue   --peername NAME --ca-cert FILE --ca-key FILE --out-key FILE --out-cert FILE [--group GROUP]... [--days N]
pnet cert keygen  --out FILE
pnet cert gen-ca  --peername NAME --out-cert FILE --out-key FILE [--group GROUP]... [--days N]
pnet cert inspect --cert FILE
pnet cert verify  --cert FILE --ca FILE[,FILE...] [--crl FILE] [--key FILE] [--peername NAME]
pnet cert peerid  --key FILE
pnet cert csr     --key FILE --peername NAME [--group GROUP]... [--out FILE]
pnet cert sign    --ca-cert FILE --ca-key FILE --csr FILE --out FILE [--days N]
pnet cert crl-check --cert FILE --crl FILE
pnet cert gen-crl   --ca-cert FILE --ca-key FILE --serial DEC_SERIAL --out FILE
```

---

## Docker 部署

推荐发布入口是仓库根目录下的 `./script/release.sh`。该脚本会先执行 `go test ./...` 与 `go test -tags e2e ./service`，然后生成 `dist/` 下的跨平台二进制压缩包；当设置 `BUILD_DOCKER=1` 时，还会调用下面的本地 Docker 镜像构建流程。

### 构建镜像

镜像构建脚本位于 `docker/pnet/build.docker.sh`：

```bash
# 先将两个变量设置为构建环境中可用的基础镜像，再执行本地构建。
: "${CLOUDFLARED_IMAGE:?set CLOUDFLARED_IMAGE}"
: "${RUNTIME_IMAGE:?set RUNTIME_IMAGE}"
./docker/pnet/build.docker.sh
```

镜像的基础层由 `CLOUDFLARED_IMAGE` 和 `RUNTIME_IMAGE` 提供，仅包含 pnet 二进制及运行所需文件。该脚本只构建本地镜像，不执行登录或推送操作。

### 以容器运行根节点（boot node）

```bash
docker run -d \
  --name pnet-center \
  --restart unless-stopped \
  -p 4101:4101/tcp \
  -p 4101:4101/udp \
  -v /etc/pnet:/etc/pnet:ro \
  pnet:latest \
  -c /etc/pnet/center.yml
```

### 以容器运行普通节点

```bash
docker run -d \
  --name pnet-node1 \
  --restart unless-stopped \
  --network host \           # 暴露本机服务时建议 host 网络
  -v /etc/pnet:/etc/pnet:ro \
  pnet:latest \
  -c /etc/pnet/node1.yml
```

若镜像同时运行 Cloudflare Tunnel，推荐把 Token 作为只读 secret 文件挂载，避免凭据出现在进程参数、普通环境变量或容器检查结果中：

```bash
docker run -d \
  --name pnet-node1 \
  --network host \
  -v /etc/pnet:/etc/pnet:ro \
  -v /run/secrets/cloudflare-token:/run/secrets/cloudflare-token:ro \
  -e PNET_TUNNEL_TOKEN_FILE=/run/secrets/cloudflare-token \
  pnet:latest \
  -c /etc/pnet/node1.yml
```

兼容变量 `PNET_TUNNEL_TOKEN` 仍可使用，但入口脚本会先把它转存到权限为 `0600` 的临时文件、清除环境变量，再通过 `--token-file` 启动 `cloudflared`。公开部署应优先使用 `PNET_TUNNEL_TOKEN_FILE`。

### docker-compose 示例

```yaml
version: "3.9"
services:
  pnet:
    image: pnet:latest
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./config:/etc/pnet:ro
    command: ["-c", "/etc/pnet/pnet.yml"]
```

### 容器内路径约定

| 路径 | 用途 |
|------|------|
| `/etc/pnet/pnet.yml` | 默认配置文件 |
| `/etc/pnet/ca.crt` | CA 证书 |
| `/etc/pnet/node.crt` | 节点证书 |
| `/etc/pnet/node.key` | 节点私钥 |
| `/etc/pnet/*.crl` | CRL 文件（可选） |
