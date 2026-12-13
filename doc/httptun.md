# HTTP TCP 隧道

`httptun` 把本地 TCP 连接转发到服务端允许的 TCP、Unix socket 或 `@虚拟端口`。每条本地连接建立独立会话，下行持续读取一条长 GET，上行串行发送带固定长度的短 POST。服务端定期结束下行响应，客户端凭响应末尾的一次性令牌续接同一个 target 连接。

## 配置

服务端示例：

```yaml
httptun:
  enabled: true
  server:
    enabled: true
    listen: 127.0.0.1:18080
    tunnel_path: /_tunnel/db
    auth_token: "replace-with-a-random-secret"
    allow_targets:
      - 127.0.0.1:5432
    rotate_interval: 75s
    max_upload_size: 1048576
    upload_timeout: 20s
    session_idle_timeout: 180s
```

客户端示例：

```yaml
httptun:
  enabled: true
  clients:
    - name: remote-db
      listen: 127.0.0.1:25432
      server_url: https://tunnel.example.com
      tunnel_path: /_tunnel/db
      target: 127.0.0.1:5432
      auth_token: "replace-with-a-random-secret"
      connection_sharing: session
      max_upload_size: 1048576
      request_timeout: 20s
```

| 配置 | 端 | 说明 |
| --- | --- | --- |
| `tunnel_path` | 双端 | 挂载路径，双方设置一致。 |
| `auth_token` | 双端 | 建立会话时放进 JSON body。服务端留空时跳过此项校验。 |
| `max_upload_size` | 双端 | 默认 1 MiB，范围 64 KiB–64 MiB。取两端较小值，按完整 POST body 计量，包含帧头、AUTH 和 FIN。 |
| `max_frame_size` | 双端 | DATA payload 上限，默认 64 KiB，最大 64 MiB。服务端值限定下行，客户端配置可进一步限制上行帧。 |
| `dial_timeout` | 双端 | 默认 `8s`。服务端用于拨 target，客户端用于建立到 HTTP 服务的连接。 |
| `allow_targets` | 服务端 | 精确匹配 `target` 的允许列表，可填写 TCP 地址、Unix socket 路径或虚拟端口。 |
| `proxypass` | 服务端 | 可选 HTTP/HTTPS 后端，用于转发隧道路径以外的请求，支持 WebSocket。 |
| `rotate_interval` | 服务端 | 每条下行 GET 的轮换周期，默认 `75s`。 |
| `session_idle_timeout` | 服务端 | 无 DATA 业务字节的会话超时，默认 `180s`。 |
| `max_sessions` | 服务端 | 并发会话上限，默认 512。 |
| `upload_timeout` | 服务端 | 默认 `20s`，范围大于零且不超过 `10m`，限制 AUTH 校验通过后读取剩余上行请求体的时间。 |
| `request_timeout` | 客户端 | 默认 `20s`，限制 open 和 up 请求。主动 close 使用独立的 `3s` 超时。 |
| `enable_http3` | 客户端 | HTTPS 默认在后台探测 HTTP/3，探测成功后优先使用。探测期间及不可用时由 TLS 协商 HTTP/2 或 HTTP/1.1。设为 `false` 可关闭 HTTP/3 探测。 |
| `connection_sharing` | 客户端 | `session`（默认）为每个会话独立建连，`shared` 在会话之间复用连接。 |
| `socks5_proxy` | 客户端 | 可填 `host:port` 或 `socks5://[user:pass@]host:port`，HTTPS 经 SOCKS5 协商 HTTP/2 或 HTTP/1.1。与 `edge_prefer` 互斥。 |
| `edge_prefer` | 客户端 | 默认 `false`。要求 `server_url` 使用 HTTPS 域名。后台探测 Cloudflare 边缘 IPv4，TLS SNI 与 HTTP Host 保持原域名。探测要求 `HEAD {tunnel_path}/open` 能到达 pnet 并返回 405。 |
| `edge_ips` | 客户端 | 可选，开启 `edge_prefer` 后可填最多 8 个 IPv4 地址。留空时，启动后后台直连 Cloudflare 公开接口，进程内只取一次 IPv4 网段列表，5 秒超时或拉取失败时使用内置 15 段。指定地址时直接探测这些地址，跳过网段拉取和抽样。两种情况下都加测系统 DNS 的 A 记录及当前地址。 |
| 边缘 IP 的会话行为 | 客户端 | 探测期间可用系统 DNS 建连。`session` 会话建立时锁定当时的边缘 IP 或 DNS 路径，下行 GET 轮换和 HTTP/3 回落 TCP 沿用该选择。`shared` 模式在底层建连时取当前 IP，切换时关闭空闲连接。每 5 分钟复测，至少快 20 ms 才切换。非取消的业务 TCP 建连或 TLS 握手失败会使该 IP 冷却 3 分钟，新会话改用下一候选或系统 DNS。连续两个周期无新会话时清除选择并暂停探测，下次会话到来后后台恢复。 |

`session` 模式下，HTTP/2 和 HTTP/3 的 open、up、下行 GET（包括轮换）和 close 共用会话的专属连接。每个会话单独握手，到 HTTP 入口的业务连接数等于活跃会话数。连接故障只影响所属会话。HTTP/1.1（含明文 HTTP）用专属长连接发送短 POST。入口回收空闲的短请求连接后，下一个短请求会重新建连，下行可继续传输。每次下行 GET 另建连接，以防 HTTP 客户端重放一次性 token。

`shared` 模式可节省握手和连接数，但共享连接断开会影响该连接承载的全部会话，HTTP/2 的 TCP 丢包也可能使这些会话同时停顿。HTTP/2 读空闲 15 秒后发送 PING，等候 5 秒。HTTP/3 配置 15 秒保活和 30 秒最大空闲超时。服务端限制请求头读取时间为 10 秒，空闲 HTTP 连接保留 120 秒。

服务端只在上行 POST 在途时缓存请求体，每会话限一个，上行请求体容量约为 `max_sessions × max_upload_size`。估算进程内存时还需计入下行每条活跃 GET 的帧缓冲、未知长度请求体扩容时的临时分配、连接与代理开销。

## Cloudflare 与源站设置

- 将整个 `tunnel_path` 子树设为 **Cache Bypass**。对该子树关闭响应转换、压缩及任何可能缓冲流的功能。
- 使用 HTTPS，源站连接也建议启用 TLS。多个源站实例需让同一会话的请求到达创建它的实例。
- nginx 对此路径设置 `proxy_http_version 1.1`、`proxy_buffering off`，并关闭响应压缩。上行是完整短 POST，`proxy_request_buffering` 开关均可。请求体上限和代理超时需覆盖所配置的上传上限及最长下行请求。
- 下行路径携带一次性令牌。避免记录隧道完整 URL，代理访问日志应屏蔽下行路径末段。请求和响应 body 也应避开日志采集。

## 线协议

端点直接位于 `tunnel_path` 下。所有路径均无查询参数。

| 方法与路径 | 请求 | 成功响应 |
| --- | --- | --- |
| `POST /open` | JSON `{auth_token, target}` | 200，返回 `session_id`、`session_secret`、`down_token`、`max_frame_size`、`max_upload_size`、`coalesce_ms`、`rotate_interval_ms`、`rotate_grace_ms`、`ping_interval_ms` 和 `idle_timeout_ms`。 |
| `GET /down/{sid}/{down_token}` | 无 body | 200，连续下行帧。 |
| `POST /up/{sid}/{seq}` | AUTH，随后一个或多个 DATA，可选末尾 FIN。也可仅发 AUTH + FIN | 200，恰好一帧 ACK。序号从 1 开始。 |
| `POST /close/{sid}` | AUTH + RST | 200，立即拆会话。会话已不存在时返回 404。 |

`session_secret` 是 32 字节随机值，`down_token` 是 16 字节随机值，JSON 和路径均使用无填充 base64url。AUTH 使用解码后的原始 secret。open 对已配置的长效 token 做常量时间比较，上行和主动关闭均校验 AUTH。

帧头为 1 字节类型与 4 字节大端 payload 长度。DATA（`0x00`）携带非空字节，FIN（`0x01`）、RST（`0x02`）和 PING（`0x03`）为空，ROTATE（`0x05`）携带下一条 GET 的 16 字节原始令牌，ACK（`0x06`）携带 8 字节大端序号，AUTH（`0x07`）携带 32 字节原始 secret。

- 每会话只接受一条下行 GET。首次绑定限 10 秒。服务端先发送响应头并 flush，再发送 PING。此后逐帧 flush，空闲时每 15 秒发 PING。响应为 `application/octet-stream`，带 `Cache-Control: no-store, no-transform` 和 `X-Accel-Buffering: no`。
- 轮换到点后，服务端在帧边界暂停读取 target。已读尾帧和 ROTATE 共用至多 5 秒的轮换写入窗口。客户端读到完整 ROTATE 并确认旧 HTTP body 正常结束后，用新令牌接续。服务端等待最多 5 秒，等待期间由 TCP 或 VirtConn 提供背压。令牌不匹配的 GET 返回 409，原会话继续运行。携带当前令牌的重复 GET 或错过绑定期限会终止会话。
- 上行最多一个 POST 在途。等待 ACK 时客户端最多预读一批，满后向本地连接施加反压。ACK 到达时已有数据就立即发，空槽从读到首字节起最多合批 2 毫秒。每会话两个上行批次缓冲合计最多占用两倍生效的 `max_upload_size`。服务端完整校验请求体和序号后才向 target 写入，成功后发送 ACK。普通帧写入超时为 10 秒。单个上行 POST 从发送到读完 ACK 受客户端 `request_timeout` 限制，写 target 过慢导致请求超时会关闭整个会话。
- 任一路异常都会拆除会话。客户端关闭本地连接，除非已收到表示会话不存在的 404，否则会尝试主动关闭服务端会话。下行从发出首条 GET 起，连续 3 个 PING 间隔未收到完整帧即关闭。收到 ROTATE 后额外计入一次轮换宽限，直到下一条 GET 收到 PING。上传序号不会重试，下行仅按计划轮换。FIN 只关闭该方向的写端，另一方向可继续传输。下行 FIN 后停止轮换，两端 FIN 和最后的 ACK 发送后回收会话。
- 只有 DATA 字节刷新空闲计时，PING、ROTATE、ACK、FIN 和空闲的 POST 间隔都不会延长会话。
