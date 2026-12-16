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
    session_stats:
      enabled: true
      interval: 5m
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
      edge_prefer: true
      edge_feedback: observe
      session_stats:
        enabled: true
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
| `edge_prefer` | 客户端 | 默认 `false`，要求 `server_url` 使用 HTTPS 域名。每 5 分钟并发探测，首测最多 8 个 IPv4。TCP 和 TLS 建立后，在同一连接上发 `HEAD {tunnel_path}/open`，3 秒内收到 405 才通过验证。TLS SNI 与 HTTP Host 沿用原域名。 |
| `edge_ips` | 客户端 | 可选，开启 `edge_prefer` 后最多填 8 个 IPv4。配置后跳过 Cloudflare 网段拉取与随机抽样，候选仍追加系统 DNS 的 A 记录，并在预算内轮换。留空时，进程后台只取一次 Cloudflare IPv4 网段，5 秒超时或拉取失败时使用内置 15 段。 |
| `edge_feedback` | 客户端 | 默认 `off`。设为 `observe` 时记录业务样本和拟议行为，设为 `enforce` 时可临时降低符合条件的边缘地址的优先级。 |
| `session_stats.enabled` | 双端 | 默认 `false`。启用后按服务端实例或客户端条目输出周期摘要。 |
| `session_stats.interval` | 双端 | 周期摘要间隔，默认 `5m`，接受正的 Go duration。 |
| 边缘 IP 的会话行为 | 客户端 | 探测期间可用系统 DNS 建连。`session` 会话锁定初始 IP 或 DNS 路径，下行 GET 轮换及 HTTP/3 回落 TCP 沿用该选择。`shared` 模式在底层建连时取当前 IP，切换时关闭空闲连接。业务 TCP 或 TLS 拨号失败立即回退到榜上的下一候选或系统 DNS，失败地址冷却 3 分钟，15 分钟内再次失败冷却 10 分钟。连续两个扫描周期无活跃会话且无新会话时暂停探测，下次会话恢复。 |

客户端保留最多 6 个通过验证的地址，每个 /24 最多一个。排名前二免于过期，其他地址在 24 轮或 2 小时后释放名额，以先到者为准。启用随机探索时，每轮通常分配 2 个名额，分别从随机 /24 的主机位 1–8 和网段的完整地址范围取样。健康备选不足 3 个，或连续两轮整体质量下降时，探索增至 4 个。TCP 建连超时的探索地址按 IP 缓存 1 小时，最多记 256 个。

同批已验证地址中，若至少 3 个且至少半数 TCP 建连超时或耗时达到 1 秒，视为疑似接入链路同时抖动。该轮保留通过验证的证据，暂缓切换和长期质量更新，也不记入超时缓存。正常轮中，当前地址未通过验证、TCP 建连达到 1 秒且比备选慢至少 20 毫秒，或备选的总耗时快至少 20 毫秒时，30 秒后复测当前地址、最佳备选和一个已验证对照。只有当前地址仍劣化、备选与对照的 TCP 建连均低于 1 秒且最佳备选再次通过 405 才切换。

`session` 模式下，HTTP/2 和 HTTP/3 的 open、up、下行 GET（包括轮换）和 close 共用会话的专属连接。每个会话单独握手，到 HTTP 入口的业务连接数等于活跃会话数。连接故障只影响所属会话。HTTP/1.1（含明文 HTTP）用专属长连接发送短 POST。入口回收空闲的短请求连接后，下一个短请求会重新建连，下行可继续传输。每次下行 GET 另建连接，以防 HTTP 客户端重放一次性 token。

`shared` 模式可节省握手和连接数，但共享连接断开会影响该连接承载的全部会话，HTTP/2 的 TCP 丢包也可能使这些会话同时停顿。HTTP/2 读空闲 15 秒后发送 PING，等候 5 秒。HTTP/3 配置 15 秒保活和 30 秒最大空闲超时。服务端限制请求头读取时间为 10 秒，空闲 HTTP 连接保留 120 秒。

服务端只在上行 POST 在途时缓存请求体，每会话限一个，上行请求体容量约为 `max_sessions × max_upload_size`。估算进程内存时还需计入下行每条活跃 GET 的帧缓冲、未知长度请求体扩容时的临时分配、连接与代理开销。

## 会话日志

按 `sid_hash` 关联双端的 `httptun session ended` 记录。它取会话 ID 的 SHA-256 前 96 位，以 24 个十六进制字符表示。握手失败、尚未取得 ID 的记录显示 `unknown`。启动日志的 `instance` 也出现在摘要和反馈日志中，客户端的 `client_index` 对应 YAML 列表中的从零开始的下标。客户端协议和边缘 IP 取自实际使用的连接。服务端的 `protocol` 是到达源站的 HTTP 版本，边缘地址和来源显示 `unknown`。客户端来源为 `preferred`、`dns`、`literal` 或 `unknown`。共享连接的来源和 SOCKS5 后的边缘 IP 显示 `unknown`，跨地址的会话也标为 `unknown`，协议发生变化时显示 `mixed`。

- `first_stage`、`end_type`、`end_detail` 和 `first_cause_ms` 记录首个结束原因及其距会话开始的毫秒数。客户端本地读写、源站 target 读写、业务超时、协议错误、HTTP 状态、主动关闭和服务停止各有独立类型。客户端 `h3_dial_failure` 可记录建连阶段回落 TCP 的原因。
- `conn_closing` 和 `conn_closed` 是连接状态。HTTP/2 仅观察到 Closing 时记录 `connection_closing`。确认了 HTTP/2 NO_ERROR GOAWAY 或解析到 HTTP/3 GOAWAY 时使用 `goaway`。
- `up_bytes` 和 `down_bytes` 统计已确认转交的完整 DATA payload。客户端上行按成功 ACK 计，下行按写入本地连接计。服务端上行按写入 target 计，下行按 HTTP flush 成功计。结尾也记录上传次数、ACK 数、最近 DATA、帧和 ACK 的距结束时长，以及各端点最近的 HTTP 状态码。`last_ack_ms` 在客户端记录最近一批从发出到 ACK 校验完成的时间，在服务端记录最近一次 ACK 写入及 flush 的时间。
- `rotations` 统计服务端已 flush 或客户端已读至干净 EOF 的轮换，`rotation_rebound` 统计新 GET 收到或发出首个 PING 的次数。日志记录最近一次轮换已达到的分段耗时，包括服务端 ROTATE flush、客户端读到 ROTATE 后等待 EOF、重新发起或绑定 GET、响应头及首个 PING。未完成的分段不出现在日志中。
- 两端每实例最多每 10 秒在 Info 记录一次异常结束，其他结束在 Debug 可见。启用周期摘要后，`httptun session stats` 在 Info 输出活跃会话数、启动与结束数、异常与限频数，以及累计字节、上传、ACK 和轮换，包括进行中会话的进度。

会话和探测日志只使用固定分类、数字、实际 IP 和会话摘要。URL、原始会话 ID、认证材料、请求体和 Go 错误文本应排除在日志采集之外。

## 边缘业务反馈

启用 `observe` 或 `enforce` 后，每个客户端每 5 分钟在 Info 输出 `httptun edge feedback`。它按实际 IP 和 HTTP 协议分组，使用最近 30 分钟结束的会话，每组以 30 秒为时间桶，最多保留 64 组并淘汰最早使用的组。一个会话最多贡献一个样本。仅纳入数据路径的地址和协议可一致归属的会话，`shared` 模式仅统计可归属的观察样本。

`samples` 是已归属样本，`established` 是成功收到首个 PING 的会话数，`failure_rate` 是总体异常数除以样本数。长流按累计下行 GET 暴露至少 1 分钟统计，暴露从首个 PING 算到 GET 结束或首因，单会话上限 30 分钟。轮换、异常和明确传输失败各有计数。明确传输失败按首因时间入桶，其余样本按结束时间入桶。`eligible_*` 是专供选址判断的暴露和失败率，使用专属会话里按优选地址实际建连的正常完成样本，以及下行仍进行且本地写入未阻塞时发生的明确故障样本。

有 `edge_prefer: true` 的专属会话可产生拟议行为。策略要求当前地址同协议至少有 8 个有效长流、累计暴露至少 8 分钟，且至少 3 个会话出现相隔 30 秒以上的明确传输故障。故障须同时达到有效样本的 25% 和每小时 6 次，最近一次在 10 分钟内。备选须在现有候选榜上，同协议有至少 5 个正常长流、累计暴露至少 5 分钟，并在整个 30 分钟窗口内保持可信传输故障为零。初评、复测和实际使用均检查这个条件。备选的故障判定也计入收到首个 PING 后持续不足 1 分钟的下行。可信故障限下行仍进行、本地写入未阻塞且归属明确的 TCP reset、QUIC stateless reset 或远端 QUIC 传输层错误。EOF、HTTP/2 stream error、HTTP 5xx、看门狗或其他超时、本地与 target 故障、RST 帧、低速、主动取消和 GOAWAY 均只用于诊断。

当前和备选地址须在相隔至少 30 秒的两轮现有探测中达到 TCP 健康及 HEAD 405，并在复测期间出现新的明确业务故障。现有探测判定整体劣化，或近 2 分钟至少两个地址出现可信传输故障时暂停动作。`httptun edge feedback decision` 的 `would_deprioritize` 表示 `observe` 评估通过，`deprioritize` 表示 `enforce` 开始对新会话降低该地址在对应协议上的优先级。一次生效 3 分钟，之后恢复普通选址以复测，至少间隔 10 分钟且需要新的业务证据才会再次动作。

生效期间的新会话先建立原地址的连接，在原拨号预算内对备选握手。每轮动作最多允许一个备选握手在途，同期其他会话直接使用已建立的原连接。备选握手失败、用完拨号预算或 ALPN 不符时撤销当轮动作，当前会话回退到原连接，后续仍按原定限频及复测条件重新评估。会话或服务主动取消时释放握手名额。迟到结果只归属发起握手的动作，`h3` 和回落 TCP 各自应用对应协议的证据。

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
