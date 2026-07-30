# HTTP Tunnel Protocol v1 设计

## 1. 目标

实现一个基于 HTTP 的 TCP 隧道协议，支持：

```text
TCP over HTTP/1.1
TCP over HTTP/2
TCP over HTTP/3
```

客户端本地监听端口，远端服务端通过 HTTP 路径接收隧道数据，并转发到指定目标地址。

协议不依赖 WebSocket，不依赖 gRPC，只使用普通 HTTP 请求和响应。

---

# 2. 基本结构

## 组件

```text
httptunnel-client
    运行在本地
    监听本地端口
    把每个本地 TCP 连接映射成一个 tunnel session

httptunnel-server
    运行在远端
    提供 HTTP endpoint
    收到 session 后连接目标地址
```

链路：

```text
Local TCP Client
    ↓
httptunnel-client
    ↓ HTTP/HTTPS
httptunnel-server
    ↓
Target TCP Server
```

---

# 3. 必要配置

## client 配置

```yaml
client:
  listen: "127.0.0.1:15432"

  server_url: "https://tunnel.example.com"

  tunnel_path: "/_tunnel/9f3a2c7e"

  target: "127.0.0.1:5432"

  auth_token: "change-me"

  mode: "auto"

  enable_http3: true

  socks5_proxy: "socks5://user:pass@127.0.0.1:1080"
```

字段含义：

```text
listen:
  本地监听地址

server_url:
  远端 HTTP/HTTPS 服务地址

tunnel_path:
  隧道 Web 路径

target:
  远端服务端要连接的目标地址

auth_token:
  鉴权 token

mode:
  auto / stream / packet

enable_http3:
  可选，默认 true。开启后优先使用 HTTP/3，并在不可用时回退 HTTP/1.1。
  设为 false 时仅使用 HTTP/1.1。
  HTTP/2 始终禁用。配置 socks5_proxy 时不会启用 HTTP/3。

socks5_proxy:
  可选。客户端连接 server_url 时经过的上游 SOCKS5 代理。
  支持 "host:port" 或 "socks5://[user:pass@]host:port"。
  留空则直连。
```

---

## server 配置

```yaml
server:
  listen: "0.0.0.0:8080"

  tunnel_path: "/_tunnel/9f3a2c7e"

  proxypass: "http://127.0.0.1:9000"

  auth_token: "change-me"

  allow_targets:
    - "127.0.0.1:5432"
    - "10.0.0.5:3306"

  session_idle_timeout: "60s"

  max_frame_size: 65536
```

服务端一定要有 `allow_targets`，否则容易变成开放代理。
当配置 `proxypass` 后，所有非 `tunnel_path` 的请求都会反向代理到该地址，
并支持 HTTP 与 WebSocket Upgrade 透传。

---

# 4. 协议总览

每个本地 TCP 连接对应一个 session。

```text
本地 TCP 连接 A → session A
本地 TCP 连接 B → session B
本地 TCP 连接 C → session C
```

每个 session 有两个方向：

```text
upload:
  client → server → target

download:
  target → server → client
```

用两类 HTTP 请求承载：

```text
POST /upload    承载 client → server 数据
GET  /download  承载 server → client 数据
```

---

# 5. Endpoint 设计

假设：

```text
tunnel_path = /_tunnel/9f3a2c7e
```

那么 API 为：

```text
POST /_tunnel/9f3a2c7e/v1/open
POST /_tunnel/9f3a2c7e/v1/upload/{session_id}
GET  /_tunnel/9f3a2c7e/v1/download/{session_id}
POST /_tunnel/9f3a2c7e/v1/close/{session_id}
```

---

# 6. 打开 Session

## Request

```http
POST /_tunnel/9f3a2c7e/v1/open HTTP/1.1
Authorization: Bearer change-me
Content-Type: application/json
```

Body：

```json
{
  "version": 1,
  "target": "127.0.0.1:5432",
  "mode": "auto",
  "client_id": "optional-client-name"
}
```

## Response

```json
{
  "session_id": "01JZ8T1D4P8Z5KX7V7PR3Y2T9A",
  "mode": "stream",
  "max_frame_size": 65536,
  "idle_timeout_ms": 60000
}
```

服务端收到 `open` 后：

```text
1. 校验 auth_token
2. 校验 target 是否在 allow_targets 中
3. 连接 target
4. 创建 session
5. 返回 session_id
```

---

# 7. 数据帧格式

HTTP Body 使用二进制 frame。

每个 frame：

```text
+--------+----------+------------+
| Type   | Length   | Payload    |
| 1 byte | 4 bytes  | N bytes    |
+--------+----------+------------+
```

字段：

```text
Type:
  0x00 DATA
  0x01 FIN
  0x02 RST
  0x03 PING
  0x04 PONG

Length:
  uint32 big endian

Payload:
  数据内容
```

例如 DATA frame：

```text
Type   = 0x00
Length = 1024
Payload = 1024 bytes TCP data
```

FIN frame：

```text
Type   = 0x01
Length = 0
Payload = empty
```

---

# 8. Upload 通道

客户端把本地 TCP 读到的数据写入 upload。

```http
POST /_tunnel/9f3a2c7e/v1/upload/{session_id}
Authorization: Bearer change-me
Content-Type: application/octet-stream
Transfer-Encoding: chunked
```

Body 是连续 frame：

```text
DATA frame
DATA frame
DATA frame
PING frame
FIN frame
```

服务端收到 DATA 后写入 target TCP 连接。

---

# 9. Download 通道

客户端同时打开一个 download 请求：

```http
GET /_tunnel/9f3a2c7e/v1/download/{session_id}
Authorization: Bearer change-me
Accept: application/octet-stream
```

服务端响应：

```http
HTTP/1.1 200 OK
Content-Type: application/octet-stream
Cache-Control: no-store
```

Body 也是连续 frame：

```text
DATA frame
DATA frame
DATA frame
FIN frame
```

服务端从 target TCP 读到数据后，写入 download response。

---

# 10. 一条连接的完整流程

```text
1. 本地程序连接 127.0.0.1:15432

2. client 调用:
   POST /open

3. server 连接:
   127.0.0.1:5432

4. client 打开:
   POST /upload/{sid}

5. client 同时打开:
   GET /download/{sid}

6. 本地 TCP → upload → server → target

7. target → server → download → 本地 TCP

8. 任意一边关闭时发送 FIN

9. client 调用:
   POST /close/{sid}
```

---

# 11. stream 模式

适合 HTTP/2、HTTP/3，或者支持 chunked streaming 的 HTTP/1.1。

特点：

```text
一个长 POST 负责上传
一个长 GET 负责下载
```

结构：

```text
client
  ├── POST /upload/{sid}    长连接
  └── GET  /download/{sid}  长连接
```

优点：

```text
延迟低
实现简单
适合 SSH、数据库、长连接
```

缺点：

```text
对中间代理要求较高
Nginx 需要关闭 buffering
```

---

# 12. packet 模式

适合不稳定的 HTTP 代理环境。

特点：

```text
上传不是一个长 POST
而是多个短 POST
```

例如：

```text
POST /upload/{sid}?seq=1
POST /upload/{sid}?seq=2
POST /upload/{sid}?seq=3
```

download 也可以用长轮询：

```text
GET /download/{sid}?ack=123
```

服务端最多等待一段时间，如果没有数据就返回空响应。

优点：

```text
兼容性强
更像普通 HTTP 请求
不怕中间代理断开长连接
```

缺点：

```text
延迟更高
请求数量更多
```

---

# 13. auto 模式

推荐默认使用。

客户端启动时请求：

```json
{
  "mode": "auto"
}
```

服务端返回：

```json
{
  "mode": "stream"
}
```

或者：

```json
{
  "mode": "packet"
}
```

选择逻辑：

```text
HTTP/2 / HTTP/3:
  优先 stream

HTTP/1.1 且支持 chunked:
  可以 stream

检测到代理 buffering / 连接频繁中断:
  降级 packet
```

---

# 14. 关闭 Session

## Client 主动关闭

```http
POST /_tunnel/9f3a2c7e/v1/close/{session_id}
Authorization: Bearer change-me
Content-Type: application/json
```

Body：

```json
{
  "reason": "client_closed"
}
```

服务端行为：

```text
关闭 target TCP
删除 session
关闭 upload/download
```

---

# 15. 错误码

HTTP 状态码：

```text
200 OK
  正常

400 Bad Request
  请求格式错误

401 Unauthorized
  auth_token 错误

403 Forbidden
  target 不在 allow_targets 中

404 Not Found
  path 不存在或 session 不存在

409 Conflict
  session 状态冲突

429 Too Many Requests
  session 数过多

502 Bad Gateway
  target 连接失败

504 Gateway Timeout
  session 超时
```

协议级 RST frame：

```json
{
  "code": "TARGET_CONNECT_FAILED",
  "message": "connect target timeout"
}
```

RST payload 可以是 JSON。

---

# 16. Nginx 反代配置要求

如果前面有 Nginx：

```nginx
location ^~ /_tunnel/9f3a2c7e/ {
    proxy_pass http://httptunnel-server:8080;

    proxy_http_version 1.1;

    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;

    proxy_buffering off;
    proxy_request_buffering off;

    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
```

关键是：

```nginx
proxy_buffering off;
proxy_request_buffering off;
```

否则 stream 模式会被 Nginx 缓冲，实时性会变差。

---

# 17. Client 内部逻辑伪代码

```go
listen(localAddr)

for {
    localConn := accept()

    go func() {
        session := openSession(serverURL, path, target)

        upload := openUpload(session.ID)
        download := openDownload(session.ID)

        go copyLocalToUpload(localConn, upload)
        go copyDownloadToLocal(download, localConn)

        waitUntilClosed()

        closeSession(session.ID)
    }()
}
```

---

# 18. Server 内部逻辑伪代码

```go
POST /open:
    checkAuth()
    checkTargetAllowed()
    targetConn := dial(target)
    session := createSession(targetConn)
    return session_id

POST /upload/{sid}:
    session := getSession(sid)
    for frame := range readFrames(request.Body):
        if frame.Type == DATA:
            session.targetConn.Write(frame.Payload)
        if frame.Type == FIN:
            session.targetConn.CloseWrite()

GET /download/{sid}:
    session := getSession(sid)
    for {
        data := session.targetConn.Read()
        writeFrame(response, DATA, data)
        flush()
    }

POST /close/{sid}:
    closeSession(sid)
```

---

# 19. Go 实现建议

## HTTP Server

使用标准库即可：

```go
net/http
```

如果想支持 h2c：

```go
golang.org/x/net/http2
golang.org/x/net/http2/h2c
```

服务端可以同时支持：

```text
HTTP/1.1
h2c
```

如果 TLS 在 Nginx 层终止，那么 Go 不需要自己处理 TLS。

---

## Flush

download response 必须支持 flush：

```go
flusher, ok := w.(http.Flusher)
if ok {
    flusher.Flush()
}
```

每写完一个 frame 后 flush。

---

## Half-close

TCP 有半关闭：

```text
client write closed
但 client read 还开着
```

Go 里如果是 `*net.TCPConn`，可以用：

```go
CloseWrite()
CloseRead()
```

协议里用 `FIN` frame 表示单方向关闭。

---

# 20. 安全设计

至少做这些：

```text
1. HTTPS
2. Bearer Token
3. target 白名单
4. session idle timeout
5. 最大并发 session 限制
6. 最大 frame size 限制
7. 关闭 access log 或避免记录敏感 session_id
8. session_id 使用强随机值
```

不要允许客户端任意传：

```text
target = 任意公网地址
```

否则这个服务会变成开放代理。

推荐：

```yaml
allow_targets:
  - "127.0.0.1:5432"
  - "10.0.0.5:3306"
```

---

# 21. 推荐默认参数

```yaml
max_frame_size: 65536
upload_buffer_size: 1048576
download_buffer_size: 1048576
session_idle_timeout: 60s
session_max_lifetime: 6h
max_sessions_per_client: 32
mode: auto
```

---

# 22. 最小可用版本

第一版可以只实现：

```text
HTTP/1.1
stream mode
Bearer token
固定 target
单个本地监听端口
```

也就是：

```text
POST /open
POST /upload/{sid}
GET  /download/{sid}
POST /close/{sid}
```


# 23. 最终配置示例

## client.yaml

```yaml
client:
  listen: "127.0.0.1:15432"
  server_url: "https://tunnel.example.com"
  tunnel_path: "/_tunnel/9f3a2c7e"
  target: "127.0.0.1:5432"
  auth_token: "change-me"
  mode: "auto"
  enable_http3: true                          # 可选，默认开启
  socks5_proxy: "socks5://127.0.0.1:1080"   # 可选，经 SOCKS5 上游代理连接
```

## server.yaml

```yaml
server:
  listen: "0.0.0.0:8080"
  tunnel_path: "/_tunnel/9f3a2c7e"
  auth_token: "change-me"

  allow_targets:
    - "127.0.0.1:5432"

  max_frame_size: 65536
  session_idle_timeout: "60s"
```

---

一句话总结这个协议：

> 本地每个 TCP 连接创建一个 HTTP tunnel session，上传方向用 POST 发送二进制 frame，下载方向用 GET 接收二进制 frame，服务端把 frame 还原成 TCP 数据并转发到目标地址。

---

# 24. 分阶段实现冻结（v1）

## v1 实现范围

```text
必须实现：
1) stream 模式
2) open/upload/download/close 四个端点
3) Bearer token 鉴权
4) allow_targets 白名单
5) frame size、session idle timeout、max sessions 限制
```

## v1 非目标

```text
1) packet 模式的生产级优化
2) HTTP/3 专项调优
3) 完整 observability 平台接入
4) 复杂动态路由策略
```

## 阶段验收门槛

```text
每个阶段都需要：
1) 编译通过
2) 测试通过
3) 更新 progress.md
4) 生成下一阶段 todo
5) 独立 git 提交
```
