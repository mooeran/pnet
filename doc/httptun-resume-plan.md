# httptun 长重试、offset/ACK 与 session resume 计划

## 实施进度

- [x] 阶段 1：可配置长重试窗口（测试：`go test ./httptun/... ./config/...`、`go test ./service/...`、`go test ./...`）
- [x] 阶段 2：字节 offset/ACK（测试：随机 payload/断点属性测试、`go test ./httptun/... ./config/...`、`go test ./service/...`、`go test ./...`）
- [x] 阶段 3：session resume（测试：token 轮换/绑定/过期/缓冲边界、`go test -race ./httptun/...`、相关包与全库测试）
- [x] 审查修复：活跃时间、ACK 幂等、部分写、resume grace/token 重放、v1 回退
- [x] 二次审查修复：确定性 resume 重放、detach 清理、download deadline/背压、短 ACK、context 回收
- [x] 三次审查修复：close 超时、detached grace 回收、resume 失败状态、server buffer 配置
- [x] 四次审查修复：half-close detached grace、idle timeout 禁用边界
- [x] 五次审查修复：resume half-close、long-poll timeout 协商、过期原因
- [x] 六次审查修复：upload FIN 幂等、download 终态 tombstone
- [x] 七次审查修复：tombstone 压力驱逐、client FIN 故障注入
- [x] 八次审查修复：有效 tombstone 容量保护，仅驱逐过期终态
- [x] 九次审查验证：HTTP 容量压力下保留 tombstone 尾数据/FIN 重放

## 目标与边界

目标是让 packet 模式在 client 到 Cloudflare/源站的 HTTP 链路短暂中断后，不关闭本地 TCP，恢复后保证字节流不重、不漏、不乱序。

不保证 server 进程重启或 server 到 target TCP 断开后恢复原 TCP 会话。多实例部署仍需 session affinity；跨实例 session 迁移不在本计划范围内。

## 阶段 1：可配置长重试窗口

在 client entry 增加：

```yaml
request_timeout: 20s
retry_window: 60s
retry_initial_backoff: 300ms
retry_max_backoff: 5s
resume_buffer_size: 4194304
```

- `retry_window` 是单次链路故障的总重试时间，替代固定次数作为主要停止条件。
- 使用带 full jitter 的指数退避，并遵循 HTTP `Retry-After`。
- `request_timeout` 限制单次请求；long-poll download 超时必须大于 server `packet_download_timeout`。
- `resume_buffer_size` 限制未确认数据的内存；满时停止读取本地 TCP，施加背压。
- 将重试收敛为一个按 deadline 判断的 helper；401/403/404 和协议错误立即失败。

验收：注入 1–30 秒断网时本地 TCP 不关闭；超过 `retry_window` 后可预测失败；429 + `Retry-After`、522/524、reset 和 timeout 均有测试，无 goroutine 或连接泄漏。

## 阶段 2：字节 offset/ACK

v1 endpoint 保持不变，v2 由 open 请求的 `version: 2` 显式协商。

```text
POST /v2/upload/{sid}?offset=<first-byte-offset>&req_id=<id>
X-HTTPTun-Ack: <next-expected-offset>

GET /v2/download/{sid}?offset=<next-required-offset>&wait=1
X-HTTPTun-Next-Offset: <end-offset>

POST /v2/ack/{sid} {"download_offset": N}
```

server 规则：

- upload offset 等于 expected：写 target 并返回新 ACK。
- upload offset 小于 expected：不重复写，返回当前 ACK。
- upload offset 大于 expected：返回 409 和 expected offset。
- download 数据在 ACK 前保留在有界 ring buffer，可按 offset 重取。
- ACK 只能单调增长，越界或回退是协议错误。

验收：上传响应在 target 已收数据后丢失不会重复写；download body 在任意字节处中断后不重不漏；乱序、重复、缺口均返回确定 ACK/409；随机 payload 和断点通过 fuzz/property test。

## 阶段 3：session resume

open v2 返回高强度 `resume_token`，server 只保存其哈希。

```text
POST /v2/resume/{sid}
Authorization: Bearer <normal-auth-token>
{
  "resume_token": "...",
  "upload_acked_offset": 123,
  "download_acked_offset": 456
}
```

- session 状态扩展为 `active/detached/resuming/closed/expired`，同时只允许一个 attachment。
- HTTP 断开后在 `resume_grace_period` 内保留 target TCP 和有界缓冲。
- server 的 `resume_buffer_size` 配置每个 session 的 download 未确认缓冲上限；未配置时按 `min(512 KiB, 64 MiB / max_sessions)` 计算，且不小于 `max_frame_size`。
- server 的 `resume_grace_period` 必须不小于 client `retry_window`；v2 open 会协商并校验该约束。
- client 以 server upload ACK 为准重放未确认数据，从本地 download ACK 继续拉取。
- token 绑定 session、target 和鉴权主体，常量时间比较，resume 成功后轮换。
- 过期、缓冲溢出、target 断开或 server 关闭都终止 session。

验收：在 upload/download 任意阶段断网，60 秒内恢复后两端 TCP 不关闭；旧 token、错 token、双重和过期 resume 均被拒绝；缓冲满时有背压；内存、goroutine 和 session 数有确定上界。

## 实施顺序

1. 先交付阶段 1，不改 wire protocol。
2. 交付 v2 offset/ACK，保留 v1；故障注入测试通过后再让新 client 默认协商 v2。
3. 最后开启 resume，因为安全重放依赖 offset/ACK。
4. 每阶段跑 `go test ./httptun/... ./config/...`；改动 service 接入后再跑 `go test ./service/...` 和 `go test ./...`。

最终成功标准是：可恢复故障窗口内，两端看到的 TCP 字节流完全一致，且所有资源使用均有确定上界。
