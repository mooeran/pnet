# httptun 开发进度

## 2026-12-12

- 将 HTTP 隧道切换为长 GET 定期轮换与串行短 POST 的单一协议，移除旧模式与断线重放，新增上行大小上限、一次性下行令牌及对应的轮换、半关闭和异常清理测试。
## 2026-06-20 Phase 0

- 完成 v1 范围冻结：stream + open/upload/download/close + 基础安全限制。
- 在 [doc/httptun.md](doc/httptun.md) 增加分阶段冻结、非目标与阶段验收门槛。
- 建立阶段化交付流程：每阶段执行编译/测试、更新进度、生成下一阶段 todo、提交 git。

### 阶段验收

- 编译：待阶段 1 起执行（阶段 0 无代码变更）。
- 测试：待阶段 1 起执行（阶段 0 无代码变更）。

## 2026-06-20 Phase 1

- 新增 `httptun` 内核包：`frame` 编解码、控制帧约束、`max_frame_size` 检查。
- 实现 `Session` 状态机与 `SessionManager`：并发会话上限、idle timeout 回收、半关闭语义。
- 新增单元测试：帧边界/非法帧/截断输入、会话状态转换、会话超时清理。

### 阶段验收

- 编译：`go build ./...` 通过。
- 测试：`go test ./httptun/...` 与 `go test ./...` 通过。

### 变更文件

- `httptun/frame.go`
- `httptun/session.go`
- `httptun/frame_test.go`
- `httptun/session_test.go`

## 2026-06-20 Phase 2

- 新增 `httptun/server.go`，实现 `open/upload/download/close` 四个 HTTP endpoint。
- 实现 Bearer token 鉴权、`allow_targets` 白名单校验、会话数量上限与 idle timeout 检查。
- 实现 stream 模式双向转发：upload 解析 frame 写 target，download 读取 target 写 frame 并 flush。
- 增加服务端测试：鉴权失败、target 拒绝、端到端 upload/download 流验证。

### 阶段验收

- 编译：`go build ./...` 通过。
- 测试：`go test ./httptun/...` 与 `go test ./...` 通过。

### 变更文件

- `httptun/server.go`
- `httptun/server_test.go`

## 2026-06-20 Phase 3

- 新增 `httptun/client.go`，实现本地 TCP 监听与每连接 session 建立流程。
- 实现 `open -> upload/download -> close` 客户端通道编排，支持 FIN/RST 基础语义。
- 新增 `client_test.go` 端到端测试：client + httptun server + echo target 完整透传。

### 阶段验收

- 编译：`go build ./...` 通过。
- 测试：`go test ./httptun/...` 与 `go test ./...` 通过。

### 变更文件

- `httptun/client.go`
- `httptun/client_test.go`

## 2026-06-20 Phase 4

- 在 `config` 中新增 `httptun` 配置段并接入总体验证链：支持 `server/client` 两种 role 校验。
- 在 `service` 新增 `httptun` 生命周期封装，支持按配置启动 server 或 client。
- 将 `httptun` 纳入 `proxyManager` 热重载流程和配置克隆流程。
- 补充配置测试 `config/httptun_test.go`。

### 阶段验收

- 编译：`go build ./...` 通过。
- 测试：`go test ./httptun/... ./config/... ./service/...` 与 `go test ./...` 通过。

### 变更文件

- `config/config.go`
- `config/httptun.go`
- `config/httptun_test.go`
- `service/httptun.go`
- `service/proxymgr.go`

## 2026-06-20 Phase 5

- 实现 packet 模式最小路径：客户端分片短上传请求与下载轮询读取。
- 增加 auto 模式协商与服务端模式覆盖逻辑（默认 stream，按配置可切 packet）。
- 增补协议结构化重置载荷类型 `RSTPayload`（为后续 RST 扩展保留）。
- 增加 packet 端到端测试与 mode 选择单元测试。

### 阶段验收

- 编译：`go build ./...` 通过。
- 测试：`go test ./httptun/...` 与 `go test ./...` 通过。

### 变更文件

- `httptun/client.go`
- `httptun/client_test.go`
- `httptun/server.go`
- `httptun/server_test.go`
- `service/httptun.go`
