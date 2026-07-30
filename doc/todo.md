# 下一阶段 TODO（Post-Phase 优化）

1. 将 `RSTPayload` 真正接入 upload/download 错误返回路径。
2. 为 packet 模式补充 seq/ack 语义和乱序保护。
3. 增加 Nginx 反代场景下的稳定性压测与指标观测。
4. 在 `doc/pnet.md` 增加完整 `httptun` 配置示例与排障章节。
5. 评估将 `httptun` 纳入统一 observability（metrics/tracing/log correlation）。
