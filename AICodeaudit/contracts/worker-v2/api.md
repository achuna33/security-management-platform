# worker-v2 API

## PHP SAST analysis worker

| 方法 | 路径 | 说明 | 成功状态 |
|---|---|---|---|
| GET | `/worker/v2/capabilities` | 能力发现，声明 `contractVersion=worker-v2` | 200 |
| POST | `/worker/v2/analysis-runs` | 提交异步分析，body 为 `AnalysisRequest` | 202 |
| GET | `/worker/v2/analysis-runs/{id}` | 轮询运行状态 | 200 |
| GET | `/worker/v2/analysis-runs/{id}/result` | 获取单体 facts 或分片清单 | 200 |
| GET | `/worker/v2/analysis-runs/{id}/shards/{index}` | 获取一个 facts 分片 | 200 |
| POST | `/worker/v2/analysis-runs/{id}/cancel` | 幂等取消，`RUNNING -> CANCELLED` | 200 |

所有请求使用 `X-Worker-Token` 鉴权。重复 `analysisRunId` 必须返回
`409 CONFLICT`，不存在的 run 返回 `404 NOT_FOUND`。

提交请求可通过 `analyzerOptions.factsSharding` 协商分片：

```json
{
  "enabled": true,
  "targetShardFiles": 100
}
```

结果为单体时返回 `facts`；分片时返回 `facts: null` 以及：

```json
{
  "version": 2,
  "count": 6,
  "path": "/worker/v2/analysis-runs/{id}/shards/{index}"
}
```

## 状态和取消

worker 提交立即返回 `RUNNING`。分析子进程负责将状态更新为
`COMPLETED` 或 `FAILED`。取消请求先持久化 `CANCELLED`，再发送终止信号；
子进程完成路径只允许覆盖 `RUNNING`，因此取消不会被完成结果反写。

## 错误

错误响应遵循 `schema/error.schema.json`，包括
`UNAUTHORIZED`、`VALIDATION_FAILED`、`NOT_FOUND`、`CONFLICT`、
`WORKER_RESULT_NOT_READY`、`METHOD_NOT_ALLOWED` 和 `INTERNAL_ERROR`。
