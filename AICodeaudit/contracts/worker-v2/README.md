# worker-v2 契约

`worker-v2` 是 PHP SAST HTTP worker 的不兼容升级版本，独立于既有
`worker-v1`。facts 文档仍使用 `php-facts-v1`，因为 facts 数据结构版本与
worker HTTP 生命周期版本是两个不同的版本轴。

## PHP worker

- `GET /worker/v2/capabilities`
- `POST /worker/v2/analysis-runs`
- `GET /worker/v2/analysis-runs/{id}`
- `GET /worker/v2/analysis-runs/{id}/result`
- `GET /worker/v2/analysis-runs/{id}/shards/{index}`
- `POST /worker/v2/analysis-runs/{id}/cancel`

提交返回 `202 Accepted` 和 `RUNNING` handle。分析在独立 PHP 子进程中执行，
结果通过 `RunStore` 落盘；取消先原子写入 `CANCELLED`，再终止分析子进程，
避免完成与取消竞态覆盖终态。

请求必须携带 `X-Worker-Token`（可通过 `PHP_WORKER_AUTH_HEADER` 修改头名称）。
开发环境将 `PHP_WORKER_TOKEN` 留空时关闭鉴权；生产部署应配置非空 token。

`analyzerOptions.factsSharding.enabled=true` 时，大项目可返回
`factsShards={version:2,count,path}`，客户端按连续的 `shardIndex` 逐片取回，
并校验 `shardCount`、schema、project 和 incremental 标头一致后合并。

重复 `analysisRunId` 返回 `409 CONFLICT`。所有错误使用 `schema/error.schema.json`
定义的统一失败体。
