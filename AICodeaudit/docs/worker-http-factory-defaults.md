# 语言 Worker HTTP 出厂默认与 overlay 开/关/回滚（O-01）

出厂叙事：**CLI / 进程内路径默认可扫；HTTP worker 默认关。** 打开 HTTP 只用 compose overlay 或环境变量，撤 overlay 即回滚。

| 引擎 | 出厂 | 打开 HTTP/外置 | 回滚 |
|---|---|---|---|
| JAVA_DEEP | `analysis.java-deep.worker.enabled=false` | `-f docker-compose.java-deep.yml` 或 `JAVA_DEEP_WORKER_ENABLED=true` | 去掉 overlay / 设回 false |
| GO_DEEP | `analysis.go-deep.worker.enabled=true`（生产默认外置 :18085） | 基础 compose 已带 go-analysis-worker | `GO_DEEP_WORKER_ENABLED=false` 回落 detector |
| PHP_SAST | `enabled=true`，**`http-enabled=false`**（CLI） | `-f docker-compose.php-deep.yml` 或 `ANALYSIS_PHP_WORKER_HTTPENABLED=true` | 去掉 overlay；HTTP 失败仍可 `http_to_cli` |
| NODE_SAST | `enabled=true`，**`http-enabled=false`** | `-f docker-compose.node-deep.yml` 或 `ANALYSIS_NODE_WORKER_HTTPENABLED=true` | 去掉 overlay |
| CSHARP_SAST | `enabled=true`，**`http-enabled=false`** | `-f docker-compose.csharp-deep.yml` 或 `ANALYSIS_CSHARP_WORKER_HTTPENABLED=true` | 去掉 overlay |

键在 `backend/src/main/resources/application.properties` 与 `backend-scan-orch-app/src/main/resources/application.properties` 对齐。`PhpWorkerSettingsParityTest` / `WorkerHttpFactoryDefaultsTest` 钉死 HTTP 出厂 false。
