# 语言 Worker HTTP 出厂默认与 overlay 开/关/回滚（O-01）

出厂叙事：**CLI / 进程内路径默认可扫；HTTP worker 默认关。** 打开 HTTP 只用 compose overlay 或环境变量，撤 overlay 即回滚。

| 引擎 | 出厂 | 打开 HTTP/外置 | 回滚 |
|---|---|---|---|
| JAVA_DEEP | `enabled=false`，**`inspect-enabled=false`** | 扫描：`-f docker-compose.java-deep.yml` 或 `JAVA_DEEP_WORKER_ENABLED=true`（inspect 随之可用）。仅代码审计：`JAVA_DEEP_WORKER_INSPECT_ENABLED=true`（扫描仍关） | 去掉 overlay / 两开关设回 false |
| GO_DEEP | `analysis.go-deep.worker.enabled=true`（生产默认外置 :18085） | 基础 compose 已带 go-analysis-worker | `GO_DEEP_WORKER_ENABLED=false` 回落 detector |
| PHP_SAST | `enabled=true`，**`http-enabled=false`**（CLI） | `-f docker-compose.php-deep.yml` 或 `ANALYSIS_PHP_WORKER_HTTPENABLED=true` | 去掉 overlay；HTTP 失败仍可 `http_to_cli` |
| NODE_SAST | `enabled=true`，**`http-enabled=false`** | `-f docker-compose.node-deep.yml` 或 `ANALYSIS_NODE_WORKER_HTTPENABLED=true` | 去掉 overlay |
| CSHARP_SAST | `enabled=true`，**`http-enabled=false`** | `-f docker-compose.csharp-deep.yml` 或 `ANALYSIS_CSHARP_WORKER_HTTPENABLED=true` | 去掉 overlay |
| PYTHON_SAST | `enabled=true`，**`http-enabled=false`** | `-f docker-compose.python-deep.yml` 或 `ANALYSIS_PYTHON_WORKER_HTTPENABLED=true` | 去掉 overlay |
| CPP_SAST | `enabled=true`，**`http-enabled=false`**（CLI 需 pip install tree-sitter 依赖） | `-f docker-compose.cpp-deep.yml` 或 `ANALYSIS_CPP_WORKER_HTTPENABLED=true`；worker 失败恒 fail-closed（M0 无 compat 实现） | 去掉 overlay |

键在 `backend/src/main/resources/application.properties` 与 `backend-scan-orch-app/src/main/resources/application.properties` 对齐。`PhpWorkerSettingsParityTest` / `WorkerHttpFactoryDefaultsTest` 钉死 HTTP 出厂 false。
