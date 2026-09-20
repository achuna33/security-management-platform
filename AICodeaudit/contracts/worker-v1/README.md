# worker-v1 契约（前案 P1 / M1）

backend 与分析 worker（go-analysis-worker :18085 / java-analysis-worker :18083）之间的 HTTP 契约单点固化。

- **端点**：`POST /worker/v1/analysis-runs`（提交）→ `GET /{id}`（状态）→ `GET /{id}/result`（结果）→ `POST /{id}/cancel`（取消）；同步交互：`POST /worker/v1/ast-dump`、`GET /worker/v1/capabilities`；鉴权头 `X-Worker-Token`。
- **契约版本**：`worker-v1`。不兼容变更必须升版本（`worker-v2`），不允许原地改语义。

## 目录

- `confidence-scale-v1.json`：各语言 worker 共用的 verdict→confidence 静态映射与贯通钉死/否定封顶（TODO-033）。
- `schema/`：四个 DTO 的 JSON Schema（草案性质，字段以 fixtures 为准绳）+ `error.schema.json`（统一失败体，TODO-017）+ `ast-dump-*.schema.json` + `capabilities-response.schema.json`（Inspect SPI）。
- `fixtures/`：golden 文件（由 backend Jackson 序列化生成，含 null 字段——null 也属于契约面，worker 必须容忍）。
  - `analysis-request.{minimal,full}.json`：backend → worker 的提交载荷；
  - `analysis-status.full.json`：worker → backend 的轮询状态；
  - `analysis-result.{minimal,full}.json`：worker → backend 的最终结果；
  - `analysis-handle.json`：提交响应；
  - `capabilities-go.json` / `capabilities-java.json`：go/java-analysis-worker 能力发现 golden（含可选 `auditDialect`）；
  - `error-*.json`：统一失败体每码一个 golden（9 码；wire/HTTP/retryable 以此为准绳，多语言实现共用）。
- `security-agent/`：security-agent-verifier 契约（contractVersion=`security-agent-verify-1`），
  含 `schema/`、`fixtures/`（verify-request、verify-result 三态、verify-batch、verification-handle、verification-run-status）。
- `ai-audit/`：ai-audit-worker 契约（contractVersion=`ai-audit-1`，方案 S4-4a CLI 承载薄壳），
  含 `schema/` 与 `fixtures/`（run-request/handle/status/result）。
- `api.md`：三组端点（分析 worker / security-agent verifier / ai-audit worker）、AI_MEM 外置预留字段说明、
  **错误响应章节（统一失败体 + worker 码表 + php CLI 退出码附录）**。

## 变更流程（先红后绿）

1. 改 backend DTO；
2. 重新生成 golden：
   - 分析契约：`cd backend && mvn test -Dtest=WorkerContractConformanceTest -Dcontract.update=true`
   - security-agent 契约：`cd backend && mvn test -Dtest=SecurityAgentContractConformanceTest -Dcontract.update=true`
   （可用 `-Dcontract.dir=` 指定目录）
3. 三端对拍同步：
   - backend：`mvn test -Dtest='WorkerContractConformanceTest,SecurityAgentContractConformanceTest'`
   - java-analysis-worker：`mvn test -Dtest=WorkerContractConformanceTest`
   - go-analysis-worker：`go test ./internal/model/`（DisallowUnknownFields 严格解码）
   - security-agent-verifier：`mvn test -Dtest=SecurityAgentContractConformanceTest`（严格解析）
4. 任一端未同步（红）则不允许合入；schema 文档随 fixtures 一并更新后提交。

## 约束

- server 上下文字段（`scanExecutionContext` / `incrementalScanPlan`）永远不出现在 wire 格式（backend 侧测试静态断言 @JsonIgnore）。
- 三端对 unknown 字段的容忍策略不同（go 严格、java 宽松），但**契约面以 fixtures 为唯一事实源**——backend 加字段必须同步两 worker 的容忍字段（参考 `internal/model/model.go` 中 "worker 仅容忍" 注释块）。
- **错误契约（TODO-017）**：全部 HTTP worker 失败输出 `error.schema.json` 定义的标准失败体
  （`{"success":false,"errorCode","message","retryable"[,"requestId"[,"details"]]}`，与平台
  `docs/api/errors-and-conventions.md` 同构）；`errorCode` 值域为平台 `ErrorCode` 的 worker 子集，
  各实现侧由契约测试对拍钉死：java 三 worker `WorkerErrorContractTest`/`VerifierErrorContractTest`/`AiAuditErrorContractTest`
  + go `error_contract_test.go`。新增码先改平台枚举与本 schema，再同步各实现，否则对拍变红。

## 已由本契约拦截的漂移（2026-09-08 首次对拍发现）

- go `AnalysisMetrics` 缺 `failedFileCount/failedRuleCount/timedOutStageCount/truncatedResultCount/persistenceFailureCount`；
- go `UnifiedFinding` 缺 `vulnerabilityId`、`AnalysisWarning` 缺 `ruleId/unresolvedClassCount/sampleUnresolvedClasses/requestedClasspathMode/effectiveClasspathMode`；
- java worker `AnalysisResult` 缺 `completeness/analysisLevel/callGraph`、`AnalysisStatus` 缺 `completeness/metrics/warnings`、`AnalysisMetrics` 缺 5 个计数字段。

以上漂移在 2026-09-08 首次对拍中已全部补齐（各端标注"worker 仅容忍"）。security-agent 契约入列时（S2）同步完成 backend 侧 DTO 物化（`agent/worker/` 五类，替换 LinkedHashMap 手拼）。
