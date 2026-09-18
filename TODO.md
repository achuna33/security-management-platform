# 项目待办清单

## 使用规则
1. 开始任务前认领任务并填写负责人、分支和验收标准。
2. 每项任务使用唯一编号，例如 `TODO-001`。
3. 每次提交前更新状态、完成内容、验证结果和下一步。
4. 代码、测试和文档达到验收标准后再标记完成。
5. 状态：`[ ]` 待办，`[~]` 进行中，`[x]` 已完成，`[!]` 阻塞。

来源：Java 引擎剩余缺口开发方案（S1–S7）。S3 已落地，其余未开发项如下。设计细节见会话方案，勿把本文件写成设计文档。

## 进行中

（无）

## 待办

（无）

## 已完成

### TODO-026 [x] JAVA_DEEP 能力对齐（S7）
- 负责人：本轮开发
- 目标：capabilities 与 Worker 一致；降级不得显示成 JAVA_DEEP 成功。
- 完成内容：`fieldSensitive=true`，points-to/bytecode/mixed/incremental 保持 false；compat fallback 已是 effectiveEngine=INTERNAL；任务列表展示 requested≠effective 的降级条。
- 验证：`JavaDeepStaticAnalysisEngineTest` 4 通过。
- 残留：未改「Java 高精度引擎」营销文案；无 SSA/points-to。

### TODO-025 [x] 外部基准分账（S6 / DEFAULT-P2-03）
- 负责人：本轮开发
- 目标：SQLI/CMDI/XSS/PATH 子集只跑 INTERNAL_FAST，P/R 相对快照下降超 5% 失败。
- 完成内容：`InternalFastBenchmarkGate` 固定 `engine=INTERNAL_FAST`，8 条 Juliet 风格样例，快照 P=R=1.0，最大允许下降 0.05。不与 JAVA_DEEP/AI 混算，也不是 lightweight-detector 基线。
- 验证：`InternalFastBenchmarkGateTest` 通过。
- 残留：未接入完整 OWASP Benchmark zip；PATH 子集用 Runtime.exec 代理用户可控路径。



### TODO-023 [x] 版本化框架模型包（S4 / DEFAULT-P2-01）
- 负责人：本轮开发
- 目标：Java 首包 + 健康检查后才宣称 frameworkModels；合成 CALLS 带模型身份。
- 完成内容：`java-framework-models-v1.json`（Spring MVC / Kafka·Rabbit / MyBatis `${}` / ObjectInputStream）；`JavaFrameworkModelPackService` 健康检查；`CPGEdge.createSyntheticCallsEdge` 写入 modelId/version/confidence/reason；默认引擎 capabilities 跟随包健康状态。
- 验证：`JavaFrameworkModelPackServiceTest`、`InternalFastStaticAnalysisEngineTest` 通过。
- 残留：合成边尚未批量写入 Neo4j 全图；SourceClassifier 仍用内置标记，未改为读包。

### TODO-024 [x] 增量扫描 5 条验收自动化（S5 / TODO-004）
- 负责人：本轮开发
- 目标：五条验收有自动化证据。
- 完成内容：IDENTICAL 必须制品 SHA-256 + 范围指纹；`effectiveMode`/`fallbackReason` 写入计划与 finalSnapshot；任务快照路径失效禁止回退项目当前文件；增量调用图失败 warning 后回退全量；删除文件不继承旧洞（既有 merger 测例）。
- 验证：`IncrementalScanPlannerTest`、`TaskArtifactBinderTest`、`ScanPipelineResultTest`、`IncrementalScanResultMergerTest`、`IncrementalSastFilterTest` 通过。
- 残留：`removedCount` 未单独落库字段，删除语义由 merger 跳过拷贝证明。

### TODO-022 [x] V2 污点语义（S1 / DEFAULT-P1-03 可交付子集）
- 负责人：本轮开发
- 目标：调用上下文隔离、sanitizer 支配 sink、全参回退不得权威阴性。
- 完成内容：单方法终判走 `TaintEvidenceVerdictPolicy`（命中+假定=CANDIDATE，未确认+假定=INCONCLUSIVE）；sanitizer 仅当行号早于 sink 才 SANITIZED；多调用点标 `incompleteTaintBinding`。
- 验证：`SingleMethodTaintAnalyzerTest` 14、`TaintTrackingV2MultiHopTest` 3、`TaintEvidenceVerdictPolicyTest` 3、`CallContextKeyTest` 通过。
- 残留：无完整 CFG 支配/points-to；多调用点仍合并索引但不得 PROVEN。

### TODO-020 [x] 默认引擎截断可见（S2 / DEFAULT-P1-04）
- 负责人：本轮开发
- 目标：Sink/路径超限时 PARTIAL，展示已分析/未分析数量，禁止「扫完、0 洞」伪装。
- 完成内容：Sink 按 logicalId `SKIP/LIMIT` 分页直到预算耗尽或扫完；warning `TAINT_QUERY_TRUNCATED`；stageMetrics 含 analyzed/unanalyzed sink 与 path；任务列表/扫描完成提示/漏洞列表展示截断。
- 验证：`SastRuleExecutionResultCoverageTest`、`SastCallChainQueryServiceTest`（18）通过。
- 残留：断点续扫、超时单独 warning 码（现有 `SAST_RULE_QUERY_TIMEOUT` 仍走 PARTIAL）。

### TODO-021 [x] 默认引擎任务生命周期（S3 / DEFAULT-P1-06）
- 负责人：本轮开发
- 目标：`completedResults` TTL+容量；取消传到 SAST 检查点；取消后不 complete、不覆盖 CANCELLED/TIMEOUT。
- 完成内容：`AnalysisResultRetentionCache`、`AnalysisCancellationRegistry`、`EngineCancelProgressReporter`；`InternalFastStaticAnalysisEngine` collect 回落 `analysis_runs`；规则/污点/落库前 `checkCancelled`。
- 验证：`AnalysisResultRetentionCacheTest`、`EngineCancelProgressReporterTest`、`InternalFastStaticAnalysisEngineTest`（含取消不 complete、collect 回落）通过。
- 残留：断点续扫、全链路每个 Neo4j 调用的中断（属 TODO-020/后续）；JAVA_DEEP 进程内缓存不在本项。

## 提交记录

| 日期 | 提交号 | 任务编号 | 本次完成内容 | 验证结果 | 下一步 |
| ---- | ------ | -------- | ------------ | -------- | ------ |
| 2026-09-17 | 待提交 | TODO-021 | S3 生命周期：有界缓存、取消登记、SAST 检查点 | 上述 Surefire 通过 | 未开发项已入 TODO-020/022–026 |
| 2026-09-17 | 待提交 | TODO-020 | S2 截断可见：分页查询、TAINT_QUERY_TRUNCATED、前端提示 | SastCallChainQueryServiceTest 18 通过；SastRuleExecutionResultCoverageTest 通过 | 下一刀 TODO-022 |
| 2026-09-17 | 待提交 | TODO-022 | S1 污点语义：sanitizer 支配、全参 CANDIDATE、多调用点降信 | SingleMethodTaintAnalyzerTest 14 + V2 多跳 3 通过 | 下一刀 TODO-023 或 TODO-024 |
| 2026-09-17 | 待提交 | TODO-024 | 增量 5 条验收：哈希门槛、快照绑定、fallbackReason、图失败回退 | planner/binder/merger/result 测例通过 | 下一刀 TODO-023 |
| 2026-09-17 | 待提交 | TODO-023 | Java 框架模型首包 + 合成 CALLS 属性 + capabilities 跟随健康检查 | PackService + InternalFast 测例通过 | 下一刀 TODO-025 或 TODO-026 |
| 2026-09-17 | 待提交 | TODO-026 | JAVA_DEEP fieldSensitive 对齐 + 任务列表降级条 | JavaDeepStaticAnalysisEngineTest 4 通过 | — |
| 2026-09-17 | 待提交 | TODO-025 | INTERNAL_FAST 分账 8 样例 P/R 门禁 | InternalFastBenchmarkGateTest 通过 | 方案 S1–S7 均已有交付 |
