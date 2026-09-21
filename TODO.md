# 项目待办清单

## 使用规则
1. 开始任务前认领任务并填写负责人、分支和验收标准。
2. 每项任务使用唯一编号，例如 `TODO-001`。
3. 每次提交前更新状态、完成内容、验证结果和下一步。
4. 代码、测试和文档达到验收标准后再标记完成。
5. 状态：`[ ]` 待办，`[~]` 进行中，`[x]` 已完成，`[!]` 阻塞。
6. **待办完成即更新本文件（强制）**：验收通过后必须在同一次提交（或紧随其后的提交）中回写本台账——改状态、写完成内容与验证结果、追加「提交记录」。只合代码不回写台账视为未完成。

来源：Java 引擎剩余缺口开发方案（S1–S7）及 Security Agent 阶段 5.3 收尾。  
2026-09-19 对照代码与 `AICodeaudit/更新日志.md` 核实：TODO-020～028 均已落地。设计细节见各方案文档，勿把本文件写成设计文档。  
2026-09-20：扫描引擎专项能力增强问题台账已入库，实现未认领，见 TODO-030。

## 核实摘要（2026-09-19）

| 编号 | 台账状态 | 核实结论 |
| ---- | -------- | -------- |
| TODO-028 | [x] | 代码在：nbf E4 + nimbus stub/analyzer。残留仍开放（nonce/窗口边界/java-jwt 旧 API/多语言样本）。 |
| TODO-027 | [x] | 2026-09-19 回归：verifier 40、主平台 agent 相关 17 通过。nbf 已由 TODO-028 覆盖。联调健康检查未跑。 |
| TODO-026 | [x] | `fieldSensitive=true` 在 `JavaDeepStaticAnalysisEngine`。展示文案残留已于 2026-09-18 收口。无 SSA/points-to 仍开放。 |
| TODO-025 | [x] | `InternalFastBenchmarkGate` 仍在。未接完整 OWASP Benchmark zip。 |
| TODO-024 | [x] | 增量五条验收测试类仍在。`removedCount` 未单独落库。 |
| TODO-023 | [x] | 2026-09-19 回归：scan-orch 21 + InternalFast 6 + V2 多跳 3。原残留（读包、写 Neo4j）已于 2026-09-18 落地。 |
| TODO-022 | [x] | `TaintEvidenceVerdictPolicy` 与相关测试仍在。无完整 CFG 支配。 |
| TODO-021 | [x] | 生命周期缓存/取消登记仍在。断点续扫、全链路 Neo4j 中断仍开放。 |
| TODO-020 | [x] | 截断可见仍在。超时独立码 `TAINT_QUERY_TIMEOUT` 已于 2026-09-18 落地；断点续扫仍开放。 |

未列入本文件、但工作区另有进行中的工作（审计 UX 术语整改已提交；AI 配置总览/模型注册表未提交）不在本次核实范围内，需另立编号后再认领。

## 进行中

### TODO-044 [~] O-03 取消后停止 Neo4j 访问 + JAVA_DEEP 缓存有界
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～043 混提）
- 目标：扫描线程绑定取消探针，Neo4j 查询/框架合成边写入前检查；JAVA_DEEP `completedResults` 改 TTL 缓存。
- 验收标准：
  - [x] `Neo4jCancellationGuard` 取消时抛 `ScanCancelledException`
  - [x] `Neo4jServiceImpl.executeQuery` 与 `FrameworkModelGraphWriter` 调用探针
  - [x] JAVA_DEEP 使用 `AnalysisResultRetentionCache`
- 进度：JDK8 `Neo4jCancellationGuardTest`、`AnalysisResultRetentionCacheTest` 通过。断点续扫不在本切片。
- 下一步：独立 commit

### TODO-042 [~] J-05 附加检测器不得冒充主引擎污点完成
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～041 混提）
- 目标：轻量文本检测与调用图污点分口径；Python/JS 在 INTERNAL 上检测器零命中不得宣称 SAST 完成。
- 验收标准：
  - [x] `ArtifactDetectorCoverageMerge`：python/ts + INTERNAL 零命中 → PARTIAL + NOT_MAIN_ENGINE_TAINT
  - [x] java 主引擎 COMPLETE 不被 detector 0 改档
  - [x] NODE_SAST 的 JS 保持主引擎 completeness
- 进度：JDK8 ArtifactDetectorCoverageMergeTest 4 + ScanPipelineWorkerTest 7 + ArtifactSimpleDetectorScanServiceTest 45 通过。
- 下一步：独立 commit

### TODO-039 [~] CodeQL CQL-4 配置严格校验
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～038 混提）
- 目标：非法 `codeql.runner.mode` / local 缺 CLI 抛 `CODEQL_CONFIG_INVALID`（400）；关闭默认可静默 docker→local。
- 验收标准：
  - [x] mode 仅 docker/local
  - [x] local 且 cli.path 不存在则失败
  - [x] CodeQL 提交 php 语言失败
  - [x] `autoFallback.enabled` 默认 false
- 进度：JDK8 `CodeQlRunnerConfigTest` + `CodeQlStaticAnalysisEngineTest` 通过。
- 下一步：独立 commit

### TODO-038 [~] CodeQL CQL-3 项目级互斥 + SAST 资源许可
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～037 混提）
- 目标：同一 projectId 同时只跑一条 CodeQL；`requiresSastPermit=true` 走流水线 SAST 许可。
- 验收标准：
  - [x] capabilities `requiresSastPermit=true`
  - [x] 同项目第二条 FAILED，degradedReason 含「已有 CodeQL」
  - [x] 第一条仍能 COMPLETED
- 进度：JDK8 `CodeQlStaticAnalysisEngineTest` 通过。
- 残留：CQL-4 配置 4xx。
- 下一步：独立 commit

### TODO-037 [~] CodeQL CQL-2 submit 异步接入阶段线程池
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～036 混提）
- 目标：`CodeQlStaticAnalysisEngine.submit` 立即 RUNNING；分析在 `ScanStageExecutorService.SAST_RULE` 执行；`collect` 等待终态。
- 验收标准：
  - [x] submit 返回 RUNNING，query 在执行中为 RUNNING
  - [x] collect 等到 COMPLETED
  - [x] 既有 capabilities 诚实测试仍绿
- 进度：JDK8 `CodeQlStaticAnalysisEngineTest` 通过。
- 残留：CQL-3 项目级并发闸门、CQL-4 配置 4xx。
- 下一步：独立 commit

### TODO-036 [~] CodeQL CQL-1 工作目录清理 + CQL-5 能力位诚实
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～035 混提）
- 目标：S3 L-CODEQL — 关闭 Files.walk 泄漏；capabilities 不宣称 pointsTo/frameworkModels/callGraph。
- 验收标准：
  - [x] `CodeQlWorkDirs.deleteQuietly` 删除嵌套 workDir
  - [x] `CodeQlEngine` finally 走该清理
  - [x] capabilities 仅 java/go、`callGraph=false`、`frameworkModels=false`、`pointsTo=false`
- 进度：JDK8 `CodeQlWorkDirsTest` + `CodeQlStaticAnalysisEngineTest` 通过。
- 残留：CQL-2 异步队列、CQL-3 并发闸门、CQL-4 配置 4xx 未做。
- 下一步：独立 commit

### TODO-035 [~] PHP M-R1 图等价与查询 SLA 脚本
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～034 混提）
- 目标：入库 `php-neo4j-graph-equiv.sh` / `php-neo4j-query-perf.sh`；规范化 diff 单测绿。
- 验收标准：
  - [x] 相同图乱序 `totalChanges=0`（`PhpGraphSnapshotServiceTest`）
  - [x] equiv 脚本默认可复现（JDK8 单测）；无 live 环境不假装压测
  - [x] query-perf 四端点 p95 脚本入库，未配 URL 时 SKIP
- 进度：脚本 + 单测已落地。JDK8 `PhpGraphSnapshotServiceTest` 通过。
- 残留：10 万行写入 Neo4j 的 p95 数字、Laravel 抽查未做。
- 下一步：独立 commit

### TODO-032 [~] C# 源码路径去掉双污点引擎
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029/030 混提）
- 目标：`.cs` 只跑 CompilationTaintEngine；行级 TaintEngine 仅 IL 反编译。
- 验收标准：
  - [x] 源码管线不再 `new TaintEngine(...).Analyze(inventory, facts)`
  - [x] ConcatSql 源码扫描仍可 PROVEN（confidence=1.0），同 sink 不重复
  - [x] 无数据流的行级噪声不出 CANDIDATE
  - [x] 参数化 SQL 源码路径不得 PROVEN
  - [x] Dnlib 反编译仍构造 TaintEngine
- 进度：代码已落地。dotnet test 7 通过（含 SourcePathCompilationTaintTests）；`CsharpWorkerVerdictCapSourceTest` 通过。
- 下一步：独立 commit

### TODO-031 [~] ThinkPHP 框架 CVE / 调度器 gadget 检出（PR1）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 目标：按 `AICodeaudit/docs/php-thinkphp-framework-cve-gadget-design.md` 落地 PR1——调度器签名检测器默认关闭。
- 验收标准：
  - [x] `ThinkPhpCveDetector` 对脆弱切片出 CANDIDATE/medium/0.45；已打补丁 0 条；无 composer 仍报；双核取内嵌脆弱树
  - [x] 嵌套 `tp5-lab/` 经 `AnalysisPipeline` 检出；flag 默认 false 不冒泡
  - [x] `ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED` 由 `AnalysisPipeline::frameworkCveEnabled()` 读取；Java CLI 写入子进程 env
  - [x] PR2 `php-debug-enabled` 识别 ThinkPHP `app_debug`（`.env` 优先去重；不得升 RCE）
  - [x] PR3 规则种子 `php-thinkphp-invokefunction-rce` medium/PATTERN/`FRAMEWORK_RCE`；catalog 展示名；出厂 flag true；黄金样例第 14 条
  - [x] PR4 Packagist `topthink/framework` CVE-2018-20062 `[5.0.0, 5.0.23]` 情报种子；mergeTask 双命中不镜像 SCA 缺陷；AI 桥接跳过
  - [x] SAST 阶段即落缺陷：签名改为 PROVEN/high（CVE-2018-20062 文案），默认「已证明」列表可见；种子 medium→high 回填
- 进度：PR1–PR4 代码已落地。
- 下一步：无（本切口完成）

### TODO-030 [~] 扫描引擎专项能力增强（S1 Inspect）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（工作区已有 inspect WIP；**独立提交，不与 TODO-029 日志迁移混 commit**）
- 目标：ENG-4～ENG-8 — Inspect 契约与能力位诚实；不实现 Java 归档 CPG、不补 Go/JS/C# worker inspect 端点。
- 验收标准：
  - [x] `language-analysis-inspect-spi-design.md` 非空，矩阵覆盖 java/go/php/js/csharp
  - [x] `CodeAuditPage` 对所有语言优先 `supportedTabs`；兜底不得宽于 Server
  - [x] PHP 兜底与 worker 可达性一致，不再写「AST 未开放」而与四端点矛盾
  - [x] 归档 zip 内 `.java`：不请求 CPG 成功图；空态说明仅 .class / 单文件 .java
  - [x] JS/C# 缺 inspect 时 ast/antlr/cpg/goToDefinition=false；Go 无语法树/CPG
  - [x] C#/Node `frameworkModels` 不得静态 true（无健康检查则 false）
  - [x] `LanguageInspectServiceTest` 覆盖 java/go/php/js/csharp；`EngineInspectServiceTest` 钉死归档 .java CPG 失败体
- 进度：S1 代码已落地。JDK8 Surefire：LanguageInspect 7、EngineInspect 5、Csharp+Node capabilities 通过。**未做浏览器实机**。Java 迁 worker（E-04 残留）不在本切片。
- 下一步：浏览器点验代码审计 Tab；独立 commit 勿与 TODO-029 混提

### TODO-029 [~] 分布式部署后平台设置系统日志迁移
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（按要求不新开分支）
- 目标：设置→系统日志在独立 scan-orch 下可读 scan/codeql/vulnintel；内嵌模式行为不变。
- 进度：common 尾读取 + orch 文件日志与 `/internal/logs` + backend 按类型转发 + 设置页来源提示。
- 验证：JDK8 `FileLogTailReaderTest` 6、`InternalLogTokenFilterTest` 4、`ScanOrchLogServiceTest` 1、`SystemLogServiceImplTest` 7、`ScanOrchLogClientTest` 3 通过。未做浏览器实机。
- 下一步：独立 orch 切流后配 `SCAN_ORCH_BASE_URL` + `SCAN_ORCH_INTERNAL_TOKEN`；编排进程尚未接管扫描执行时 scan.log 仍可能为空。

## 待办

S3 与 J-05/O-03/O-04（完整 OWASP、detector≠主引擎）不在 S2 合同内。

## 已完成

### TODO-034 [x] Node 中间件跨函数 req 属性污点
- 完成内容：Express `req.prop` 跨函数污点/净化。
- 验证：`node src/pipeline.test.js`。

### TODO-043 [x] O-02 Inspect 与 Neo4jController 共用 by-file Cypher
- 完成内容：`CallGraphByFileQueries` 单一 Cypher/路径口径；`Neo4jController` 委托。Inspect 服务仍待 TODO-030 一并入库。
- 验证：JDK8 `CallGraphByFileQueriesTest`、`EngineInspectServiceTest`、`Neo4jControllerCallGraphByFileTest`。

### TODO-041 [x] O-01 语言 worker HTTP 出厂关闭与 overlay 回滚
- 完成内容：scan-orch-app 补齐 java-deep/go-deep 出厂键；`worker-http-factory-defaults.md`；HTTP 出厂 false 单测；node/csharp overlay 头注开/关/回滚。
- 验证：JDK8 `WorkerHttpFactoryDefaultsTest` + `PhpWorkerSettingsParityTest`。

### TODO-040 [x] Go L-GO 能力位诚实与 detector 降级可见
- 完成内容：`AST_HEURISTIC` 钉死；detector 回退 `degradedReason` + `GO_DEEP_COMPAT_FALLBACK`。未实现 SSA。
- 验证：JDK8 `GoDeepStaticAnalysisEngineTest`。

### TODO-033 [x] 扫描引擎置信度标准统一
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～032 混提）
- 目标：各语言 worker 对同一 verdict 使用 Java/Go `TaintConfidencePolicy` 口径（轨迹 PROVEN=1.0，静态 PROVEN=0.95，CANDIDATE=0.45，否定封顶 0.4）。
- 完成内容：共享契约 `confidence-scale-v1.json`；C#/Java Deep/PHP/Node 赋分对齐；设计文档旧数字回写；AI 审计默认阈值 0.5 闸门测试。
- 验证：PHP 校准 30 + Facts 65；Node pipeline；C# worker 6；JDK8 `TaintConfidencePolicyTest`、`HitDefectAuditOrchestratorCandidateTest`。未做浏览器实机、未回刷历史行。
- 残留：ThinkPHP CVE 赋分 1.0 随 TODO-031 文件提交；`PhpStaticAnalysisEngineTest` mock 签名失败与本切片无关。

### TODO-031 [x] 扫描引擎专项能力增强（S2 Java 默认引擎）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（**独立 commit，不与 TODO-029/030 混提**）
- 目标：S2 合同：无假 PROVEN（ASSUMED/不完整/非支配 sanitizer/字段别名）；JPA+Security 入包；截断 resume cursor 且 PARTIAL。
- 完成内容：链首 assumed 读包；WebFlux/JPA/Security 入口；字段别名 CANDIDATE；`TaintQueryResumeCursor`；包 1.3.0。
- 验证：JDK8 scan-orch Surefire 43 通过（verdict/alias/resume/pack/classifier/initializer）。
- 残留：完整 SSA/CFG；Neo4j 实机续扫联调；OWASP 全量（O-04）。

### TODO-028 [x] Security Agent 阶段 5.3 收尾：未来 nbf 变异 + nimbus-jose-jwt 库适配
- 负责人：本轮开发
- 目标：补齐时间维度变异（nbf）与第三类 JWT 库适配；不破坏既有 80 项 agent 测试。
- 完成内容：① 时间声明 Harness 升级双断言——过期 exp Token（exit 29）与"合法 exp + 未来 nbf"Token（exit 32）同轮复现，新增 `TOKEN_NOT_BEFORE_ACCEPTED_REPRODUCED`（E4）；exp/nbf 守门拆分为 `hasExpiryEnforcement`/`hasNotBeforeEnforcement`，"查 exp 未查 nbf"可被独立复现。② JWT stub 数字 claim 支持并修复引号扫描跨值 bug（数字值后跟字符串键时 `get("exp")` 会返回下一个键名）——Auth0/JJWT/nimbus 三套 stub 的 value() 改为"先判类型再取值"。③ nimbus-jose-jwt 适配：worker 新增 SignedJWT/PlainJWT/JWT/JWTClaimsSet/JWSVerifier stub 与 `signedjwt/plainjwt/jwsobject.parse` 不安全解析信号；analyzer `JWT_DECODE` 加 nimbus 信号，同窗口出现显式 `.verify(`/`JWSVerifier` 时不报 BYPASS。
- 验证：verifier 全量 40 测试（新增 nimbus E4、exp 存在性复现、nbf 独立复现 3 例）；backend agent 包全量 80 测试（JDK 8，新增 nimbus 候选/verify 排除 2 例）。
- 残留：nonce 一次性需服务端状态归入阶段 5.4；重放窗口边界变体、更多 JWT 库（java-jwt 旧版 API）、Crypto/Mask 多语言样本待后续。

### TODO-027 [x] Security Agent 阶段 5.3 收尾：Token 过期 exp 与签名重放窗口 E4 动态 Harness
- 负责人：本轮开发
- 目标：补齐文档 §25 第一项「签名时间戳/重放窗口」动态复现；不得改变既有模板行为。
- 完成内容：`TOKEN_CLAIM_VALIDATION_MISSING` 新增过期 Token 维度——窗口仅有声明存在性检查而缺过期时间校验信号（无 `verify(`/`parseClaimsJws`/时钟+exp）时跑 `JWT_EXPIRED_CLAIM_DYNAMIC`（payload 含 `exp=now-86400`），复现则由 DISPROVED 翻转为 E4 `TOKEN_EXPIRED_ACCEPTED_REPRODUCED`；`SIGNATURE_INVALID_INPUT_ACCEPTED` 新增重放窗口维度——识别带时间戳参数（timestamp/nonce/ts）的三参验签方法，无 `System.currentTimeMillis`/`Math.abs` 窗口比较信号时跑 `SIGNATURE_REPLAY_WINDOW_DYNAMIC`（过期 172800s 时间戳签名被接受 → E4 `SIGNATURE_REPLAY_WINDOW_MISSING_REPRODUCED`），未复现落回原无效签名逻辑。主平台 reasonCode 透传，无契约变更。
- 验证：`security-agent-verifier` 全量 37 测试通过（含新增 4 例：过期 Token 翻转复现、过期校验存在保持 DISPROVED、重放窗口复现、窗口比较守门回落）。
- 回归核实（2026-09-19，只跑测试不改代码）：verifier 全量 40 通过（`VerificationExecutorTest` 18，含 TODO-027 四例仍绿；总数较原 37 多出 TODO-028 的 nbf/nimbus）。主平台 JDK 8：`TokenSignatureStaticVerifierTest` 5、`CryptoPrivacyRiskAnalyzerTest` 5、`CryptoPrivacyStaticVerifierTest` 5、`SecurityAgentVerifyWorkerClientTest` 2，合计 17 通过。未做 Worker 实机 `/status` 探活。
- 残留：未来 nbf 已由 TODO-028 覆盖；重放窗口边界 / nonce 一次性变异、更多 JWT 库适配、Crypto/Mask 多语言样本、Worker↔主平台联调与健康检查待后续工作包。

### TODO-026 [x] JAVA_DEEP 能力对齐（S7）
- 负责人：本轮开发
- 目标：capabilities 与 Worker 一致；降级不得显示成 JAVA_DEEP 成功。
- 完成内容：`fieldSensitive=true`，points-to/bytecode/mixed/incremental 保持 false；compat fallback 已是 effectiveEngine=INTERNAL；任务列表展示 requested≠effective 的降级条。
- 验证：`JavaDeepStaticAnalysisEngineTest` 4 通过。
- 核实（2026-09-19）：`JavaDeepStaticAnalysisEngine` 仍声明 `fieldSensitive=true`。展示文案残留已于 2026-09-18 收口——`analysisEngine.ts` 展示 label 为「Java 深度引擎」「Go AST 引擎」，`Java高精度引擎` 仅作历史归一键。
- 残留：无 SSA/points-to。

### TODO-025 [x] 外部基准分账（S6 / DEFAULT-P2-03）
- 负责人：本轮开发
- 目标：SQLI/CMDI/XSS/PATH 子集只跑 INTERNAL_FAST，P/R 相对快照下降超 5% 失败。
- 完成内容：`InternalFastBenchmarkGate` 固定 `engine=INTERNAL_FAST`，8 条 Juliet 风格样例，快照 P=R=1.0，最大允许下降 0.05。不与 JAVA_DEEP/AI 混算，也不是 lightweight-detector 基线。
- 验证：`InternalFastBenchmarkGateTest` 通过。
- 残留：未接入完整 OWASP Benchmark zip；PATH 子集用 Runtime.exec 代理用户可控路径。

### TODO-023 [x] 版本化框架模型包（S4 / DEFAULT-P2-01）
- 负责人：本轮开发
- 目标：Java 首包 + 健康检查后才宣称 frameworkModels；合成 CALLS 带模型身份。
- 完成内容：`java-framework-models-v1.json`（Spring MVC / Kafka·Rabbit / MyBatis `${}` / ObjectInputStream）；`JavaFrameworkModelPackService` 健康检查；`CPGEdge.createSyntheticCallsEdge` 写入 modelId/version/confidence/reason；默认引擎 capabilities 跟随包健康状态。后续收口：`FrameworkModelEntry.sourceKind` + 包 v1.1.0 超集标记；`SourceClassifier` 优先读包、内置兜底；`FrameworkModelGraphWriter.persist` 在调用图构建后 MERGE 合成 CALLS。
- 验证：`JavaFrameworkModelPackServiceTest`、`InternalFastStaticAnalysisEngineTest` 通过。
- 回归核实（2026-09-19，只跑测试不改代码）：scan-orch 21 通过——`JavaFrameworkModelPackServiceTest` 5、`SourceClassifierTest` 5、`V2TaintSourceInitializerTest` 9、`FrameworkModelGraphWriterTest` 2。backend JDK 8：`InternalFastStaticAnalysisEngineTest` 6、`TaintTrackingV2MultiHopTest` 3。未做 Neo4j 实机全图写入。
- 残留：原列两条（合成 CALLS 写 Neo4j、SourceClassifier 读包）已落地。DEFAULT-P2-01 未覆盖的 JPA/Hibernate、WebFlux、Spring Security 扩包不在本项。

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
- 完成内容：Sink 按 logicalId `SKIP/LIMIT` 分页直到预算耗尽或扫完；warning `TAINT_QUERY_TRUNCATED`；stageMetrics 含 analyzed/unanalyzed sink 与 path；任务列表/扫描完成提示/漏洞列表展示截断。后续收口：查询级时间预算耗尽走独立码 `TAINT_QUERY_TIMEOUT`（与数量/深度上限截断分流），前端横幅同时识别两码。
- 验证：`SastRuleExecutionResultCoverageTest`、`SastCallChainQueryServiceTest`（18）通过。
- 核实（2026-09-19）：`SastRuleNeo4jEngine` / 前端 `CodeAuditPage`、`ProjectVulnerabilityList` 已识别 `TAINT_QUERY_TIMEOUT`。
- 残留：断点续扫。

### TODO-021 [x] 默认引擎任务生命周期（S3 / DEFAULT-P1-06）
- 负责人：本轮开发
- 目标：`completedResults` TTL+容量；取消传到 SAST 检查点；取消后不 complete、不覆盖 CANCELLED/TIMEOUT。
- 完成内容：`AnalysisResultRetentionCache`、`AnalysisCancellationRegistry`、`EngineCancelProgressReporter`；`InternalFastStaticAnalysisEngine` collect 回落 `analysis_runs`；规则/污点/落库前 `checkCancelled`。
- 验证：`AnalysisResultRetentionCacheTest`、`EngineCancelProgressReporterTest`、`InternalFastStaticAnalysisEngineTest`（含取消不 complete、collect 回落）通过。
- 残留：断点续扫、全链路每个 Neo4j 调用的中断；JAVA_DEEP 进程内缓存不在本项。

## 提交记录

| 日期 | 提交号 | 任务编号 | 本次完成内容 | 验证结果 | 下一步 |
| ---- | ------ | -------- | ------------ | -------- | ------ |
| 2026-09-21 | 待提交 | TODO-034 | Node 中间件 req.prop 跨函数污点 | pipeline.test.js | — |
| 2026-09-21 | 待提交 | TODO-034 | Node 中间件 req.prop 跨函数污点 | pipeline.test.js | — |
| 2026-09-21 | ce51faf | TODO-043 | O-02 by-file Cypher 收口到 CallGraphByFileQueries | CallGraphByFileQueriesTest + Neo4jControllerCallGraphByFileTest | — |
| 2026-09-21 | 707ac4d | TODO-041 | O-01 HTTP 出厂关 + overlay 回滚文档 | WorkerHttpFactoryDefaultsTest | — |
| 2026-09-21 | 18a1592 | TODO-040 | Go AST_HEURISTIC 与 detector 降级可见 | GoDeepStaticAnalysisEngineTest | — |
| 2026-09-20 | f1ef936 | TODO-033 | 扫描引擎置信度标准统一：契约 + C#/Java Deep/PHP/Node 赋分 + 文档 + AI 闸门 | PHP 校准 30、Facts 65、Node pipeline、C# 6、JDK8 TaintConfidencePolicy + HitDefectAuditOrchestratorCandidate | — |
| 2026-09-20 | fa9a139 | TODO-031 | S2：假 PROVEN 封顶、鉴定入口不污兄弟 String、JPA/Security 包 1.3.0、字段别名 CANDIDATE、TaintQueryResumeCursor | JDK8 scan-orch Surefire 46 通过 | — |
| 2026-09-20 | 待提交 | TODO-030 | S1 Inspect：SPI 文档、全语言 supportedTabs、归档 .java CPG 失败体、C#/Node frameworkModels=false | JDK8 LanguageInspect 7 + EngineInspect 5 + Csharp/Node capabilities 通过；未做浏览器 | 独立 commit；浏览器点验；S2 另开 |
| 2026-09-20 | 待提交 | TODO-030 | 按问题台账重写 `development-goals.md` §4（ENG-3a～14、CQL-5）与排期；问题台账已入库 | 文档对照：ENG-1/3 不再标未开始；S1=Inspect | 确认 S1 后门禁再改业务代码 |
| 2026-09-19 | 待提交 | 台账核实 | 对照代码/更新日志核实 TODO-020～028；已落地残留回写；开发规范补「完成即更新台账」 | 见核实摘要；TODO-023/027 当日回归仍绿 | 开放残留另立编号后再做 |
| 2026-09-19 | 无代码变更 | TODO-023 | 回归核实：框架模型包 + SourceClassifier 读包 + 合成 CALLS 写图 | scan-orch 21 + backend InternalFast 6 + V2 多跳 3 通过 | DEFAULT-P2-01 扩包（JPA/WebFlux/Security）另立 |
| 2026-09-19 | 无代码变更 | TODO-027 | 回归核实：exp 过期 Token 与签名重放窗口 E4 Harness | verifier 40 通过；主平台 agent 相关 17 通过 | 残留仍开放：窗口边界/nonce、联调健康检查 |
| 2026-09-17 | 待提交 | TODO-021 | S3 生命周期：有界缓存、取消登记、SAST 检查点 | 上述 Surefire 通过 | 未开发项已入 TODO-020/022–026 |
| 2026-09-17 | 待提交 | TODO-020 | S2 截断可见：分页查询、TAINT_QUERY_TRUNCATED、前端提示 | SastCallChainQueryServiceTest 18 通过；SastRuleExecutionResultCoverageTest 通过 | 下一刀 TODO-022 |
| 2026-09-17 | 待提交 | TODO-022 | S1 污点语义：sanitizer 支配、全参 CANDIDATE、多调用点降信 | SingleMethodTaintAnalyzerTest 14 + V2 多跳 3 通过 | 下一刀 TODO-023 或 TODO-024 |
| 2026-09-17 | 待提交 | TODO-024 | 增量 5 条验收：哈希门槛、快照绑定、fallbackReason、图失败回退 | planner/binder/merger/result 测例通过 | 下一刀 TODO-023 |
| 2026-09-17 | 待提交 | TODO-023 | Java 框架模型首包 + 合成 CALLS 属性 + capabilities 跟随健康检查 | PackService + InternalFast 测例通过 | 下一刀 TODO-025 或 TODO-026 |
| 2026-09-17 | 待提交 | TODO-026 | JAVA_DEEP fieldSensitive 对齐 + 任务列表降级条 | JavaDeepStaticAnalysisEngineTest 4 通过 | — |
| 2026-09-17 | 待提交 | TODO-025 | INTERNAL_FAST 分账 8 样例 P/R 门禁 | InternalFastBenchmarkGateTest 通过 | 方案 S1–S7 均已有交付 |
