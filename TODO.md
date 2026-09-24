# 项目待办清单

## 使用规则
1. 开始任务前认领任务并填写负责人、分支和验收标准。
2. 每项任务使用唯一编号，例如 `TODO-001`。
3. 每次提交前更新状态、完成内容、验证结果和下一步。
4. 代码、测试和文档达到验收标准后再标记完成。
5. 状态：`[ ]` 待办，`[~]` 进行中，`[x]` 已完成，`[!]` 阻塞。

来源：Java 引擎剩余缺口开发方案（S1–S7）。S3 已落地，其余未开发项如下。设计细节见会话方案，勿把本文件写成设计文档。

## 进行中

### TODO-063 [x] 合并 AI_MEM 审计链路与执行记录
- 负责人：Codex；分支：`audit-ux-terminology-remediation`；来源：`security-management-platform-relay/GROK_AI_MEM_DEVELOPMENT_PLAN.md`。
- 目标：把文档中已落地的结构化 finding、覆盖摘要、真实工具收据、HTTP 证据边界、Agent 执行事件和只读记录查询接入本分支，同时保留现有工作台路由与视觉改动。
- 已接入：Agent 事件持久化/脱敏/分页 API、AI_MEM 运行记录页、证据 HTTP 请求安全投影、契约 fixture/schema、Java/PHP 审计 profile 和任务页覆盖摘要字段。
- 验收标准：后端定向测试与 JDK 8 编译通过；前端 Agent 记录/HTTP 模板行为测试和 Vite 构建通过；`git diff --check` 通过；不引入计划中标记为尚未最终验收的额外行为声明。
- 当前进度：已从来源 worktree 合并完成，并保留目标分支现有工作台路由与 CNVD 视觉改动；未引入文档中标为尚未最终验收的持久化 ONE_SHOT 分页续跑测试/声明。
- 验证结果：JDK 8 下后端 AI_MEM、契约、归档、Agent 记录、HTTP 中转站和协议 codec 定向回归通过（146 项）；backend-common/scan-orch 的脱敏、指纹和归档边界回归通过（11 项）；前端 25 项 Agent 记录、HTTP 模板及既有工具行为测试通过，`npm run build` 通过，`git diff --check` 通过。
- 后续：ONE_SHOT 跨配置页持久化续跑仍按来源文档 §4/P0-A 保留为独立后续任务，当前结果继续显示 `PARTIAL`。

### TODO-029 [x] security-agent-verify-harness 前端工作台视觉重构
- 负责人：本轮开发
- 分支：`audit-ux-terminology-remediation`
- 目标：沿用 `cnvd挖掘机` 的工作台视觉语言，统一登录、导航、项目、扫描、漏洞、设置和仪表盘页面；保留现有路由、扫描引擎和业务接口。
- 验收标准：工作台布局在桌面和移动宽度下可用；页面继续使用原有 API 与权限；前端构建通过；不引入 CNVD 专属业务功能。
- 当前进展：已完成主题、侧栏、顶栏、页头、项目/扫描/漏洞/设置/登录页面视觉迁移；提交 `6544f99`。
- 验证结果：`npm run build` 通过；`git diff --check` 通过；analysisEngine、callGraphPaths、codePreview 三个 Node 行为测试通过。全量 lint 仍受基线分支既有规则错误影响。
- 当前分支已推送到 `origin/audit-ux-terminology-remediation`（远端提交 `77c417e`）。
- 下一步：创建并提交 Pull Request。

## 待办

（无）

## 已完成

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
- 残留：未来 nbf / 重放窗口边界 / nonce 一次性变异、更多 JWT 库适配、Crypto/Mask 多语言样本、Worker↔主平台联调与健康检查待后续工作包。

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
| 2026-09-21 | 6544f99 / 77c417e | TODO-029 | CNVD 工作台视觉迁移：主题、导航、登录、项目、扫描、漏洞、设置和仪表盘布局 | `npm run build`、`git diff --check`、3 个 Node 行为测试通过；全量 lint 保留基线错误 | 已推送，待创建 PR |
| 2026-09-24 | d4e57e7 | TODO-063 | 合并 AI_MEM 覆盖契约、Agent 执行记录、证据安全投影、HTTP 请求展示与中转站协议兼容 | JDK 8 后端定向回归、backend-common/scan-orch 边界回归、前端 25 项行为测试、Vite 构建、`git diff --check` 通过；ONE_SHOT 持久化续跑仍为后续任务 | 已推送到 `origin/audit-ux-terminology-remediation` |
