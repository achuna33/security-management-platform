# Node.js / JavaScript / TypeScript 静态代码审计引擎（NODE_SAST）设计方案

| 字段 | 值 |
|---|---|
| 文档标题 | AICodeaudit NODE_SAST 引擎设计方案 |
| Author | 设计协作 |
| Date | 2026-09-17 |
| Status | Draft — open questions resolved；影响分析已合入（端口 18089、契约跨 worker、UI/增量旁路） |
| 范围 | 嵌入现有 AICodeaudit 平台；外置 `node-analysis-worker` + Java 编排适配器 |
| 关联文档 | `AICodeaudit/扫描引擎与Server分离落地方案.md`；`AICodeaudit/docs/php-commercial-grade-sast-execution-guide.md`；`AICodeaudit/contracts/worker-v1/api.md`；`AICodeaudit/contracts/feature-flags.md`；`AICodeaudit/docs/php-facts-schema-v1.json`；`AICodeaudit/backend/src/main/resources/skills/lang-javascript-rules.yml`；**后续排期** `AICodeaudit/docs/node-sast-m1-plus-execution-plan.md` |

---

## Overview

平台已具备可插拔静态分析接缝 `StaticAnalysisEngine`（`engineCode/capabilities/submit/query/collect/cancel`）与 `StaticAnalysisEngineRegistry`，以及语言专用外置 worker（`GO_DEEP` 生产默认 HTTP `:18085`；`PHP_SAST` 出厂 CLI + 可选 HTTP overlay `:18087`）。**扫描引擎实现落在 `backend-scan-orch`**（出厂键在 `backend-scan-orch-app/application.properties`）；AI 方言与 `FeatureFlagsRegistryTest` 仍在 `backend` 模块。`LanguageCodes.JAVASCRIPT` 已归一 `js/nodejs/node.js/node/typescript/ts`，AI 审计已有方言 `js-logical-v1` 与技能 `skills/lang-javascript-rules.yml`。**但 `AnalysisEngineCodes` 没有 Node/JS SAST 引擎码**；`AnalysisEngineLanguageSupport.supports()` 对 javascript 除 `AI_MEM` 外返回 `false`；`defaultEngineForLanguage` 对 JS 落到 `INTERNAL`，随后 `assertSupported` 失败。这是当前 JS 项目无法走商业级 SAST 的路由缺口。

HTTP 端口：**Node worker 使用 `:18089`**，不占用 `:18088`。仓库已有 `csharp-analysis-worker`（README 与 `CsharpWorkerProperties` 钉死 `:18088`），即便 `CSHARP_SAST` 尚未进入 `AnalysisEngineCodes`。

本方案新增引擎码 **`NODE_SAST`**（OQ1–OQ5 均已关闭，见 Open Questions）：外置无状态 Node.js worker（只解析不执行被审计代码），产出 `node-facts-v1`。**Wire 上** `facts` 作为 worker-v1 `AnalysisResult` 的**可选字段**写入 schema（契约测试钉死）；**Java `AnalysisResult` DTO 不增加 `facts` 字段**。`NodeAnalysisWorkerClient` 按 PHP 方式解析 `Map`，由 `NodeStaticAnalysisEngine` 映射为 `findings` / `callGraph` / `warnings` 后再落 Neo4j 与 `Vulnerability`。

分析算法是 **Node 语义模型**，不是 PHP `TaintEngine` 的同构拷贝：函数（含 `async function`）内 CFG + worklist；`await` / `.then` 回调视为同一过程；Express `(req,res,next)` 按参数下标 source。M0 覆盖 Express/Koa 等服务端 source→sink（命令注入、eval、路径穿越、SSRF；SQL/NoSQL/模板/PP 污染点分批落地），**不做**浏览器 DOM XSS、**不默认**动态 gadget 确认、**不替代**现有 SCA/`COMPONENT_SCAN`。

路由翻转到 `NODE_SAST` 的同一 PR **必须**注册 `NodeStaticAnalysisEngine` Spring bean（可先只走 compat/失败路径），禁止「只改 LanguageSupport、引擎类留到后续 PR」的独立合入。

---

## Background & Motivation

### 当前状态（代码核实）

| 缺口 | 证据 |
|---|---|
| 无 Node 引擎码 | `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/AnalysisEngineCodes.java` 仅有 INTERNAL / INTERNAL_FAST / CODEQL / JAVA_DEEP / GO_DEEP / PHP_SAST / AI_MEM / EXTERNAL_SARIF / HYBRID / HYBRID_CODEQL |
| JS 路由失败 | `AnalysisEngineLanguageSupport.defaultEngineForLanguage`：Go→`GO_DEEP`、PHP→`PHP_SAST`、其余→`INTERNAL`；`supports()` 对 javascript 仅 `AI_MEM` 为真（L43–61） |
| 前端矩阵未接 JS | `AICodeaudit/frontend/src/utils/analysisEngine.ts`：无 javascript 分支；`getDefaultEngineForLanguage` → `ENGINE_INTERNAL`；`isEngineSupportedForLanguage` 对未知语言落到 `normalizedEngine === ENGINE_INTERNAL`（L153），**UI 允许选默认引擎**，后端 `supports(INTERNAL, javascript)==false` 再拒绝 |
| 项目配置页无 JS 语言 | `ProjectConfig.tsx` L210–213 语言选项仅 JAVA源码/字节码/Go/PHP，**没有 JavaScript**；`SystemManagement.tsx` 批量模板同样无 javascript。`Projects.tsx` 有 `<Option value="javascript">`，三处不一致 |
| 增量指纹忽略 JS 源 | `ArtifactManifestService.readDirectory`（L108–112）只指纹 `.java/.class/.php/.go` + 依赖清单 + call-graph 配置。改 `src/app.js` 不会使清单失效（`package.json` 会，因为是 dependency manifest）。PHP 已踩过同类坑 |
| AI 侧已就绪、SAST 未就绪 | `AuditDialect.SIGNATURE_JS_LOGICAL_V1 = "js-logical-v1"`；`JsMethodHintResolver` 约定 `js:相对路径#导出名或Class.method#行号`；`lang-javascript-rules.yml` v1.0.0 已列 Express/Koa/Fastify source 与 child_process/eval/fs/SSRF/原型污染/模板/SQL sink |
| INTERNAL 不能当 JS 默认 | `SastRuleNeo4jEngine` / Java CPG 路径不理解 JS AST；任务明确禁止把 INTERNAL 当 Node 唯一实现，也禁止把 CODEQL 当 Node 默认 |
| `:18088` 已被 C# 占用 | `csharp-analysis-worker/README.md`「listens on :18088」；`CsharpWorkerProperties` 注释 `http://csharp-analysis-worker:18088`。Node **改用 18089** |
| 增量 modelVersion 无 Node 档 | `ScanScopeVersionService.resolveModelVersion` 只特判 INTERNAL/Java/Go，其余拼 `external-engine-contract-1:<engine>`。规则种子变更可能不使增量基线失效 |
| 规则中心语言枚举无 JS | `frontend/src/types/sastRule.ts` 与 `sastRules/constants.ts` `RULE_LANGUAGE_ORDER` 仅 java/go/php/codeql；`sastRules/index.tsx` 非 go/php 的 sast 行 fallback 成 Java |
| 代码审计 inspect 无 JS | `LanguageInspectService` 图读/AST tab 只认 Go/PHP/Java |
| 降级文案写死 Go | `ProjectVulnerabilityList.tsx` 引擎降级提示提到「不具备 GO_DEEP 的调用链」 |
| worker-v1 capabilities schema 空文件 | `contracts/worker-v1/schema/capabilities-response.schema.json` 当前为空。Node capabilities 对齐 Go worker **现有 JSON 形状**，本方案不强制填该空文件 |
| C# worker 已在 result 带 facts | `csharp-analysis-worker/README.md` GET result → `{ analysisRunId, engine, state, facts }`。给 v1 schema 加可选 `facts` 是**跨 worker 契约**，Go/Java `WorkerContractConformanceTest` 必须继续绿 |
| 开关测试在 backend 模块 | `FeatureFlagsRegistryTest` 位于 `backend/src/test`，`GOVERNED_PROPERTY_CLASSES` 仅 EventBus/JavaDeep/GoDeep/PhpWorker。只登记 `NodeWorkerProperties`，**不**顺手把未入引擎码的 `CsharpWorkerProperties` 塞进治理表 |

### 痛点

1. **产品缺口**：用户把项目语言设为 JavaScript/TypeScript/Node.js 后，扫描创建在 `ScanPipelineService.resolveEngine` → `assertSupported` 抛「当前语言 JavaScript 不支持扫描引擎 默认引擎」。即便 UI 漏过，`StaticAnalysisEngineRegistry.resolve("NODE_SAST")` 在无 bean 时抛「不支持的静态分析引擎」。
2. **学术与工程共识**：Brito et al. 2023、Chinthanet et al. 2020 表明现成 JS SAST 对 Node 包召回差、纯代码检测对已知 CVE 覆盖有限；堆正则会放大误报。平台 PHP/Go 已用分级 verdict 解决同类噪音，JS 必须有 AST 污点与评测集，而不是另起「正则扫描器」当主路径。
3. **Node 特有威胁**：原型污染（污染点 ≠ gadget）、`child_process`、`vm`/`eval`、动态 `require`、async/middleware，现有 Java/PHP/Go worker 均不覆盖。

---

## Goals & Non-Goals

### Goals

- 商业级 **Node.js 服务端** JS/TS SAST：扩展名 `.js/.mjs/.cjs/.ts/.mts/.cts`（M0 不把 `.jsx/.tsx` 当浏览器 React XSS 主路径；Nest 装饰器 TS 文件按服务端处理）。
- 框架感知（M0）：Express / Koa / Fastify；NestJS 控制器装饰器作 source 入口的**语法级**识别。未知框架按 Node 核心 API（`http`/`fs`/`child_process`/`vm`）+ 通用 HTTP handler 参数下标启发式。
- 缺陷类与 `lang-javascript-rules.yml` **按 kind 对齐**（见 sanitizer 分档；开放重定向 / `node-serialize` 列入 Non-Goals）。
- 单一接缝：差异封装在 `NodeStaticAnalysisEngine`；`ScanPipelineWorker.executeAnalysisEngine` 只 `submit`+`collect`，不感知进程边界。
- Worker 无状态、不碰 DB；规则按 run 推送 rulePack；落库收口在 server；制品经 `uploads_data` 只读挂载。
- 降级必须带 `degradedReason` + `AnalysisWarning`，禁止静默降级。
- 开关先登记 `AICodeaudit/contracts/feature-flags.md`，并由 `FeatureFlagsRegistryTest` 覆盖。
- 不改对外 Controller 形状；新引擎走同一扫描流水线。
- **M0 增量清单**：`ArtifactManifestService` 将 `.js/.mjs/.cjs/.ts/.mts/.cts` 纳入指纹（worker 侧 `changedFiles` 收窄仍为 M1）。
- **M0 UI**：`analysisEngine.ts` 全套 normalize + `ProjectConfig.tsx` + `SystemManagement.tsx` + `Projects.tsx` 语言/引擎矩阵（非可选项）。规则中心加 `javascript` 语言元数据，避免 Node 种子被标成 Java。
- **M0 增量语义版本**：`ScanScopeVersionService` 为 `NODE_SAST` 使用独立 `node-sast-contract-1`（可配），不得长期落在 `external-engine-contract-1:NODE_SAST`。
- M0 验收：Express 靶场能打出 command/path/SSRF/eval 与基础 `__proto__`/`constructor.prototype` 写入；调用图可落 Neo4j（PR-5 之后）；findings 走现有 `Vulnerability`。

### Non-Goals

- **不把浏览器 DOM XSS 作为 M0 主路径**（后续可加 `node-dom-xss` 规则包，默认关闭）。
- **不默认动态执行被审计代码**。论文中的 DTA / universal gadget hunting（GHunter、Unveiling the Invisible、Mystra）是增强，不是默认扫描路径。Worker **禁止** `require()` / `import()` / `vm` / `child_process` 执行用户项目。
- **不做** worker 多实例弹性、mTLS（沿用现有 `X-Worker-Token`）。
- **不替代 npm audit / OSV SCA 全家桶**（OQ3 已关闭：M0 不含 SCA）。SCA 走既有 `ScanPipelineWorker` 的 `COMPONENT_SCAN` 与 `frontend/src/pages/settings/ScaSettings.tsx`（npm 生态已存在）；SAST 主攻一阶应用代码。Worker 不解析 lockfile 给 OSV，不跑 `npm audit`。
- **不外置 INTERNAL 兜底、不把 CODEQL 当作 Node 默认引擎**。OQ5 已关闭：**M0 `supports()` 不对 javascript 开放 CODEQL**。后续若产品要可选 CodeQL，须独立 PR 改 `LanguageSupport` + 前端矩阵，不在本方案范围。`SimpleAuditEngine` 虽在语言列表中写了 `javascript`，那是轻量 detector 旁路，**不是** JS 项目的默认 SAST，禁止把扫描路由改回它。
- **不占用 `:18088`**（C# worker 预留）。Node HTTP **`:18089`**。
- **不在本方案治理 C# 开关**：`CsharpWorkerProperties` 未进 `FeatureFlagsRegistryTest` 是既有缺口，留给 C# 引擎 PR，Node 只登记自己的 properties 类。
- **M0 污点非目标**：`EventEmitter` / `stream` 管道、`setImmediate`/`process.nextTick` 跨宏任务、`Proxy` 陷阱、计算属性 `obj[user]()` 的 PROVEN 路径。
- **M0 规则非目标**（技能文件有、本引擎推迟）：`res.redirect` / `ctx.redirect` 开放重定向；`node-serialize` unserialize / IIFE 反序列化。列入 M1 规则表。
- **M0 不做**：完整 TypeScript typeChecker（OQ2 已关闭：直接 TS AST、无 checker）、monorepo workspace 精确解析、Yarn PnP、universal gadget 运行时确认、worker-v2 facts 分片。
- **M0 不做** 分离方案 §6.2 租约看门狗 / `degradedReason=WORKER_LOST`（记为 **M0.5**，见 Observability）。HTTP run 超时走既有 poll timeout → FAILED，不合成 WORKER_LOST。

---

## 相关论文与工程先验（Literature）

下列前 12 篇为任务给定的 arXiv HTTPS（2026-09-17）。**未在本仓库内核实 PDF/会议录**（含 2025/2026 编号如 2604.20179 / 2607.12308）；不编造 DOI。启示用于设计选择，不是综述。

### 检索论文（in-tree 未核实）

1. **GHunter: Universal Prototype Pollution Gadgets in JavaScript Runtimes** — Cornelissen, Shcherbakov, Balliu, 2024. http://arxiv.org/abs/2407.10812  
   **启示**：gadget 存在于运行时而非应用代码。M0 **不**做 universal gadget hunting；worker 禁止加载用户代码去触发 gadget。静态只报污染点。Gadget **知识**以规则包 `node-pp-gadgets-v1` 在 M2 静态匹配已知危险属性路径，不作动态确认。

2. **Silent Spring: Prototype Pollution Leads to Remote Code Execution in Node.js** — Shcherbakov, Balliu, Staicu, 2022. http://arxiv.org/abs/2207.11171  
   **启示**：PP = **污染点 + gadget** 两段。M0 检测污染点。RCE gadget 链放到 M2，verdict 最高 CANDIDATE。

3. **Unveiling the Invisible: Detection and Evaluation of Prototype Pollution Gadgets with Dynamic Taint Analysis** — Shcherbakov, Moosbrugger, Balliu, 2023. http://arxiv.org/abs/2311.03919  
   **启示**：动态污点适合 gadget **确认**。本平台默认路径是静态；DTA 若引入必须是隔离沙箱的可选后处理，flag 默认关。

4. **Taint-Style Vulnerability Detection and Confirmation for Node.js Packages Using LLM Agent Reasoning** — Ni, Christodorescu, Jia, 2026. http://arxiv.org/abs/2604.20179  
   **启示**：LLM agent 适合确认而非发现。对接现有 `AI_MEM`（`js-logical-v1`），**不是** worker 热路径。

5. **Learning to Triage Vulnerability Reports from Program Analysis: An Empirical Study in Node.js** — Ni et al., 2025. http://arxiv.org/abs/2510.20739  
   **启示**：程序分析报告噪音大，需要分级与分诊，而不是把每条规则命中当漏洞。**五级 verdict 与钉死置信度来自本仓库已校准的 PHP/Go 契约**（`TaintConfidenceCalibrationTest.php`：PROVEN=0.92 / CANDIDATE=0.45 / SANITIZED=0.38 / NOT_REACHABLE=0.30；否定档封顶 0.4），不是该论文的数值。本引擎沿用该契约；INCONCLUSIVE 取 **0.20**（低于否定档封顶，供校准测试钉死）。Ni 2025 只支撑「需要 triage」，不支撑具体分数。

6. **On the Threat of npm Vulnerable Dependencies in Node.js Applications** — Alfadel et al., 2020. http://arxiv.org/abs/2009.09019  
   **启示**：SCA **独立阶段**，不阻塞 SAST M0；不在 worker 内跑 `npm audit`。

7. **Code-based Vulnerability Detection in Node.js Applications: How far are we?** — Chinthanet et al., 2020. http://arxiv.org/abs/2008.04568  
   **启示**：SAST 不承诺「扫出 npm CVE」；与 `COMPONENT_SCAN` 互补。

8. **Study of JavaScript Static Analysis Tools for Vulnerability Detection in Node.js Packages** — Brito, Ferreira, Monteiro, Lopes, 2023. http://arxiv.org/abs/2301.05097  
   **启示**：**必须有 eval 集**，禁止只堆正则当主路径。降级正则显式 `degraded=regex`、severity≤medium、不报 HIGH/PROVEN、不写 callGraph。

9. **NodeShield: Runtime Enforcement of Security-Enhanced SBOMs for Node.js** — Cornelissen, Balliu, 2025. http://arxiv.org/abs/2508.13750  
   **启示**：运行时 SBOM 强制 **非本引擎职责**。

10. **HODOR: Shrinking Attack Surface on Node.js via System Call Limitation** — 2023. http://arxiv.org/abs/2306.13984  
    **启示**：Worker 自身应缩面（只读挂载、不可执行用户树），不是规则引擎功能。

11. **You Can Run But You Can't Hide: Runtime Protection Against Malicious Package Updates For Node.js** — 2023. http://arxiv.org/abs/2305.19760  
    **启示**：M0 不扫描 `node_modules` 全量。

12. **Mystra: Declarative Dynamic Taint Analysis via Shadow Virtual Machine** — 2026. http://arxiv.org/abs/2607.12308  
    **启示**：**对照路径，非默认**。

### 经典工程先验（不编造未核实 DOI）

| 工作 | 对设计的具体约束 |
|---|---|
| **SYNODE (NDSS'18)** | 注入类缺陷要建模块化 sink 规格。本引擎 `TaintRules` **按 kind 分档**（值与 PHP `['sql','xss','cmd','file','generic']` **不同**，见污点节）。 |
| **Nodest** | 动态 `require`/计算属性导致图不完整。M0 记 `calls.kind=unresolved`，不得假 PROVEN。 |
| **ODGen** | 完整 ODG 放到 M2；M0 用属性写 + merge 模式近似。 |
| **SecBench.js** | M0 CI 引入静态可判定子集，不执行 payload。 |
| **Mininode** | 默认不扫 `node_modules`。 |
| **CodeQL JS 数据流** | Node **不默认 CodeQL**；M0 `supports()` 不开放。 |
| **Joern CPG** | 否决为默认；不引入第三条图语义。 |

---

## Key Decisions

1. **引擎码 = `NODE_SAST`（OQ1 关闭）。JS 默认路由到它；不默认 CODEQL/INTERNAL。**  
   Rationale：与 `PHP_SAST` 命名同构。语言短码仍是 `javascript`。引擎别名 **仅** `node-sast` / `js-sast` / `Node内置引擎` / `Node 内置引擎`。**禁止**把 `nodejs` / `node` 登记为引擎别名（二者已被 `LanguageCodes.normalize` 映射为 `javascript`；`AnalysisEngineCodes.normalize` 对未知 token `toUpperCase()` 会变成 `NODEJS`，与语言字段冲突）。`displayEngine(NODE_SAST)` → `Node 内置引擎`。`AI_MEM` 继续对所有语言放行。`CODEQL` 对 JS **M0 不打开** `supports()`（OQ5 用户拍板：不开放可选 CodeQL）。

2. **Worker 外置（Node.js 进程），不进 JVM。路由翻转与引擎 bean 同 PR。**  
   Rationale：对齐分离方案 §1.2。`StaticAnalysisEngineRegistry.resolve()` 在无 bean 时抛「不支持的静态分析引擎」。`ScanPipelineService.resolveEngine` 的 `defaultEngineForLanguage` 分支**不**调用 `assertSupported`。因此 **PR-0 必须同时注册** `NodeStaticAnalysisEngine`（可先仅 `submitCompat` / fail-closed）。禁止只合 LanguageSupport。回滚：恢复 `supports(javascript)` 不含 `NODE_SAST` **且**保留 bean 或同步回退默认引擎；只关 `analysis.node.worker.enabled` **不够**。

3. **解析器 = TypeScript Compiler API（`allowJs: true`），直接 TS AST；不选 acorn，不选 Babel。**  
   OQ2 用户拍板：**直接 TS AST，M0 无 typeChecker**。模块解析有书面算法且解析结果必须 `normalize(path).startsWith(artifactRoot)`。

4. **分析深度分阶段；M0 必须有 Node 异步语义，而不是「拷贝 PHP 流敏感」。**  
   M0：函数内 CFG + worklist；`await`/`.then` 同过程；Express 参数下标 source；**过程间 = summary-based**（每函数一份 CFG/摘要，禁止按调用点克隆 CFG；**调用链深度**帽 8，M0 `NodeGraphCandidateService` 空实现 ⇒ **永不升 12**）。M0 规则分两 PR：4a cmd/eval/path/ssrf；4b sql/nosql/tmpl/pp。M1 图候选加深 + worker `changedFiles`。M2 PP gadget 包。M3 SCA 协同。M4 AI_MEM。

5. **与 PHP_SAST / GO_DEEP 对齐点与刻意差异。**  
   对齐：接缝六方法、worker 无 DB、rulePack 按 run、五级 verdict、Zip-Slip、显式降级、Java Persistence、uploads `:ro`、并发槽 2。  
   刻意差异：① 出厂传输 **CLI**（dev/native），HTTP overlay 为容器生产路径，端口 **18089**；② HTTP 契约 **worker-v1**，submit **202 + 异步 run map**（Go 形态，不是 PHP v1 附录的同步 POST）；③ `facts` **写入 worker-v1 schema 可选字段**（C# 已用、Go/Java 不加该键），Java DTO 仍无 `facts`，client 解析 Map 再映射；HTTP 有 `facts` 时顶层 `findings` 默认忽略（见 Wire 节优先级）；④ 逻辑签名前缀 `js:`，匿名过程用 `file-scope#line`，**导出名段禁止额外 `#` 与 `()`**（对齐 `JsMethodHintResolver.parse`）；⑤ 排除 `node_modules`；⑥ `resolveSkipCallGraph` 对 `NODE_SAST` 返回 true 是**优化**（`CallGraphParseService` 本就不读 `.js`），在 PR-5 落图前接受空图窗口，降级路径仍禁止假图。

6. **降级链与 feature flag。**  
   HTTP 失败且 CLI 可用 → CLI，`degraded=http_to_cli`。两者皆不可用：`fallback-to-compat=true` → 冻结正则表 `NODE_SAST_COMPAT_FALLBACK`（hit=false、severity≤medium、无 HIGH/PROVEN、无 callGraph）；`false` → 任务失败。  
   **M0 出厂 `enabled=true`（CLI）、`http-enabled=false`、`fallback-to-compat=false`（fail-closed）**（OQ4 用户拍板），直到 CI 有 CLI smoke（`node bin/node-analyze` 对最小 fixture 退出码 0）后再翻 fallback true。JS 无历史 SAST 基线，不允许错误 `script-path` 把正则扫描当完成态出厂。  
   开关关闭时引擎码仍是 `NODE_SAST`，**禁止**改写成 `INTERNAL`。  
   `NodeWorkerProperties` 加入 `FeatureFlagsRegistryTest.GOVERNED_PROPERTY_CLASSES`。flags **只在 PR-0 登记一次**，不另开占位 PR。

7. **Worker 只解析、永不执行用户代码。**  
   `ts.createSourceFile` only；禁止 `createRequire(project)` / `vm.Script` / 对制品 `node -e`。

8. **HTTP runId 客户端消毒。**  
   平台 `analysisRunId` 形如 `taskId:ENGINE:revision`，含 `:`。Worker 白名单 `[A-Za-z0-9._-]`。`NodeAnalysisWorkerClient.sanitizeRunId` **必须**拷贝 `PhpAnalysisWorkerClient.sanitizeRunId`（`[^A-Za-z0-9._-]` → `_`）。只写 worker 侧白名单会在首次 HTTP 扫描 400。

9. **Node HTTP 端口 = 18089，不与 C# 抢 18088。**  
   影响分析（2026-09-17）核实 `csharp-analysis-worker` 已声明 `:18088`。Node overlay、`http-base-url` 默认值、文档与 compose **一律 18089**。不把 C# 改口当作本方案前置。

10. **`facts` 是 worker-v1 跨语言可选字段，不是 Node 私货。**  
    C# README 已在 GET result 携带 `facts`。schema 增加可选 `facts` 时：Go/Java 现有 golden **不写该键**（继续绿）；新增 `analysis-result.with-facts.json` 给 Node（及未来 C#）。Java DTO 仍不加字段。

11. **模块归属：引擎在 scan-orch，开关测试与 AI 方言在 backend。**  
    `NodeStaticAnalysisEngine` / `NodeWorkerProperties` / Manifest / Persistence 放 `backend-scan-orch`。出厂配置写 `backend-scan-orch-app/application.properties`。`FeatureFlagsRegistryTest`、`AuditDialectResolver`、`JsMethodHintResolver` 在 `backend`。若单体 `backend/application.properties` 仍能拉起扫描，**同步**同一组 `analysis.node.worker.*` 键，以 scan-orch-app 为生产源，禁止只改一处。

---

## Proposed Design

### 架构总览

```mermaid
flowchart TB
  subgraph Server["backend / backend-scan-orch JVM"]
    SPW["ScanPipelineWorker\nPREPARE → skip PARSE_CALLGRAPH → SAST → COMPONENT_SCAN?"]
    REG["StaticAnalysisEngineRegistry"]
    NSE["NodeStaticAnalysisEngine"]
    CLI["NodeAnalysisWorkerClient\nCLI + HTTP 202 worker-v1"]
    MAP["Map facts → findings/callGraph/warnings"]
    CG["NodeCallGraphPersistenceService"]
    FP["NodeFindingPersistenceService"]
    SPW --> REG --> NSE
    NSE --> CLI
    CLI --> MAP --> CG
    MAP --> FP
  end

  subgraph Worker["node-analysis-worker :18089 / CLI"]
    PIPE["AnalysisPipeline"]
    PAR["Parser: typescript API allowJs"]
    SYM["SymbolIndex + confined module resolve"]
    CFG["CFG + worklist taint"]
    PP["ProtoPollutionDetector"]
    PIPE --> PAR --> SYM --> CFG
    SYM --> PP
  end

  NSE -->|"sanitizeRunId + rulePack + artifactPath"| CLI
  CLI -->|"POST 202 /worker/v1/analysis-runs"| PIPE
  PIPE -->|"GET result.facts = node-facts-v1"| CLI
  UP["uploads_data :ro"] -.-> Worker
```

### 运行时序（HTTP overlay）

```mermaid
sequenceDiagram
  participant SPW as ScanPipelineWorker
  participant NSE as NodeStaticAnalysisEngine
  participant C as NodeAnalysisWorkerClient
  participant W as node-analysis-worker
  participant N as Neo4j
  participant DB as MySQL Vulnerability

  SPW->>NSE: submit(AnalysisRequest)
  NSE->>NSE: resolveArtifactPath（不解二遍包）
  NSE->>C: analyzeRemote
  C->>C: sanitizeRunId(analysisRunId)
  C->>W: POST /worker/v1/analysis-runs 202
  Note over W: 后台执行；满槽 409 SCAN_RESOURCE_BUSY
  loop poll 500ms until 900s
    C->>W: GET /worker/v1/analysis-runs/{sanitizedId}
  end
  C->>W: GET .../result
  alt state!=COMPLETED
    W-->>C: 409 WORKER_RESULT_NOT_READY
  else
    W-->>C: {analysisRunId,state,engine,findings?,callGraph?,facts?,warnings?}
  end
  NSE->>NSE: map facts → UnifiedFinding + callGraph Map
  NSE->>N: persist CALLS（PR-5+ 且 persist-call-graph=true）
  NSE->>DB: persist findings（verdict 闸门）
  NSE-->>SPW: collect → Java AnalysisResult（无 facts 字段）
```

CLI 形态：`node bin/node-analyze --project <path> --output <facts.json>`，退出码 0/1/2 对齐 PHP；Java 读 facts 文件，走同一 mapping 表。

### Wire：`facts` 与 Java `AnalysisResult` 映射

**选定方案 A（扩展 schema，禁止靠 `additionalProperties` 偷运）。**

现行 `contracts/worker-v1/schema/analysis-result.schema.json` required = `analysisRunId/state/engine`；properties 有 `findings/callGraph/artifacts/warnings`，**无 `facts`**。Go / Java worker 的 golden 不含 facts。PHP HTTP 走 **worker-v2**（`PhpAnalysisWorkerClient.RUNS_PATH = "/worker/v2/analysis-runs"`）。v1 `api.md` 附录里 PHP `{facts}` 是双承载历史，不是分析 worker 表。`csharp-analysis-worker` 已在 README 把 GET result 写成带 `facts` 的 envelope——schema 补字段是**规范化既有漂移**，不是 Node 独享扩展。

`contracts/worker-v1/schema/capabilities-response.schema.json` **当前为空文件**。Node `GET /worker/v1/capabilities` 对齐 Go worker 线上 JSON（`engine`/`language`/`capabilities[]`），M0 **不**以填满该空 schema 为阻塞项；若同期有人补 schema，Node 响应必须能通过，不得另起一套字段名。

M0 变更（PR-2 契约，先于实现）：

1. 在 `analysis-result.schema.json` 增加可选 `facts`：`type: ["object","null"]`，`description: "optional language facts document; Node uses node-facts-v1 in facts.schemaVersion"`。
2. 新增 golden `fixtures/analysis-result.with-facts.json`（`engine=NODE_SAST`，`facts.schemaVersion=node-facts-v1`）。**该 fixture 省略顶层 `findings` 键**（Go/Java 无 facts 的 golden 保持不变）。映射优先级见下节，禁止把「顶层 `[]` + 非空 `facts.findings`」判失败。
3. Java `AnalysisResult.java` **不**加 `facts` 字段。`NodeAnalysisWorkerClient` 返回 `Map<String,Object>`（与 PHP client 相同），`NodeStaticAnalysisEngine` 映射：

| node-facts-v1 / wire | Java 落点 |
|---|---|
| `facts.findings[]` | `AnalysisResult.findings`（`UnifiedFinding`）→ `NodeFindingPersistenceService` |
| `facts.symbols` + `facts.calls` | `NodeCallGraphPersistenceService.buildGraph` → `AnalysisResult.callGraph` |
| `facts.parseErrors[]` | `warnings` + `completeness=PARTIAL`（非空则 PARTIAL） |
| `facts.routes` / `facts.project` | 日志与 `analyzerVersion`；不进 Vulnerability 行 |
| 顶层 `degradedReason` / `warnings` | 原样进入 `AnalysisResult` |
| 顶层 `artifacts` | 可选；**不**把整份 facts 再塞进 artifacts（避免双份） |

CLI 输出文件 = 纯 `node-facts-v1` 文档（无 worker envelope）；HTTP GET result = worker-v1 envelope + `facts`。

**`facts.findings` vs 顶层 `findings` 优先级（PR-3 映射必须钉死）**

「同时出现」若把空数组 `[]` 也算出现，则 CLI-vs-envelope 或 Go 形 worker（顶层 `findings: []` + 非空 `facts.findings`）会被误杀，并与 `analysis-result.with-facts.json` 打架。规则：

| 条件 | Java 行为 |
|---|---|
| `facts` 为非 null 对象（含 `schemaVersion`） | **权威源 = `facts.findings`**（缺省当 `[]`） |
| 仅当顶层 `findings` **与** `facts.findings` **均为非空数组** | 比较 `{ruleCode, file, line}` 集合；不等 → client `IOException`（防双源漂移） |
| 顶层缺省、`null`、或 `[]` | **忽略顶层**，不失败 |
| `facts` 缺省或 `null` | 回落顶层 `findings`（Go/Java 无 facts 的 v1 形态） |

**Node HTTP worker 省略顶层 `findings` 键**（不写 `[]`）。允许把 `facts.findings` 1:1 复制到顶层，但 M0 实现选择省略，使 Go/Java 无 facts 的契约 fixture 不受影响。PR-3 测试：① fixture 无顶层 findings + 非空 `facts.findings` → 映射成功；② 顶层 `[]` + 非空 facts → 成功，以 facts 为准；③ 两侧均非空且集合不等 → 失败。

### 模块切分（深模块，不浅层透传）

外部接缝只有一条：`StaticAnalysisEngine`。Worker 内部私有接缝：

| 模块 | 路径 | 职责 |
|---|---|---|
| Parser | `node-analysis-worker/src/parser/` | `parseFile(path) → SourceFile`；语法错误进 `parseErrors` |
| Facts | `src/schema/FactsDocument.ts` | 唯一 JSON 形状 |
| Symbol / Module | `src/symbol/` | 书面 resolve 算法；CJS/ESM；越根拒绝 |
| CFG / Taint | `src/taint/` | 见「M0 语义模型」 |
| ProtoPollution | `src/taint/ProtoPollution.ts` | 污染点 |
| Artifact | `src/artifact/ZipArtifactExtractor.ts` | Zip-Slip（**拷贝 PHP `isSafeEntryName`**）+ **单顶层包裹目录 peel** |
| Host | `src/cli/`、`src/server/` | CLI 与 HTTP 共用 `AnalysisPipeline` |

Java：`NodeStaticAnalysisEngine`、`NodeAnalysisWorkerClient`、`NodeWorkerProperties`、`node/NodeFactImportService`、`NodeCallGraphPersistenceService`、`NodeFindingPersistenceService`、`NodeSastRuleConfigMigration`、`NodeGraphCandidateService`（M0 返回 empty）。

**不要**预抽 `JsAnalyzerSpi`。

### Worker 进程模型与 HTTP 运行时

- 语言：Node.js ≥ 20，镜像内 `tsc` 多阶段。
- **Submit**：`POST /worker/v1/analysis-runs` → **202** + `AnalysisHandle`（`state=QUEUED|RUNNING`）。分析在后台 slot 执行（Go `server.go` 形态）。**不是** PHP v1 附录「POST 内同步跑完」。
- **Poll**：`GET /worker/v1/analysis-runs/{id}`；Java `http-poll-interval-millis=500`、`http-poll-timeout-seconds=900`、`http-read-timeout-millis=600000`、`http-connect-timeout-millis=2000`。
- **Result**：`GET .../result`；未终态 → **409** `WORKER_RESULT_NOT_READY`（`retryable=false`，语义=继续 poll）。TTL 过期 → **410** `WORKER_RESULT_EXPIRED`。
- **满槽**：并发默认 2、队列 64 → **409** `SCAN_RESOURCE_BUSY`（`retryable=true`）。Golden：复用 `contracts/worker-v1/fixtures/error-scan-resource-busy.json` 与 `error-worker-result-not-ready.json`。
- **RunStore TTL**：**3600s（1h）**，机会式清理。`runId` worker 侧白名单 `[A-Za-z0-9._-]`；Java 侧 **先** `sanitizeRunId`。
- **Cancel**：`POST .../cancel` 幂等；仅 `RUNNING→CANCELLED`。
- 鉴权：`X-Worker-Token`。
- 制品：`uploads_data:ro`；`artifactPath` 必须在卷内。
- 端口：**18089**（**不是** 18088；18088 属 `csharp-analysis-worker`）。
- 资源帽：`NODE_WORKER_MAX_FILES=20000`、`NODE_WORKER_MAX_FILE_BYTES=2097152`；Zip 条目 ≤50000、总量 ≤1GiB。超限 `parseErrors` + `PARTIAL`。
- **CLI 与容器**：`backend` / `backend.Dockerfile` **M0 不内置 Node 20**（避免 JVM 镜像膨胀）。出厂 `enabled=true` 针对 **native/dev**（host 有 `node`）。Compose 生产路径用 overlay HTTP（worker 镜像含 Node 20）。`capabilities()` 探测：`scriptPath` 是否存在、`node` 是否可执行，打日志 `[NODE_SAST] cli.scriptPathExists=... cli.nodeAvailable=... httpEnabled=...`。Host 无 Node 且未开 HTTP 且 `fallback-to-compat=false` → submit 失败（M0 出厂）。

### 解析器选型

| 候选 | 结论 | 理由 |
|---|---|---|
| **A. `typescript` Compiler API + `allowJs`** | **采用** | 一份 parser 覆盖 JS/TS；Nest 装饰器保留；M0 只用 `createSourceFile`。 |
| **B. acorn** | 否决默认 | TS 插件与官方 AST 不一致。 |
| **C. `@babel/parser`** | 否决默认 | 插件版本漂移。 |
| **D. ts-morph** | 否决 M0 | 厚封装，worker 只要 facts。 |
| **E. transpile 再 acorn** | 否决 | 丢失装饰器。 |
| **F. ESLint `eslint-plugin-security` 作主引擎** | 否决 | 第二运行时；规则不走 `sast_rules`。**M0 compat 不用 ESLint**；若冻结正则在 Brito fixtures 上不可用，M1 再评估 ESLint 作 compat 后端。 |
| **G. tree-sitter-javascript** | 否决默认 | Semgrep 同族；过程间污点仍要自研，多一个 parser 绑定。 |

### 模块解析算法（M0，必须实现）

输入：specifier `S`、当前文件 `fromFile`、制品根 `artifactRoot`（已 peel 包裹目录）、最近的 `package.json` / `tsconfig.json`。输出：绝对路径或 `unresolved`。

1. 若 `S` 为 `node:` 协议或核心模块名（`fs`/`path`/`child_process`/`http`/`https`/`vm`/`url`/`os`/`crypto`/`util`/`stream`/`events`/`os` 等固定表）→ **core**，不进文件系统。
2. 若 `S` 以 `/` 开头 → `candidate = path.resolve(artifactRoot, S 去前导斜杠)`（不按 POSIX 绝对盘符打开制品外路径）。
3. 若 `S` 以 `./` 或 `../` 开头 → `candidate = path.resolve(dirname(fromFile), S)`。
4. 否则（裸包名或 `#` 子路径）：**M0 不解析 `node_modules`**（排除目录），记 `unresolved`（包 API 用 sink 表按调用名匹配，不靠模块图）。
5. `tsconfig.compilerOptions.paths` / `baseUrl`：仅当 tsconfig 文件本身 `startsWith(artifactRoot)` 时生效；展开后的候选同样必须 `startsWith(artifactRoot)`。越根 → **丢弃该候选**，记 parseError `tsconfig path escaped artifactRoot`，**不得读文件**。
6. 对每个 `candidate` 按序试存在性（文件优先）：
   - 原样
   - `+ .ts` / `.mts` / `.cts` / `.js` / `.mjs` / `.cjs`
   - 若 `import './foo.js'` 且 `foo.js` 不存在，试 `foo.ts` / `foo.tsx`（**不**试 jsx 作为 M0 XSS；`.tsx` 仅当文件存在则解析服务端语法，不当 DOM sink）
   - 目录：`candidate/package.json` 的 `"exports"`（仅 `"."` 字符串或 `"." → import/require/default` 字符串，忽略条件导出数组）→ `"main"` → `index.ts` → `index.js`
7. 选中路径 `realpath` 后必须 `normalize(p).startsWith(normalize(artifactRoot) + sep)`，否则 `unresolved`。
8. ESM vs CJS：`type:module`、`.mjs`、`import` 声明 → ESM 扩展名规则；`.cjs` / `require()` → CJS。失败不抛 run，`calls.kind=unresolved`。

**Zip-Slip 条目名（必须先于 peel；拷贝 PHP `ZipArtifactExtractor::isSafeEntryName`）**

`ZipArtifactExtractor.ts` 对每个 zip 条目调用与 PHP 同谓词，不安全则 **skip 该条目**（不整包失败）。在解压/peel **之前**判定，禁止先 `path.normalize` 再检查（非 win host 上 `C:/...` 与 `a\\..\\b` 会被错误放行）。

拒绝（PHP L133–152 逐条对齐）：

- 空名或 `"."`
- 前导 `'/'` 或 `'\\'`
- `^[A-Za-z]:`（Windows 盘符，含 `C:/Windows`）
- 名称中 **任何** `'\\'`（反斜杠段；不在 Node `path` 里拆）
- 按 `'/'` 分段后任一 segment === `'..'`

只接受正斜杠相对路径。条目帽 50000、解压总量 1GiB 不变。

**Zip 包裹目录 peel**（对齐 PHP `singleRootDirectory` + PathScanner）：**仅对已 skip 后的安全树**。解压后若根下**恰好一个目录**且无旁路文件（或仅 `__MACOSX`——比 PHP `count===1` 更严，忽略 `__MACOSX` 后再判单根），分析根下钻该目录，使 `package.json` 与 `node_modules` 排除恢复约定语义。Fixtures：`app.zip` → `app/package.json`；条目 `C:/tmp/x.js`、`\\abs\\x.js`、`a\\..\\b.js`、`../etc/passwd` 均不落盘；`tsconfig` paths `@/../etc/passwd` 不得读；`import './foo.js'` 命中 `foo.ts`。

### M0 污点语义模型（Node，非 PHP 拷贝）

**过程 = 一个 function / 方法 / 箭头函数 / `FunctionDeclaration`，含 `async`。** 为该过程建语句级 CFG（顺序边、`if/?:` 分支、`return`、`throw`；循环按 1 次展开 + 合流）。Worklist：变量 → taint kind 集合。

**同过程传播（M0 必做）**

| 结构 | 语义 |
|---|---|
| `await expr` | `expr` 的 taint 赋给 await 结果 |
| `expr.then(x => ...)` / `.catch` | `x` 继承 `expr` 的 taint；回调体并入**同一**过程 CFG（不增加 call depth） |
| `fs.readFile(p, cb)` / `child_process.exec(cmd, cb)` 的 `(err, data)` | `data`（下标 1）继承对应 kind（path 读 → 不自动变 cmd；cmd sink 在 `exec` 的**第一参数**） |
| 赋值 / 二元 `+` / 模板字符串 | 任一操作数污点 → 结果同 kind |
| Object rest/spread `{...tainted}`、`Object.assign({}, t)` | 对象级污点（PP 与 body merge 需要） |
| 属性读 `req.body.x` | 基为 source 对象则成员继承 |
| getter/setter | M0 **忽略**自定义 accessor（非目标）；内置 `req.body` 当普通属性 |

**Express / 中间件（M0）**

- `app.get/post/use(path?, handler)` / `router.*`：`handler` 的 **第 0 参数**标为 source 对象（kinds 全档 HTTP），无论参数名叫不叫 `req`。
- `(req, res, next)` 三参：下标 0 = source；`next` 不传播 taint。
- `async (req, res)` 与普通函数同一过程。
- `app.use(router)`：把 router 上注册的 handler 纳入入口集（静态能看到的 `Router()` 对象绑定）。动态 `app.use(fn())` 返回值看不到则漏报，记 INCONCLUSIVE 不假 PROVEN。
- 中间件链式：每个 handler 仍是独立过程；**不**把 `req` 对象字段在中间件之间做 heap 过程间（M0 每个 handler 独立把 `req.*` 当 source，这会有中间件「已消毒」的假阳性，verdict 对「handler 内无 sanitizer」可 PROVEN；跨中间件 sanitizer 放到 M1）。
**匿名过程命名（M0 强制）**

无名回调（含 `app.get('/run', function (req, res) {…})`）的 `logicalId` **必须**为 `js:<相对路径>#file-scope#<startLine>`。导出名段只有单一 token `file-scope`；第三段仅为行号。禁止 `(anonymous…)`、禁止导出名内再写 `#`、禁止 `()`。有名函数仍用导出名（`js:app.js#handler`）。与 PHP 无名作用域 `file-scope` 同构，且能被 `JsMethodHintResolver.split("#")` 解析。

**过程间（summary-based，禁止按调用点内联/克隆 CFG）**

naive「解析到的 callee 内联参数 taint、depth 8」若指克隆 callee CFG，会在含 `.then` 已并入 caller 的图上指数爆炸，打不中 180s/1.2GB。M0 采用与 PHP `TaintEngine` 同类的 **摘要 + 调用链深度帽**，但写明不是 CFG copy：

1. **每个 callable 只建一份 CFG，分析一次**，产出摘要：`param[i] → { returnKinds, sinkHits[] }`（哪些形参流到 `return` / 哪些 sink）。参数个数帽 8；超出部分当 unresolved。
2. 在**已解析**调用点：把实参 taint 映射到形参，**union 返回 taint** 到 caller；若摘要显示该实参可达 sink，在 **调用链深度 ≤ 8** 时于 callee 的 sink 位点报 finding（证据含 caller→callee 边）。深度计的是 **call 边数**（从入口 handler 起），**不是** CFG 节点拷贝；`.then` / `await` 已并入同过程，**不占** depth。
3. 返回值 taint 经 **fixpoint** 传播（函数摘要可因 callee 返回而更新，迭代有界，按 logicalId 去重），仍不克隆 CFG。
4. **递归**（logicalId 已在当前 call-stack）或 **unresolved callee**：停止加深；若仅能经此边到达 sink → finding ≤ **CANDIDATE**；完全看不到 sink → **INCONCLUSIVE**，禁止假 PROVEN。
5. M0 `NodeGraphCandidateService` 恒 empty ⇒ **请求不得把帽升到 12**。
6. 工作例之外的必测（PR-4a）：`function run(q){ exec(q); }` 由 handler `run(req.query.q)` 调用 → 靠摘要 PROVEN，而不是把 `run` 的 CFG 贴进 handler。

**非目标（显式不建边）**：`EventEmitter.on`、`stream.pipe`、`setImmediate` / `process.nextTick`、`Promise.all` 元素级（M0 把 all 结果当联合污点，粗糙）。

#### 工作例（Express → exec，PROVEN）

```javascript
const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/run', function (req, res) {
  const cmd = 'ls ' + req.query.q;
  exec(cmd, function (err, stdout) {
    res.send(stdout);
  });
});
```

1. `app.get` 注册的匿名 handler：`logicalId = js:app.js#file-scope#8`（`file-scope` 为导出名段，`8` 为函数起始行；**不是** `js:app.js#(anonymous#app.get)`）。param0 `req` = HTTP source。
2. `req.query.q` → kind `cmd|generic`（query 成员）。
3. `'ls ' + …` → 结果继承 `cmd`。
4. `exec(cmd, cb)` sink `js-command-injection`，arg0 污点。
5. 过程内无 sanitizer → **PROVEN / 0.92 / critical**。
6. `stdout` 不反向污染 `cmd`。`cb` 并入同过程但不构成第二条 command finding。

`spawn('/bin/ls', [req.query.q], {shell:false})` → **不报**（数组 + 默认/显式 `shell:false`）。`{shell:true}` → PROVEN。

### 污点 kind 与规则

Kind **不是** PHP `TaintEngine::KINDS` 的同构扩展。PHP 为 `sql|xss|cmd|file|generic`。Node M0 为 SYNODE 风格分档：

`cmd | code | path | ssrf | sql | nosql | tmpl | pp | generic`

（无 `xss`：DOM XSS 非目标；PHP `file` 对应本引擎 `path`。）

**Source**

- Express：`req.query/body/params/headers/cookies/files/signedCookies`、`req.url`；以及 handler 参数下标 0
- Koa：`ctx.query/request.body/params/headers`
- Fastify：`request.query/body/params/headers`
- Nest：`@Query/@Body/@Param/@Headers()` 参数
- 通用：`process.argv`；`process.env` → 默认 CANDIDATE

**Sink（M0 分两批）**

| 批次 | ruleCode | type | sink 摘要 |
|---|---|---|---|
| 4a | `js-command-injection` | COMMAND_INJECTION | `child_process.exec/execSync/spawn(shell:true)`、字符串形式 `execFile` |
| 4a | `js-code-execution` | CODE_EXECUTION | `eval`、`new Function`、`vm.runIn*`、`setTimeout(string)` |
| 4a | `js-path-traversal` | PATH_TRAVERSAL | `fs.readFile*` / `writeFile*` / `createReadStream`、`res.sendFile` |
| 4a | `js-ssrf` | SSRF | `http(s).request`、`axios`、`fetch`、`got`、`request` |
| 4b | `js-sql-injection` | SQL_INJECTION | `mysql.query` 字符串、`sequelize.query` raw、`pg.query` 拼接 |
| 4b | `js-nosql-injection` | NOSQL_INJECTION | Mongo `$where` 字符串、`$regex` 污点键 |
| 4b | `js-template-injection` | TEMPLATE_INJECTION | ejs/pug/nunjucks/handlebars 用户模板字符串 |
| 4b | `js-prototype-pollution` | PROTOTYPE_POLLUTION | `__proto__`/`constructor.prototype` 写、`lodash.merge`/`defaultsDeep` 可控键 |

**推迟 M1（技能有、本表无）**：`js-open-redirect`（`res.redirect`/`ctx.redirect`）；`js-unsafe-deserialize`（`node-serialize`）。

**Sanitizer（按 kind，修正与 `lang-javascript-rules.yml` 的矛盾）**

| kind | 有效 | 无效 |
|---|---|---|
| cmd | 枚举白名单；`spawn` 数组且 `shell:false`；`/^[a-zA-Z0-9.-]+$/` 全串 | 黑名单正则 |
| code | 字面量模板；不接收外部字符串 | — |
| path | `path.resolve` 后 `startsWith(root+sep)`；`basename`+扩展名白名单 | `replace('../','')` |
| ssrf | 协议白名单 + 主机白名单 + 解析后拒私网 | 仅 `indexOf('http')` |
| sql | `query(sql, params)` / ORM bind | `JSON.stringify`、拼接转义 |
| nosql | BSON 类型绑定；禁止把用户对象直接当 query | 把用户 JSON 当 filter |
| tmpl | 固定模板字面量 | — |
| pp | **`JSON.parse(JSON.stringify(x))` 剥原型**；键名黑名单；`Object.create(null)` 容器 | **单独的** `JSON.stringify`（无 parse 往返）；`Buffer.from` |
| 通用 | — | `JSON.stringify`、`Buffer.from` 不改变污点（cmd/sql/ssrf） |

三类强约束（参数化 / 严格白名单 / 规范化后校验）仍是总则；PP 的 parse/stringify 往返是技能文件写明的额外有效过滤。

**SQL 精度闸门（禁止误伤 NoSQL）**

`NodeFindingPersistenceService` **不得**复制 `PhpFindingPersistenceService.isSqlInjectionFinding` 的 `ruleCode.contains("sql") && contains("injection")`（`js-nosql-injection` 会被当成 SQL，从而 CANDIDATE 不落库）。判定仅：`type ∈ {SQL_INJECTION, SQLI}` 或 `ruleCode` **等于** `js-sql-injection`。`js-nosql-injection` 的 CANDIDATE **落漏洞行**。

**Verdict / 置信度**（PHP/Go 校准契约，非论文数值）

| verdict | score | 落漏洞行 |
|---|---|---|
| PROVEN | 0.92 | 是；SQL **仅** PROVEN |
| CANDIDATE | 0.45 | 是（SQL 除外） |
| SANITIZED | 0.38 | 否 |
| NOT_REACHABLE | 0.30 | 否 |
| INCONCLUSIVE | **0.20** | 否 |

否定档（SANITIZED/NOT_REACHABLE/INCONCLUSIVE）score 不得超过 0.4。PP 污染点完整链 = **CANDIDATE**，不得 PROVEN。

### Compat 正则（冻结表，非 Semgrep）

仅用于 `submitCompat`。每条 severity 封顶 medium、hit=false、verdict 不得 PROVEN。实现放在 Java `NodeCompatRegexDetector`（与 PHP `ArtifactSimpleDetectorScanService` 降级同层），**不**引入 Semgrep/ESLint 二进制。

| id | 匹配（示意，实现用 `Pattern`） | 备注 |
|---|---|---|
| compat-eval | `\beval\s*\(` | 无数据流 |
| compat-function | `new\s+Function\s*\(` | |
| compat-exec | `child_process` 与 `exec(Sync)?\s*\(` 同文件 | |
| compat-readfile | `\breadFile(Sync)?\s*\(` | |
| compat-proto | `__proto__` 或 `constructor\s*\[\s*['\"]prototype` | |

无 SQL/SSRF 正则（误报面过大）。Fixtures：命中必须带 `NODE_SAST_COMPAT_FALLBACK`；不得写 callGraph。

### 原型污染

```mermaid
flowchart LR
  SRC["HTTP 可控键/对象"] --> MERGE["unsafe merge / 动态属性写"]
  MERGE --> POLL["js-prototype-pollution CANDIDATE"]
  POLL -.->|"M2"| GAD["gadget 属性路径表"]
  GAD -.->|"默认不做"| DTA["DTA"]
```

M0 只做左半。`JSON.parse(JSON.stringify(x))` → SANITIZED。

### 框架与项目探测

- `package.json` → Node 项目（peel 后的分析根）
- deps 含 `express` / `koa` / `@nestjs/core` / `fastify` → 枚举
- `tsconfig.json` → `typescriptPresent`
- lockfile 只记录 kind
- 排除：`node_modules`、`dist`、`build`、`.next`、`coverage`、`vendor`、`.git`

### 调用图与 AI 方言

- `logicalId` 语法（与 `JsMethodHintResolver.parse` 四处一致，见 `JsMethodHintResolver.java` L158–195）：
  - 有名导出：`js:相对路径#导出名` 或 `js:相对路径#Class.method`
  - 可选第三段 **仅** 行号：`js:相对路径#导出名#行号`
  - **导出名段禁止**额外 `#`、禁止任何 `(` / `)`（resolver 对含 `(` 的退化 hint 直接 `null`；`split("#")` 会把 `(anonymous#app.get)` 拆成 `symbol=(anonymous` 与伪行号 `app.get)`）
- **匿名过程命名（facts schema 必写；对齐 PHP `file-scope`）**：无名 function / 箭头 / `app.get` 回调一律 `js:<rel>#file-scope#<startLine>`。`<startLine>` 是该函数起始行（≥1）。同文件多个匿名过程靠行号消歧（resolver 第三段 `parseLine`）。**不**合成 `route_GET_run` 这类第二套 id（避免与补码 hint 双轨）。
- Neo4j：`language=javascript`，`GRAPH_SOURCE=NODE_WORKER`。图上不写 argumentMap。
- `resolveSkipCallGraph`：`isNodeSast` → true。**正确性不依赖此 skip**（Java parse 忽略 `.js`）；skip 避免空转。PR-0 即可加 skip；PR-5 之前 `callGraph` 为空是**接受窗口**，不是缺陷。降级仍禁止合成单节点假图。
- PR-5 必须含 `JsMethodHintResolver` 对拍：Express 工作例的 `js:app.js#file-scope#8` 能 `parse` 且 `supports`；输入 `js:app.js#(anonymous#app.get)` **不得**被当成合法导出名（worker 也不得产出该串）。

### 增量指纹（M0）

`ArtifactManifestService.readDirectory` 在现有 `.java/.class/.php/.go` 之外增加：

`.js` `.mjs` `.cjs` `.ts` `.mts` `.cts`

测试对拍 PHP/Go 扩展名修复。不扫 `.jsx/.tsx` 入清单亦可（React 非 M0）；为避免改 TSX 不触发重扫，**纳入 `.tsx/.jsx` 指纹但不跑 DOM XSS 规则**。

Worker `changedFiles` 收窄仍为 M1。

### 性能目标

| 场景 | 目标 |
|---|---|
| Express 靶场（≤50 文件） | ≤ 15s，RSS ≤ 400MB |
| 中型（≤2k JS/TS，已排除 node_modules） | ≤ 180s（timeout 300s），RSS ≤ 1.2GB |
| overlay 容器 | memory **1536m** |
| 并发 | 槽 2；第三任务 `SCAN_RESOURCE_BUSY` |

---

## API / Interface Changes

对外 Controller 形状不变。

### 引擎码

```java
public static final String NODE_SAST = "NODE_SAST";
public static boolean isNodeSast(String engineCode) {
    return NODE_SAST.equals(normalize(engineCode));
}
```

`normalize()` 增加：`node-sast`、`js-sast`、`Node内置引擎`、`Node 内置引擎`。**不加** `nodejs` / `node`。

### 语言路由

```java
public static String defaultEngineForLanguage(String language) {
    if (LanguageCodes.isGo(language)) return AnalysisEngineCodes.GO_DEEP;
    if (LanguageCodes.isPhp(language)) return AnalysisEngineCodes.PHP_SAST;
    if (LanguageCodes.isJavaScript(language)) return AnalysisEngineCodes.NODE_SAST;
    return AnalysisEngineCodes.INTERNAL;
}
public static boolean supports(String engine, String language) {
    // AI_MEM: all languages
    // javascript: NODE_SAST only（M0）；不开放 INTERNAL/CODEQL/JAVA_DEEP
    // resolveEngineForLanguage: JS + INTERNAL_FAST / 「内置引擎」→ NODE_SAST
}
public static String displayEngine(String engine) {
    // NODE_SAST → "Node 内置引擎"
}
```

`ScanPipelineService.resolveSkipCallGraph`：`isGoDeep || isAiMem || isNodeSast`。不在本方案改 PHP。

`ScanScopeVersionService.resolveModelVersion`：增加

```java
if (AnalysisEngineCodes.isNodeSast(normalizedEngine)) {
    return normalized(nodeSastModelVersion, "node-sast-contract-1");
}
```

配置项 `scan.analysis.node-sast-model-version`（或与 Go 对等的现有命名）。规则种子 / 污点语义变更必须 bump 该字符串，否则增量 IDENTICAL 会复用旧 proof。

`LanguageInspectService`：javascript 在 PR-5 落图后与 PHP 相同，加入 `CAP_CALLGRAPH_FILE_READ`；M0 在 PR-5 前不宣称 ast.dump / symbol.at（与 PHP「图读已开、AST dump 未开」一致）。

### worker-v1

- `POST /worker/v1/analysis-runs` → **202**
- `GET /worker/v1/analysis-runs/{id}`
- `GET /worker/v1/analysis-runs/{id}/result`（envelope + 可选 `facts`）
- `POST /worker/v1/analysis-runs/{id}/cancel`
- `GET /worker/v1/capabilities`：`engine=NODE_SAST`，`language=javascript`，`analysis.runs`；可选 `auditDialect=js-logical-v1`。**不**谎报 `ast.dump`/`symbol.at`。

错误体：`error.schema.json`。CLI 退出码 0/1/2。

### 前端（M0 必达）

`analysisEngine.ts`：

- `ENGINE_NODE_SAST = 'Node内置引擎'`；`LANGUAGE_JAVASCRIPT = 'javascript'`
- `ENGINE_OPTIONS` 增加一项
- `normalizeLanguage`：与 `LanguageCodes` 一致（`js`/`nodejs`/`node.js`/`node`/`typescript`/`ts`/`js语言`/`javascript语言`/`typescript语言` → `javascript`）
- `normalizeAnalysisEngine` / `analysisEngineLabel` / `normalizeEngineLabel` 识别 `NODE_SAST` / `node-sast` / `Node内置引擎`（**不要**把语言别名 `nodejs` 当引擎）
- `getDefaultEngineForLanguage` / `isEngineSupportedForLanguage` / `getEnginesByLanguage`：JS → `NODE_SAST` + `AI_MEM`

`ProjectConfig.tsx` 语言数组增加 `{ value: LANGUAGE_JAVASCRIPT, label: 'JavaScript' }`（今日仅 JAVA源码/字节码/Go/PHP）。  
`SystemManagement.tsx` 批量模板语言项 + `batchEngineOptions` 增加 javascript 分支（Node 内置引擎 + AI_MEM；**无 CodeQL**）。  
`Projects.tsx` 已有 `<Option value="javascript">`：保存后必须能在 ProjectConfig 回显；标签与 `normalizeLanguage` 一致。

规则中心（M0 必达，否则 4a/4b 种子在 UI 显示为 Java）：

- `types/sastRule.ts` 语言注释与 `RuleLanguageCode` 增加 `javascript`
- `sastRules/constants.ts`：`RULE_LANGUAGE_META` / `RULE_LANGUAGE_ORDER` 加入 javascript；Node `rule_name` → vuln type 映射表（对标 `phpRuleVulnType`）
- `sastRules/index.tsx`：`raw === 'javascript'` 不得 fallback 成 Java

`ProjectVulnerabilityList.tsx`：引擎降级文案按 `normalizeAnalysisEngine` 分支，**禁止**对 NODE_SAST 复用「不具备 GO_DEEP 的调用链」句。Node compat：`不具备 Node AST 污点覆盖，结果为冻结正则降级`。

---

## Data Model Changes

不改 `sast_rules` 表结构。

### 规则种子 `NodeSastRuleConfigMigration`

`language='javascript'`，`rule_name` = worker `ruleCode`（4a/4b 分批插入，幂等）。

### node-facts-v1

`AICodeaudit/docs/node-facts-schema-v1.json`。相对 `php-facts-schema-v1.json` 的**显式差异**：

| 项 | PHP | Node |
|---|---|---|
| required | `schemaVersion, project, symbols, routes, calls, parseErrors`（`findings` **非** required） | 同上 **加上** `findings` required（允许 `[]`） |
| `schemaVersion` | `php-facts-v1` | `node-facts-v1` |
| `project.language` | const `"PHP"`（大写） | const `"javascript"`（对齐 `LanguageCodes`，不是 `"JS"`/`"Node"`） |
| `project.framework` | LARAVEL/THINKPHP/… | EXPRESS/KOA/NEST/FASTIFY/NONE |
| `symbols.kind` | `class\|function\|method` | 另加 `const-fn`（const 箭头） |
| `logicalId` | `php:相对路径#符号名`；无名作用域 `php:相对路径#file-scope` | `js:相对路径#导出名或Class.method`；无名过程 **`js:相对路径#file-scope#<startLine>`**。导出名段 **禁止** `#` 与 `()`。schema `pattern` 钉死：`^js:[^#]+#[^#()]+(#[1-9][0-9]*)?$` |

`findings[]`：`ruleCode, type, severity, file, line, verdict, confidence, trace[], sanitizers[]`。

Neo4j 节点 `language=javascript`，不与 php 混写。

### 配置出厂值

```
analysis.node.worker.enabled=${NODE_ANALYSIS_WORKER_ENABLED:true}
analysis.node.worker.command=node
analysis.node.worker.script-path=${user.dir}/../node-analysis-worker/bin/node-analyze
analysis.node.worker.framework=auto
analysis.node.worker.timeout-seconds=300
analysis.node.worker.http-enabled=${ANALYSIS_NODE_WORKER_HTTPENABLED:false}
analysis.node.worker.http-base-url=${ANALYSIS_NODE_WORKER_HTTPBASEURL:http://127.0.0.1:18089}
analysis.node.worker.http-token=${NODE_ANALYSIS_WORKER_TOKEN:}
analysis.node.worker.http-auth-header-name=X-Worker-Token
analysis.node.worker.http-connect-timeout-millis=2000
analysis.node.worker.http-read-timeout-millis=600000
analysis.node.worker.http-poll-timeout-seconds=900
analysis.node.worker.http-poll-interval-millis=500
analysis.node.fallback-to-compat=false
analysis.node.persist-call-graph=true
analysis.node.evidence-only-verdicts=true
```

`NodeWorkerProperties`：类字段 `enabled=false`、`httpEnabled=false`（与 PHP 属性类相同）；**application 出厂** `enabled=true`、`http-enabled=false`、**`fallback-to-compat=false`**。CI smoke 通过后另 PR 将 fallback 翻 true。

出厂键写入 **`backend-scan-orch-app/src/main/resources/application.properties`**（对齐现有 `analysis.php.worker.*`）。单体 `backend/src/main/resources/application.properties` 若仍加载扫描编排，同步同一组键，注释标明以 scan-orch-app 为准。

`FeatureFlagsRegistryTest`（`backend/src/test/.../contract/`）：`NodeWorkerProperties` 进 `GOVERNED_PROPERTY_CLASSES`；`analysis.node.fallback-to-compat` 若为 `@Value` 则进 `LEGACY_VALUE_FLAGS`。**不要**把 `CsharpWorkerProperties` 塞进本 PR 的治理表。

---

## Alternatives Considered

### A. 外置 Node worker + 自研污点（推荐）

与 PHP/Go 运营模型一致；禁止执行用户代码。缺点：动态特性欠召回，用分级 verdict 约束。

### B. CodeQL javascript-typescript 作默认

否决为默认（PHP 关闭 CodeQL；许可与 DB 成本）。OQ5：**M0 不对 javascript 开放 CODEQL**。本方案不排期可选 CodeQL。

### C. Joern / Semgrep 嵌入

Joern = 第三条图。Semgrep ≈ 更好的正则。不作主引擎。

### D. JVM 内正则作唯一实现

否决为默认。仅 `submitCompat` 冻结表。

### F. ESLint security 插件作 M0 compat

否决。第二 Node 运行时与规则治理分叉。M0 compat = 上表冻结正则。M1 若正则质量失败 Brito fixtures 再评估。

### G. tree-sitter-javascript worker

否决默认。仍要自研污点；parser 已选定 TSC API。

---

## Security & Privacy Considerations

| 威胁 | 严重度 | 缓解 |
|---|---|---|
| Worker `require` 用户项目 RCE | **Critical** | 解析 API only；CI 禁 `createRequire`/`vm` |
| Zip-Slip / 解压炸弹 | High | **拷贝 PHP `isSafeEntryName`**：拒绝 `..` 段、前导 `/` 或 `\\`、`^[A-Za-z]:`、名称中任何 `\\`；只接受正斜杠相对路径；不安全条目 skip。5 万条目 / 1GiB；peel 在 skip 之后，可忽略 `__MACOSX` |
| 模块解析读制品外 | High | resolve 结果必须 `startsWith(artifactRoot)`；tsconfig 越根丢弃 |
| artifactPath 越卷 | High | 规范化后必须位于 uploads 根 |
| runId 冒号导致 400 | High | **client** `sanitizeRunId` + worker 白名单 |
| 分析器自身被 PP | Medium | 冻结依赖；不 merge 用户对象到 Object.prototype |
| 规则包注入 | Medium | schema 校验，失败整包拒绝 |
| Token 泄露 | Medium | token 不进日志 |
| 动态沙箱逃逸 | High | M0 无动态分析 |

---

## Observability

日志：

- `[NODE_SAST] artifactKind= zip|dir framework=… cli.scriptPathExists=… cli.nodeAvailable=… httpEnabled=…`
- facts 计数；`degradedReason=http_to_cli|regex`；`PARTIAL`

指标 M0 **仅日志**（不承诺 Prometheus scrape）。`busy_409_total` / RSS 推迟到 M0.5 随 worker `/metrics` 或沿用 Go worker 已有暴露方式。文档不假装 M0 已有 scrape。

**WORKER_LOST / 租约看门狗**：分离方案 §6.2 硬要求。**M0 明确推迟为 M0.5**。M0 HTTP 超时 = poll 900s 后 Java 侧 FAILED + 显式 message，不写 `WORKER_LOST`。

运行状态以 backend `AnalysisRun` 为准。

---

## Rollout Plan

1. PR-0：flags + 引擎码 + **stub/compat bean** + 语言路由 + 前端配置页 + manifest 扩展名。合入后 JS 项目可创建任务；无 worker 时 fail-closed。
2. Worker CLI + schema + HTTP 202。
3. 接线 + mapping + CI CLI smoke。
4. 污点 4a/4b。
5. Neo4j 落图。
6. overlay HTTP。Smoke 绿后考虑 `fallback-to-compat=true`。
7. **回滚**：
   - 关 worker：`NODE_ANALYSIS_WORKER_ENABLED=false`（fail-closed 时任务失败，不静默正则）。
   - **卸载引擎**：恢复 `AnalysisEngineLanguageSupport` 中 javascript 分支（默认 INTERNAL 会再次 assert 失败——这是回滚到「本方案之前」的行为）；或保留 bean 只关 worker。
   - 不可只关 worker 却留下默认 `NODE_SAST` 且无 bean。
8. 对拍：eval fixtures；AI_MEM 仍可用。

---

## 分阶段能力

| 阶段 | 内容 | 退出标准 |
|---|---|---|
| **M0** | 路由+bean、manifest JS 扩展名、`node-sast-contract-1`、CLI/HTTP 202 **:18089**、facts schema（跨 worker 可选）、语义污点 4a+4b、PP 污染点、规则种子、前端配置三页+规则中心语言、eval fixtures、Neo4j 落图、冻结 compat 正则 | Express 例 PROVEN exec；降级红线；flags |
| **M0.5** | WORKER_LOST 租约；可选 metrics scrape；评估 fallback 翻 true | 看门狗单测 |
| **M1** | 图候选 depth 12、`changedFiles`、open-redirect/deserialize、中间件 sanitizer 过程间、ESLint compat 评估 | |
| **M1.5** | worker-v2 分片 | 可选 |
| **M2** | PP gadget 规则包 | CANDIDATE only |
| **M3** | 可选：依赖清单给既有 SCA（仍不在 worker 内跑 npm audit；OQ3 已关闭 M0 不含此项） | 不扫 node_modules |
| **M4** | AI_MEM 确认；可选 DTA | flag 默认关 |

执行切片、验收与「下一刀」见 `docs/node-sast-m1-plus-execution-plan.md`。

---

## Risks

| 风险 | 严重度 | 缓解 |
|---|---|---|
| async/middleware 漏报 | High | M0 语义模型 + Express 工作例作 CI |
| 动态 require / Proxy | High | unresolved；≤ CANDIDATE |
| tsconfig 越根读文件 | High | startsWith(artifactRoot) |
| Zip 包裹目录 / Zip-Slip | High | peel；`isSafeEntryName` 含盘符与反斜杠；fixture `app/package.json` 与 `C:/` 条目 skip |
| 匿名 `logicalId` 破坏 AI 补码 | High | `file-scope#line`；schema pattern；PR-5 hint 对拍 |
| 无 Node 20 的 backend 容器走 CLI | High | 容器用 overlay HTTP；fail-closed |
| runId 冒号 | High | sanitizeRunId |
| facts 靠 additionalProperties 漂移 | High | schema 可选字段 + golden |
| 正则被当完成态 | High | M0 fallback=false |
| Node 占用 18088 与 C# 冲突 | High | **已改为 18089**；compose/env/文档不得写回 18088 |
| 只改 scan-orch-app 漏单体 properties | Medium | 两处键同步；生产以 scan-orch-app 为准 |
| 规则中心把 javascript 种子显示成 Java | Medium | `RULE_LANGUAGE_ORDER` + index fallback |
| 增量 modelVersion 不 bump | Medium | `node-sast-contract-1` 独立档 |
| `js-nosql-injection` 被 SQL 闸门吞掉 | Medium | 精确 ruleCode/type 匹配 |
| 空图窗口（skip parse 至 PR-5） | Low | 文档接受；Java parse 本就不读 JS |

---

## Open Questions

全部已关闭。不再并列备选；实现按下列拍板执行。

1. **引擎码命名** — **已关闭：`NODE_SAST`**。不再并列 JS_SAST / NODE_DEEP。

2. **TypeScript 分析策略** — **已关闭（用户拍板）：A** — 直接 TS AST，M0 无 typeChecker。不采用 B（M0 开 checker）或 C（transpile 再 JS AST）。

3. **M0 是否含 SCA** — **已关闭（用户拍板）：A** — 不含。SAST 与 SCA 分离；SCA 仍走 `COMPONENT_SCAN` / ScaSettings npm。不采用 B（worker 解析 lockfile）或 C（`npm audit`）。

4. **出厂 on/off** — **已关闭（用户拍板）：A** — `enabled=true`（CLI）、`http-enabled=false`、`fallback-to-compat=false` 直至 CLI smoke。不采用 B（全部 false）或 C（HTTP 出厂 true）。

5. **是否对 javascript 开放 CODEQL 可选** — **已关闭（用户拍板）：A** — M0 不开放。`supports()` 对 javascript 仅 `NODE_SAST` + `AI_MEM`。

6. **HTTP 端口** — **已关闭（影响分析合入）：18089**。不与 `csharp-analysis-worker` 的 18088 冲突。

---

## References

- `StaticAnalysisEngine.java` / `StaticAnalysisEngineRegistry.java` / `AnalysisEngineLanguageSupport.java` / `AnalysisEngineCodes.java` / `LanguageCodes.java`
- `PhpStaticAnalysisEngine.java` / `PhpAnalysisWorkerClient.java`（`sanitizeRunId` L394–396）/ `PhpFindingPersistenceService.java`
- `FindingVerdict.java`
- `ArtifactManifestService.java` L108–112
- `php-analysis-worker/`（`AnalysisPipeline.php`、`TaintEngine.php`、`ZipArtifactExtractor.php`）
- `go-analysis-worker/` `:18085` `MAX_CONCURRENT_RUNS=2`
- `contracts/worker-v1/api.md`、`schema/analysis-result.schema.json`、`feature-flags.md`
- `docs/php-facts-schema-v1.json`
- `skills/lang-javascript-rules.yml`
- `frontend/src/utils/analysisEngine.ts`、`pages/ProjectConfig.tsx` L210–213、`SystemManagement.tsx` L911–927、`Projects.tsx` L309、`sastRules/constants.ts`、`ProjectVulnerabilityList.tsx` L1083
- `ScanScopeVersionService.java` L63–78、`LanguageInspectService.java` L60–99
- `csharp-analysis-worker/README.md`（:18088 / facts envelope）
- `docker-compose.php-deep.yml`（PHP :18087；Node overlay 对位新建，端口 18089）
- `扫描引擎与Server分离落地方案.md` §1.2 / §6.2
- Literature：文中已标 in-tree 未核实

---

## PR Plan

每条可独立 review/merge。**禁止**无 bean 翻转 JS 默认路由。flags 只改一次。

### PR-0 — 引擎码、flags、stub bean、路由、前端、manifest

- **PR title**：`feat(node-sast): NODE_SAST bean, JavaScript routing, flags, UI, manifest`
- **Files/components affected**：`backend-scan-orch/.../AnalysisEngineCodes.java`；`AnalysisEngineLanguageSupport.java`；`NodeStaticAnalysisEngine.java`（stub：`submit` → fail-closed 或 compat 冻结表）；`NodeWorkerProperties.java`；`contracts/feature-flags.md`；`backend/.../FeatureFlagsRegistryTest.java`（只加 Node 类）；`backend-scan-orch-app/.../application.properties` **与** 单体 `backend/.../application.properties`（若仍加载扫描）；`ScanPipelineService.resolveSkipCallGraph`；`ScanScopeVersionService`（`node-sast-contract-1`）；`ArtifactManifestService` + `ArtifactManifestServiceTest`（`.js/.mjs/.cjs/.ts/.mts/.cts/.jsx/.tsx`）；`backend/.../AnalysisEngineCodesTest` + `AnalysisEngineLanguageSupportTest`（JS 对称 PHP）；`frontend/src/utils/analysisEngine.ts`；`ProjectConfig.tsx`；`SystemManagement.tsx`；`Projects.tsx`（回显对齐）；`sastRules/constants.ts` + `types/sastRule.ts` + `sastRules/index.tsx`（javascript 语言，禁止 fallback Java）；`ProjectVulnerabilityList.tsx` 降级文案分支；`AuditDialectResolver` JS 默认 engine=`NODE_SAST`（证据未声明时）；`NodeCompatRegexDetector` 冻结表 + 红线测试。
- **Dependencies**：无
- **Brief description**：注册 Spring bean，然后才把 javascript 默认引擎设为 `NODE_SAST`。`supports` 放行 NODE_SAST+AI_MEM。JS+「内置引擎」改写 NODE_SAST。flags 一次登记。出厂 fallback=false。无 worker 时任务失败。单测：默认路由、拒绝 INTERNAL、registry.resolve 不抛、manifest 含 `.js`、dialect `languageFromEngine("NODE_SAST")`。回滚：还原 LanguageSupport javascript 分支。**不**登记 CsharpWorkerProperties。

### PR-1 — node-facts schema 与 worker-v1 `facts` 可选字段

- **PR title**：`feat(contracts): node-facts-v1 and optional AnalysisResult.facts`
- **Files/components affected**：`docs/node-facts-schema-v1.json`；`contracts/worker-v1/schema/analysis-result.schema.json`；`fixtures/analysis-result.with-facts.json`；`backend-scan-orch/.../WorkerContractConformanceTest.java`；`java-analysis-worker/.../WorkerContractConformanceTest.java`；Go worker 若有 fixtures round-trip 一并跑绿。
- **Dependencies**：无（可与 PR-0 并行）
- **Brief description**：schema 增加可选 `facts`（跨 Node/C# 规范化，Go/Java 旧 golden **不加**该键仍须绿）。记录 PHP required 差异。`logicalId` pattern 禁止导出名内 `#`/`()`。golden `with-facts.json` **省略顶层 findings**。无运行时行为。不阻塞于空的 `capabilities-response.schema.json`。

### PR-2 — worker 骨架：parser、Zip-Slip、peel、模块 resolve、CLI

- **PR title**：`feat(node-worker): parser, zip peel, confined module resolve, CLI`
- **Files/components affected**：`node-analysis-worker/`（package.json、parser、artifact、symbol resolve、cli、`bin/node-analyze`、Dockerfile）；`ZipArtifactExtractor.ts`（**逐条拷贝 PHP `isSafeEntryName`**：盘符、前导/内嵌 `\\`、`..` 段）；fixtures：`app.zip` 包裹目录、越根 tsconfig、`import './foo.js'`→`foo.ts`、zip 条目 `C:/x.js` 与 `a\\..\\b.js` 不落盘。
- **Dependencies**：PR-1（facts 形状）
- **Brief description**：CLI 产出合法空 findings facts。禁止执行用户代码。退出码 0/1/2。不接 Java。

### PR-3 — HTTP 202 server + Java client 接线 + mapping + CLI smoke

- **PR title**：`feat(node-sast): worker-v1 HTTP 202 client and facts mapping`
- **Files/components affected**：`src/server/WorkerServer.ts`（202/poll/result/cancel/capabilities、TTL 1h、sanitize 白名单）；`NodeAnalysisWorkerClient.java`（`sanitizeRunId`、CLI+HTTP）；`NodeStaticAnalysisEngine` 主链路；`NodeFactImportService`；`NodeStaticAnalysisEngineTest`（映射表、`sanitizeRunId("183:NODE_SAST:latest")`）；CI job：host `node bin/node-analyze` smoke。
- **Dependencies**：PR-0、PR-1、PR-2
- **Brief description**：submit 202 异步。GET result 按「facts 优先」映射：有 `facts` 则忽略空/`[]` 顶层 findings；两侧均非空则集合必须相等。Node worker **省略**顶层 `findings`。无污点仍可空 `facts.findings`。fallback=false 时 worker 失败即任务失败。

### PR-4a — 污点 cmd/eval/path/ssrf + 校准

- **PR title**：`feat(node-worker): CFG taint for command, eval, path, SSRF`
- **Files/components affected**：`src/taint/*`（CFG/worklist/await/then/Express 参数下标；**summary-based 过程间**，调用链深度 8，不克隆 CFG）；fixtures `vanilla/command-injection`、Express 工作例（`logicalId=js:app.js#file-scope#8`）、**helper-wrapper** `function run(q){ exec(q) }` 从 handler 调用；`TaintConfidenceCalibrationTest`（4a 规则）；`NodeSastRuleConfigMigration` 插入 4a 四条。
- **Dependencies**：PR-2、PR-3
- **Brief description**：实现语义模型与工作例 PROVEN。摘要过程间使 wrapper 达 PROVEN。调用链深度恒 8。

### PR-4b — sql/nosql/tmpl/pp + 种子与落库闸门

- **PR title**：`feat(node-worker): sql/nosql/template/prototype-pollution and persistence gates`
- **Files/components affected**：sink 表 4b；PP sanitizer（parse/stringify 往返）；`NodeFindingPersistenceService`（SQL 闸门 **排除** nosql）；migration 4b 四条；校准与 FP fixtures。
- **Dependencies**：PR-4a
- **Brief description**：NoSQL CANDIDATE 必须能落库。PP 不得 PROVEN。

### PR-5 — 调用图 Neo4j

- **PR title**：`feat(node-sast): persist js: logicalId call graph`
- **Files/components affected**：`NodeCallGraphPersistenceService.java`；facts `calls`；`JsMethodHintResolverTest` 增加 Express 样例 round-trip（`js:app.js#file-scope#8` 可 parse；`(anonymous#app.get)` 不得作为导出名）；`LanguageInspectService` javascript 分支加 `CAP_CALLGRAPH_FILE_READ`（不宣称 ast.dump）。
- **Dependencies**：PR-3、PR-4a
- **Brief description**：PR-0 已 skip Java PARSE_CALLGRAPH。本 PR 结束空图窗口。降级仍无假图。匿名 id 与 AI 补码 `js:` 方言对齐。inspect 图 tab 对 JS 在落图后可用。

### PR-6 — docker-compose overlay

- **PR title**：`chore(compose): docker-compose.node-deep.yml`
- **Files/components affected**：`docker-compose.node-deep.yml`（**`:18089`**，1536m，`uploads_data:ro`，`ANALYSIS_NODE_WORKER_HTTPENABLED=true`，`ANALYSIS_NODE_WORKER_HTTPBASEURL=http://node-analysis-worker:18089`）；Dockerfile；头注写明勿与 csharp `:18088` 冲突；`.env.example` 若有 worker 端口表则追加 18089。
- **Dependencies**：PR-3
- **Brief description**：叠加开 HTTP。不改基础 compose 默认拓扑。backend 镜像仍不含 Node 20。

### PR-7 — Eval 集门禁

- **PR title**：`test(node-sast): golden fixtures and Express gate`
- **Files/components affected**：`tests/golden-rules.json`；SecBench.js 静态子集；false-positive（spawn 数组、参数化 SQL、path 前缀、PP stringify 往返）。
- **Dependencies**：PR-4a、PR-4b
- **Brief description**：禁止只靠正则绿。

M0 必达：**PR-0～PR-7**（含 overlay 与 UI，因容器无 Node 时 CLI 不是生产路径）。M1+ 不在本列表。

Smoke 绿后的独立小 PR（非 M0 阻塞）：`analysis.node.fallback-to-compat=true`。
