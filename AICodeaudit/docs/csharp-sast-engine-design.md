# AICodeaudit C# 语言代码审计 / SAST 扫描引擎（CSHARP_SAST）设计方案

| 字段 | 值 |
|---|---|
| 文档标题 | AICodeaudit CSHARP_SAST 引擎设计方案 |
| Author | 平台架构组 |
| Date | 2026-09-18 |
| Status | Ready for implementation |
| 范围 | 嵌入现有 AICodeaudit 平台；外置 `csharp-analysis-worker`（.NET 8）+ `backend-scan-orch` 编排适配器 |
| 关联文档 | `AICodeaudit/docs/node-sast-engine-design.md`（同构接缝）<br>`AICodeaudit/docs/csharp-sast-sota-design.md`（2026-09-12 骨架，本方案取代其「如何接入编排」缺口）<br>`AICodeaudit/docs/csharp-facts-schema-v1.json`<br>`AICodeaudit/docs/php-sast-sota-neo4j-design.md`（分层铁律）<br>`AICodeaudit/contracts/worker-v1/api.md`<br>`AICodeaudit/contracts/feature-flags.md`<br>`AICodeaudit/扫描引擎与Server分离落地方案.md` |

---

## Overview

平台已具备可插拔静态分析接缝 `StaticAnalysisEngine`（`engineCode / capabilities / submit / query / collect / cancel`）与 `StaticAnalysisEngineRegistry`，以及语言专用外置 worker（`GO_DEEP` HTTP `:18085`、`PHP_SAST` CLI + overlay `:18087`、`JAVA_DEEP` overlay、`NODE_SAST` overlay `:18089`）。**扫描引擎实现落在 `backend-scan-orch`**，出厂键写在 `backend-scan-orch-app/src/main/resources/application.properties`；AI 方言与 `FeatureFlagsRegistryTest` 仍在 `backend` 模块。

仓库**已经有** C# worker 与编排属性类，但**还没有**可路由的引擎码：

- `csharp-analysis-worker/` 是可运行的 .NET 8 worker：Roslyn 语法抽取、行级污点、dnlib IL、ASPX/Classic ASP 解析；HTTP **钉死 `:18088`**；契约 **worker-v1**；结果信封带 `facts`（`csharp-facts-v1`）。
- `CsharpWorkerProperties`（`analysis.csharp.worker`）已存在于 scan-orch。
- `docker-compose.csharp-deep.yml` 已把 `ANALYSIS_CSHARP_WORKER_*` 指向 `http://csharp-analysis-worker:18088`。
- **`AnalysisEngineCodes` 没有 `CSHARP_SAST`**；`LanguageCodes` 没有 `csharp`；没有 `CsharpStaticAnalysisEngine` / `CsharpAnalysisWorkerClient` / 落库服务；`application.properties` 没有 `analysis.csharp.worker.*` 出厂键。
- `AnalysisEngineLanguageSupport.supports()` 对未知语言返回 `false`；`defaultEngineForLanguage` 今天只特判 Go/PHP/JS，**其余一律返回 `INTERNAL`，且该默认路径不经过 `assertSupported`**（见 `ScanPipelineService.resolveEngine`：request/config 引擎为空时直接 `defaultEngineForLanguage`）。因此：**语言已是 `csharp`（AiMem 能力列表已含 `"csharp"`）但 engine 未设时，会静默跑 Java `INTERNAL`**——这才是当前最危险的 fail-open。另：若被误标成 java，同样走进 `INTERNAL`/`JAVA_DEEP`。只改 `supports()` **堵不住** unset-engine 路径。

本方案新增引擎码 **`CSHARP_SAST`**，把**已存在的** `csharp-analysis-worker` 接到与 `NODE_SAST` / `PHP_SAST` 同构的编排缝上：worker 产出 `csharp-facts-v1` → Java 侧 Map 解析 → `UnifiedFinding` + Neo4j `:Method`/`[:CALLS]`。分析算法在 worker 进程内完成（Roslyn 源码 IR + dnlib CIL），**不把 Roslyn 嵌进 JVM，不把 CodeQL 当 C# 默认引擎**。

M0 目标：C# 项目能被正确路由、worker 能被调用、findings 能入库、增量清单能感知 `.cs`，无 worker 时任务失败（fail-closed）。M0 **不宣称**当前 `TaintEngine` 已是 IFDS；现有实现是 YAML 规格驱动的行级 worklist，精度升级放 M2。

---

## Background & Motivation

### 当前状态（代码核实，2026-09-18）

#### 已存在（C# 相关）

| 资产 | 路径 / 行为 |
|---|---|
| Worker 进程 | `AICodeaudit/csharp-analysis-worker/`：`Program.cs` CLI `analyze --project/--output/--framework/--scan-mode`；HTTP `CSHARP_WORKER_URL` 默认 `http://0.0.0.0:18088` |
| Worker 管线 | `Pipeline/AnalysisPipeline.cs` L0 清单 → L1 `RoslynAnalyzer` → L2 `TaintEngine` → L3 `DnlibAnalyzer` → L4 `AspxAnalyzer` → L5 `ClassicAspAnalyzer` |
| 依赖 | `CsharpAnalysisWorker.csproj`：`net8.0`，`Microsoft.CodeAnalysis.CSharp` 4.11.0，`dnlib` 4.4.0，`YamlDotNet` 16.1.3 |
| 规格 | `Specs/sources-sinks-sanitizers.yml`：`csharp-sql-injection` / `csharp-xss` / `csharp-path-traversal` / `csharp-insecure-deserialization` / `csharp-command-injection` / `asp-sql-injection` / `asp-xss` |
| Facts schema | `docs/csharp-facts-schema-v1.json`（`schemaVersion=csharp-facts-v1`） |
| Compose overlay | `docker-compose.csharp-deep.yml`：expose `18088`，memory `1536m`，`uploads_data:ro`，注入 `ANALYSIS_CSHARP_WORKER_HTTPENABLED=true` |
| 属性类 | `backend-scan-orch/.../worker/CsharpWorkerProperties.java`：`enabled`/`httpEnabled`/`httpBaseUrl`/`timeoutSeconds=300`/`httpReadTimeoutMillis=600000`/`httpPollTimeoutSeconds=900`；**无** `httpToken`、**无** `fallbackToCompat` |
| 骨架设计 | `docs/csharp-sast-sota-design.md`（2026-09-12）：已定引擎码/端口/facts/分层铁律，**未**覆盖 LanguageSupport / Persistence / 前端 / flags / PR 计划 |
| AI 侧提及 | `ai-audit-engine/language-profiles.md` 索引指向 `language-profiles/csharp.md`（**文件不存在**）；`AiMemStaticAnalysisEngine` languages 含 `"csharp"`；`LanguageSlotPolicyTest` 把 `"CSharp"` 归一为 `"csharp"` |
| worker-v1 `facts` 字段 | `contracts/worker-v1/schema/analysis-result.schema.json` 已有可选 `facts`（Node 方案合入） |
| 前端高亮扩展名 | `VulnerabilityNaming` 已含 `.cs`；`RepositoryDetail.tsx` 把 `cs` 映射为 `csharp` 语法高亮 |

#### 缺失（接入编排的真实缺口）

| 缺口 | 证据 |
|---|---|
| 无引擎码 | `AnalysisEngineCodes.java` 仅有 INTERNAL / INTERNAL_FAST / CODEQL / JAVA_DEEP / GO_DEEP / PHP_SAST / NODE_SAST / AI_MEM / EXTERNAL_SARIF / HYBRID / HYBRID_CODEQL。**无 `CSHARP_SAST`**。Node 设计文档对此判断正确。 |
| 无语言短码 | `LanguageCodes.java` 无 `CSHARP`；`normalize("csharp")` 返回 `"csharp"`（lower），`isJavaFamily` 为 false，`supports()` 落到 `return false` |
| 无引擎 bean | `analysis/` 包无 `CsharpStaticAnalysisEngine`。`StaticAnalysisEngineRegistry.resolve("CSHARP_SAST")` 会抛「不支持的静态分析引擎」 |
| 无 Worker 客户端 | 有 `PhpAnalysisWorkerClient` / `NodeAnalysisWorkerClient` / `GoDeepWorkerClient` / `JavaDeepWorkerClient`，**无** `CsharpAnalysisWorkerClient` |
| 无 Persistence | 无 `CsharpFactMapper` / `CsharpCallGraphPersistenceService` / `CsharpFindingPersistenceService` / `CsharpSastRuleConfigMigration` |
| 无出厂配置 | `backend-scan-orch-app/.../application.properties` 有 php/node 键，**无** `analysis.csharp.*`；单体 `backend/.../application.properties` 同样没有 |
| 增量指纹忽略 C# | `ArtifactManifestService.readDirectory` 只指纹 `.java/.class/.php/.go` + JS 扩展 + 依赖清单。改 `.cs` **不会**使增量清单失效 |
| 增量 modelVersion | `ScanScopeVersionService.resolveModelVersion` 特判 INTERNAL/JavaDeep/GoDeep/NodeSast；PHP_SAST 也走 `external-engine-contract-1:` 回退。C# 必须自有 `csharp-sast-contract-1`，**不要抄 PHP 缺特判** |
| `resolveSkipCallGraph` | 仅 GO_DEEP / PHP_SAST / AI_MEM / NODE_SAST 为 true。C# 若不加入，流水线会走 Java 制品模型的 `CallGraphParseService`（不理解 `.cs`） |
| 前端矩阵 | `frontend/src/utils/analysisEngine.ts` 无 csharp；`ProjectConfig.tsx` 语言选项 JAVA/Go/PHP/JavaScript，无 C# |
| 规则中心 | `sastRules/constants.ts` `RULE_LANGUAGE_ORDER` = java/go/php/javascript/codeql，无 csharp |
| AI 方言 | `AuditDialect` 无 `SIGNATURE_CSHARP_LOGICAL_V1`；`AuditDialectResolver.languageFromEngine` 不识别 CSHARP；`languageFromEngine("CSHARP_SAST")` 因含 `"JAVA"` 子串？——`"CSHARP_SAST".contains("JAVA")` 为 **false**，`contains("GO")` false，最终返回 `""`。**不会误映射 Java**，但也不会得到 csharp 方言 |
| flags | `FeatureFlagsRegistryTest.GOVERNED_PROPERTY_CLASSES` 无 `CsharpWorkerProperties`（Node 方案明确留给本引擎） |
| Inspect | `LanguageInspectService` 认 Go/PHP/JS/Java（JS → `CAP_CALLGRAPH_FILE_READ`）；C# 仍 fall-through `callGraph=false` |
| Worker 质量 | `RoslynAnalyzer` 逐文件 `CSharpSyntaxTree.ParseText`，**未**建 `CSharpCompilation` / SemanticModel；`TaintEngine` 按行 `string.Contains` 匹配 YAML pattern，不是 IOperation/CFG IFDS。L2「IFDS」目前是注释口径，不是实现口径 |

### 痛点

1. **产品无法安全开扫 C#**：语言已是 `csharp` 且 **engine 未设** 时，`resolveEngine` **不会** `assertSupported`，直接 `defaultEngineForLanguage` → 今天的 `INTERNAL`（Java 规则，无 C# 降级标记）。UI 没有 C# 选项时用户还可能把仓库标成 JAVA。两条路径都要堵：前者靠 `defaultEngineForLanguage("csharp")=CSHARP_SAST` + bean 同 PR；后者标成 Non-Goal（空/java 语言不自动翻成 csharp，见 Goals）。
2. **Worker 已写、编排未接**：继续在 worker 里堆 L3/L4 而不接 `StaticAnalysisEngine`，扫描页永远看不到结果。SOTA 骨架文档停在 M0=文档。
3. **.NET 审计不能只扫 `.cs`**：真实交付物经常是 `bin/*.dll`（无源）、WebForms `.aspx` + code-behind、Classic ASP。这正是 worker 已声明的 SOURCE / BINARY / HYBRID / LEGACY_WEB 四种 `scanMode`。
4. **学术与工业共识**：C# 虚调用、接口、async/await、LINQ、委托、反射使「正则 SAST」不可作为主路径；但完整 CodeQL 数据库构建依赖 MSBuild/autobuild，不适合本平台「上传 zip、只读挂载、Linux worker」的默认 SLA。必须走 **外置 Roslyn+IL worker + 平台五档 verdict**，CodeQL 仅作对照。

---

## Goals & Non-Goals

### Goals

- 商业级 **C# / ASP.NET / ASP.NET Core** SAST，接进现有扫描流水线，差异封装在 `CsharpStaticAnalysisEngine`。
- 引擎码 **`CSHARP_SAST`**；语言短码 **`csharp`**；HTTP **`:18088`**；契约 **worker-v1**。
- 制品扩展（M0 清单指纹）：`.cs`、`.csproj`、`.sln`、`.aspx`、`.ascx`、`.master`、`.asp`、`.config`（`web.config`/`App.config`）、以及路径含 `/bin/` 的 `.dll`。`.cshtml`/`.razor` M1 再开。
- 框架感知：`aspnet-core` / `aspnet-mvc` / `webforms` / `classic-asp` / `classlib` / `none`（与 `ProjectInventory` 及 facts schema enum 对齐）。
- Worker 无状态、不碰 DB；规则按 run 可推 `rulePack.enabledRules`；落库收口在 scan-orch。
- 五档 `FindingVerdict`（PROVEN / CANDIDATE / SANITIZED / NOT_REACHABLE / INCONCLUSIVE）与 PHP/Node 闸门同构。
- 降级必须带 `degradedReason` + `AnalysisWarning`；**禁止**静默改写成 `INTERNAL`。
- 开关先登记 `contracts/feature-flags.md`，并由 `FeatureFlagsRegistryTest` 覆盖 `CsharpWorkerProperties`。
- M0 增量：`ArtifactManifestService` 纳入上列扩展名；`ScanScopeVersionService` 使用独立 `csharp-sast-contract-1`。
- M0 UI：语言/引擎矩阵、规则中心 `csharp` 元数据。
- M0 验收：`tests/fixtures/sdk-webapi`（或最小内置 fixture）经 CLI 退出码 0 产出 `csharp-facts-v1`；orch 无 worker 时任务 FAILED。

### Non-Goals

- **不把 CodeQL 作为 C# 默认引擎**（M0 `supports()` 不对 csharp 开放 `CODEQL`）。后续产品若要可选 CodeQL，独立 PR。
- **不把 `INTERNAL` / `JAVA_DEEP` 当作 C# 实现或兜底**。
- **不嵌入 Roslyn 到 JVM**（IKVM / JNI 均否决）。
- **不把 Infer# 当主引擎**（可作 M3+ 对照，不进默认路径）。
- **不占用** `:18085` / `:18086` / `:18087` / `:18089`；**不改** Node `:18089`。
- **M0 不做** 完整 `CSharpCompilation` + SemanticModel（记 M2）；不做虚调用 CHA/RTA 精确化、async 状态机还原、LINQ 查询表达式污点 PROVEN。
- **M0 不做** F# / VB.NET / C++/CLI。`language-profiles.md` 已写明「不要仅因共享 CLR 把 F#/VB 路由到 C#」。扩展名 `.fs` / `.vb` **不**进 M0 清单。
- **M0 不做** 完整 ASP.NET Framework 运行时 / ViewState 符号执行 / `BinaryFormatter` gadget 动态确认。
- **M0 不做** 值流 DFG 写入 Neo4j（分层铁律：图上只存 CALLS 索引）。
- **M0 不做** worker-v2 facts 分片、mTLS、多实例弹性、租约看门狗（M0.5 可抄 Node）。
- **不替代** NuGet / OSV SCA（`COMPONENT_SCAN` 既有阶段）。Worker 不跑 `dotnet list package --vulnerable`。
- **不重写** `ScanPipelineWorker.executeAnalysisEngine`（继续 `submit` + `collect`）。
- **M0 不治理** Classic ASP 与 C# 共用类型系统。
- **M0 不根据制品树把空语言 / `java` 自动改写成 `csharp`。** `LanguageCodes.normalize(null/blank)` 仍返回 `JAVA`。未选语言的 `.cs` zip 继续走 Java 引擎矩阵。缓解仅限：UI 提供 C# 选项 + 文档警告。自动探测改语言留给独立产品 PR。

---

## 相关论文与工程先验（Literature）

启示用于**本平台落点**，不是通用 SAST 综述。无法打开全文的来源在条目标注 **(unreachable)**，不编造 DOI。

### 工业引擎 / 工具（已核实可达，除非注明）

| 来源 | URL / 位置 | 对设计的约束 |
|---|---|---|
| **.NET Compiler Platform (Roslyn)** | https://learn.microsoft.com/en-us/dotnet/csharp/roslyn-sdk/ （HTTP 200） | SyntaxTree 便宜、SemanticModel/`IOperation` 才有类型与数据流。本仓 `RoslynAnalyzer` 目前停在 SyntaxTree。M0 可继续用语法 IR 出 symbols/calls；**PROVEN 污点必须升级到 Compilation**（M2）。 |
| **roslyn-analyzers** | https://github.com/dotnet/roslyn-analyzers （HTTP 200） | 质量/API 诊断器，不是 taint SAST。禁止把 CA 规则包当本引擎规则源。 |
| **Security Code Scan** | https://security-code-scan.github.io/ （HTTP 200） | Roslyn DiagnosticAnalyzer + taint。适合 IDE；本平台要 zip 制品、IL、ASPX、统一 facts。可作规则目录对照，**不**作 worker 实现。 |
| **Puma Scan** | https://pumascan.com/ → https://pumasecurity.io/ （301） | 商业 Roslyn 安全分析。同样不嵌入 JVM。 |
| **SonarAnalyzer.CSharp** | https://github.com/SonarSource/sonar-dotnet （HTTP 200） | 规则覆盖广，数据流与本平台五档 verdict / Neo4j 调用图不对齐。对照集，非引擎。 |
| **GitHub CodeQL C#** | 本仓 `AICodeaudit/codeql-codeql-cli-v2.25.1/csharp/` | extractor `codeql-extractor.yml`：语言 `csharp`，扩展名 `.cs`，build_modes `autobuild/manual/none`，默认 queries `codeql/csharp-queries`。库含 `ql/lib/semmle/code/csharp/dataflow/TaintTracking.qll` 与 `frameworks/microsoft/AspNetCore.qll`、`security/dataflow/SqlInjectionQuery.qll` 等。**启示**：完整精度依赖编译追踪；`--build-mode none` 官方标明精度下降。本平台默认 SLA（只读 uploads、无 NuGet 还原保证）**不能**把 CodeQL 当 CSHARP_SAST。现有 `CodeQlStaticAnalysisEngine` 可作可选对照（非 M0）。 |
| **Semgrep C#** | https://semgrep.dev/docs/supported-languages → https://docs.semgrep.dev/supported-languages （301） | 源码 pattern，无 IL/ASPX。禁止当主引擎。 |
| **dnlib** | https://github.com/0xd4d/dnlib （HTTP 200）；worker 已引用 4.4.0 | CIL 读取权威库。L3 继续用 dnlib，不引入 ICSharpCode.Decompiler 作为默认（反编译后再污点会丢 PDB 行号且慢）。 |
| **ILSpy / ICSharpCode.Decompiler** | https://github.com/icsharpcode/ILSpy （HTTP 200） | M3+ 无 PDB 时可选「反编译 → 当源」旁路，默认关。 |
| **CWE-502 Deserialization** | https://cwe.mitre.org/data/definitions/502.html （HTTP 200） | YAML 已覆盖 `BinaryFormatter`/`TypeNameHandling.All`。中国区审计高频点，M0 规则保留，verdict 无值流证明时最高 CANDIDATE。 |
| **OWASP .NET Cheat Sheet** | https://owasp.org/www-project-dotnet-security-cheat-sheet/ （308 到去连字符路径） | Source/sink 目录对照：HttpRequest、model binding、EF Core raw SQL、XSS、SSRF、path、LDAP、XXE。 |

### 学术 / 技术（部分全文不可达）

| 工作 | 状态 | 落点 |
|---|---|---|
| Reps, Horwitz, Sagiv. *Precise Interprocedural Dataflow Analysis via Graph Reachability*. POPL 1995 (IFDS) | arXiv API 按标题检索 0 条；作经典引用，不编造 arXiv id | M2 worker 污点采用 **IFDS/IDE 风格 worklist**（过程内 CFG + 过程间 summary），调用深度帽 8，有图候选升 12（抄 PHP M-R3）。M0 不声称已实现。 |
| Sridharan et al. *F4F: A Framework for Frameworks*. OOPSLA 2011 | ACM DL HTTP 403 **(unreachable)**；本仓 `csharp-sast-sota-design.md` 已引用其「框架生命周期规格」思想 | 继续用 `Specs/sources-sinks-sanitizers.yml` 描述 ASP.NET 入口，而不是在分析器里写死框架。 |
| Koshelev, Ignatiev, et al. *SharpChecker* (ISP RAS, ~2017) | arXiv `SharpChecker AND C#` 检索 0 条 **(unreachable as PDF)** | CFG + 库摘要。M2 摘要表放 worker，不进 Neo4j。 |
| Microsoft *TaintedDataAnalysis* (`IOperation` 污点) | 未单独抓到稳定论文 URL；Roslyn SDK 文档可达 | M2 优先 `IOperation` 数据流，而不是再解析 token 流。 |
| Infer# (Microsoft, CIL→分析 IR) | 计划引用 https://github.com/microsoft/infersharp（本轮未单独 HEAD） | **对照路径**，不替换主引擎（与 SOTA 文档一致）。 |
| 稀疏 CIL 污点 / 字节码 IFDS | 未检索到可打开的 2024–2026 专文 | L3 用指令级 `Call/Callvirt/Newobj` 建边 + 模式 sink；完整 CIL IFDS 放到 M3。 |

### 中国安全社区（站点可达，具体文章未逐篇打开）

| 站点 | HTTP | 用法 |
|---|---|---|
| FreeBuf https://www.freebuf.com/ | 200 | 社区高频：ViewState 反序列化、`BinaryFormatter`、Newtonsoft `TypeNameHandling`、ASP.NET 任意文件上传。规则包必须覆盖反序列化与 XSS；**不**把论坛 PoC 当 PROVEN 证明。 |
| 先知 https://xz.aliyun.com/ | 302 → `/news` | 同上，作漏洞类清单，不作引用级 URL。 |
| 安全客 https://www.anquanke.com/ | 200 | 同上。 |

**未能打开因而不得当精确引用的条目**：具体 FreeBuf/先知/安全客文章标题与 URL、SharpChecker PDF、F4F ACM 全文、Infer# 论文 PDF。规则目录以本仓 YAML + CodeQL `Security Features/CWE-*` 查询名为对照。

### 文献对本平台的映射（不是泛泛而谈）

| 技术 | 映射到的平台工件 |
|---|---|
| Roslyn Syntax vs Semantic | Worker L1 vs M2；facts `symbols`/`calls` 可先语法；`findings.verdict=PROVEN` 绑定 Semantic/IOperation |
| CIL / dnlib | facts `assemblies` + `logicalId` 前缀 `csharp-il:`；Neo4j 仍是 `:Method`，靠 `language=csharp` + logicalId 区分 |
| IFDS/worklist | Worker `TaintEngine`（M2 重写）；**不**写 Neo4j 值流边 |
| F4F 规格 | `Specs/sources-sinks-sanitizers.yml`；orch 经 `rulePack.enabledRules` 裁剪 |
| CodeQL taint packs | 对照与规则覆盖率清单，不是 `CSHARP_SAST` 实现 |
| ASP.NET source/sink | YAML + `ProjectInventory` 框架探测；AI 方言 `csharp-logical-v1` 给 `AI_MEM` 复核 |
| 增量 / MSBuild | M0 **不**在 worker 内跑 `dotnet build`（无还原、无写权限）。清单指纹 `.csproj/.sln/.cs`。M2 可选「本机已还原的编译」旁路，flag 默认关 |
| 五档 triage | `confidence-scale-v1.json`：贯通 PROVEN=1.0 / CANDIDATE=0.45 / SANITIZED 与 NOT_REACHABLE=0.40 / INCONCLUSIVE=0.30 |

---

## Key Decisions

1. **引擎码 = `CSHARP_SAST`；语言短码 = `csharp`；C# 默认路由到它；不对 csharp 开放 INTERNAL / JAVA_DEEP / CODEQL。**  
   Rationale：与 `PHP_SAST` / `NODE_SAST` 同构。别名 **仅** `csharp-sast` / `csharp_sast` / `C#内置引擎` / `C# 内置引擎`。**禁止**把 `cs` / `c#` / `.net` 登记为**引擎**别名（它们是语言别名；`AnalysisEngineCodes.normalize` 对未知 token `toUpperCase()` 会变成 `CS` / `C#` 乱码）。`displayEngine(CSHARP_SAST)` → `C# 内置引擎`。`AI_MEM` 继续对所有语言放行。

2. **路由翻转与 `CsharpStaticAnalysisEngine` Spring bean 必须同一 PR；且必须改 `defaultEngineForLanguage("csharp")`。**  
   Rationale：`ScanPipelineService.resolveEngine` 在 request/config 引擎都为空时 **直接** `defaultEngineForLanguage`，**不**调用 `assertSupported`。今天该函数只特判 Go/PHP/JS，其余返回 `INTERNAL`。只改 `supports()` 或只改「有请求引擎时的 rewrite」**堵不住 unset-engine**。同一 PR 必须：(a) `defaultEngineForLanguage(csharp) → CSHARP_SAST`；(b) 注册 bean；(c) `supports` 仅 CSHARP_SAST+AI_MEM；(d) `resolveEngineForLanguage` 用与 PHP/JS 相同的 `isInternalFast`（覆盖 `INTERNAL` **与** `INTERNAL_FAST`，以及中文「内置引擎」→ `INTERNAL`）。单测必须覆盖 `resolveEngine(null, config{language=csharp, engine=null}) != INTERNAL`。只改 LanguageSupport 不注册 bean，会在 `Registry.resolve` 抛「不支持的静态分析引擎」。回滚必须同时撤默认引擎与 bean。

3. **复用已有 `csharp-analysis-worker`，不新起进程。端口保持 `:18088`。**  
   Rationale：compose / README / `CsharpWorkerProperties` 注释已钉死。Node 已为此让路到 `:18089`。未发现硬冲突（Go 18085、AI 18086、PHP 18087、Java-deep overlay 另端口）。

4. **分析技术 = 混合 IR：Roslyn（源）+ dnlib（IL）+ 标记解析（ASPX/ASP）；否决「CodeQL 当引擎」「纯 IL」「纯 Semgrep」。**  
   Rationale：上传制品经常缺完整 MSBuild；Linux 容器不能依赖 IIS。源码用 Roslyn；只有 DLL 走 dnlib；WebForms 走标记+code-behind。CodeQL 留在现有 `CODEQL` 引擎，csharp 的 `supports()` M0 不开放。

5. **HTTP 契约 = worker-v1（与 Node/Go 同形），不是 PHP worker-v2。**  
   路径：`GET /worker/v1/capabilities`、`POST /worker/v1/analysis-runs`、`GET .../{id}`、`GET .../{id}/result`、`POST .../{id}/cancel`。`GET result` 已实现 `{ analysisRunId, engine, state, facts }`。Java `AnalysisResult` DTO **不加** `facts` 字段；`CsharpAnalysisWorkerClient` 解析 `Map`，由 `CsharpFactMapper` 映射。PHP v2 分片不在 M0。

6. **出厂 fail-closed，对齐 NODE 而非 PHP。**  
   `analysis.csharp.worker.enabled=true`（CLI 路径可用时）、`http-enabled=false`、**`fallback-to-compat=false`**。无 worker → 任务失败，不跑 Java INTERNAL，不跑冻结正则当完成态。HTTP 失败且 CLI 可用 → CLI，`degradedReason=http_to_cli`。CLI smoke 后再评估是否增加「冻结正则 compat」（即使加，也禁止 HIGH/PROVEN、禁止写 callGraph）。

7. **`CsharpWorkerProperties` 补齐 token 与 fallback 字段，并登记 flags。**  
   现有类缺 `httpToken` / `httpAuthHeaderName` / `fallbackToCompat`。按 `NodeWorkerProperties` 补；`FeatureFlagsRegistryTest` 登记布尔字段。Node 方案留下的缺口在本引擎 PR-0 一次性补上。

8. **`analysisRunId` 客户端消毒。**  
   平台 runId 形如 `taskId:ENGINE:revision`，含 `:`。Worker `RunStore.IsValidRunId` 白名单 `[A-Za-z0-9._-]`。`CsharpAnalysisWorkerClient.sanitizeRunId` **必须**拷贝 `PhpAnalysisWorkerClient.sanitizeRunId`（`[^A-Za-z0-9._-]` → `_`）。

9. **分层铁律不变。**  
   Neo4j = 方法级 CALLS 索引；Worker = 多 IR + 污点证明；AI = 复核 hit/CANDIDATE，不替代证明。`GRAPH_SOURCE` 常量 = `CSHARP_WORKER`。`graphBuildId` = `csharp-sast:` + analysisRunId。

10. **M0 调用图：编排跳过 Java PARSE_CALLGRAPH；worker 仍可产出 `calls` JSON；M0 `submit` 只落 findings，不写 Neo4j、不注入图服务、不升 `maxCallDepth`。**  
    `resolveSkipCallGraph` 对 `CSHARP_SAST` 返回 true（与 PHP/Node 相同）。禁止降级路径写假图。  
    **禁止**在 PR-2 抄 `NodeStaticAnalysisEngine.submit` 的全量顺序（Node 已在同一次 `submit` 里 `NodeGraphCandidateService`/`callGraphPersistenceService.persist`/`maxCallDepth=DEEP_CALL_DEPTH`）。M0 骨架：`map facts → persist findings only`；`result.setCallGraph(emptyMap())` 且不调用 persist。`CsharpCallGraphPersistenceService` / `CsharpGraphCandidateService` 直到 PR-5 / PR-8 才构造。`CsharpGraphCandidateService` M0 不存在；即使 M1 落地也**永不**升 `maxCallDepth`（与 Node 文档 KD 不同：C# M0 明确禁止）。PR-2 单测：`collect()` 的 callGraph 空/null，无 Neo4j write。

11. **logicalId 契约（已在 facts schema / SOTA 文档）。**  
    - 源码：`csharp:相对路径#Type.Method`  
    - IL：`csharp-il:Assembly::Type::Method`  
    - Classic ASP：`asp:相对路径#procName`  
    相对路径 `/` 分隔、禁止 `logicalId` 内多余 `#`。AI 方言 `csharp-logical-v1`，`supplementFence=csharp`，`logicalIdPrefix=csharp:`。

12. **引擎在 scan-orch，方言与 flags 测试在 backend。**  
    出厂键以 `backend-scan-orch-app/application.properties` 为生产源；若单体 `backend/application.properties` 仍能拉扫描，**同步**同一组 `analysis.csharp.worker.*`，禁止只改一处。

13. **现有 worker POST 是同步跑完再返回 handle——M0 客户端仍轮询（capabilities 保持 `sync: false`）。HTTP overlay 生产路径的网关超时是启动门禁，不是开放问题。**  
    `WorkerEndpoints` 在 POST 内 `pipeline.Run` 后 `Complete/Fail`。与 Go「202 + 后台」不同，但 status 轮询仍正确。性能预算允许 5000 文件 p95 300s，**不能**活在 60s 反代后面。  
    **M0 启用 `COMPOSE_OVERLAYS=csharp-deep` / `http-enabled=true` 的完成定义**：反向代理与网关 **read timeout ≥ 600s**（对齐 `http-read-timeout-millis=600000`），并写入 Rollout。任一部署网关仍为 60s → **禁止**打开 HTTP overlay，只走 CLI，或先做 M0.5（`202` + 队列）。不要把这件事留作 Open Question。

14. **`.fs` 不进 M0。**  
    理由：语言码是 csharp 不是 fsharp；共享 CLR 不共享语法/Roslyn CSharp parser。若产品要 F#，另开引擎或明确 Non-Goal 直到独立里程碑。

15. **`AnalysisRequest` profile：M0 固定 `BALANCED`，不把 `CSHARP_SAST` 加入 DEEP 列表。**  
    Rationale：与 PHP_SAST / NODE_SAST 同构。`fromScanContext` 今天只把 `JAVA_DEEP` / `GO_DEEP` / `AI_MEM` 标 DEEP。M0 没有消费 DEEP 去抬超时或换规则包的调用方。若未来要 DEEP，必须点名消费者后再改，并加单测。

16. **M0 禁止 worker 输出 PROVEN；入库侧把意外 PROVEN 降为 CANDIDATE，直到 M2。该闸门是 PR-2 的硬依赖。**  
    现状：`csharp-analysis-worker/Taint/TaintEngine.cs` 在 `usesTaint && sourceHits.Count > 0` 时已写 `verdict = "PROVEN"`、`confidence = 0.85`（行级 YAML）。`ruleCodes` 在 worker 内**未被引用**。若 PR-2 先合入并抄 PHP/Node「`SQL_INJECTION` 仅 PROVEN 落漏洞行」，启发式 PROVEN SQLi 会进漏洞表，与精度声明及「Classic ASP Execute 误报」安全行矛盾。  
    必须：(a) worker 一处 clamp：cs 制品 `verdict` max = CANDIDATE（建议放在 PR-1 的 worker 文件，或独立 PR 且 **merge before PR-2**）；(b) `CsharpFindingPersistenceService` 在 M2 前将入站 `PROVEN` 视为 `CANDIDATE`（纵深防御）；(c) 文档不得写「M0 无 PROVEN」直到 worker 代码与之一致。

---

## Proposed Design

### 架构总览

```mermaid
flowchart TB
  subgraph Server["backend-scan-orch JVM"]
    SPW["ScanPipelineWorker\nPREPARE → skip PARSE_CALLGRAPH → SAST"]
    REG["StaticAnalysisEngineRegistry"]
    CSE["CsharpStaticAnalysisEngine"]
    CLI["CsharpAnalysisWorkerClient\nCLI + HTTP worker-v1"]
    MAP["CsharpFactMapper\nfacts → findings/warnings"]
    FP["CsharpFindingPersistenceService"]
    SPW --> REG --> CSE
    CSE --> CLI
    CLI --> MAP
    MAP --> FP
  end

  subgraph Worker["csharp-analysis-worker :18088 / CLI"]
    PIPE["AnalysisPipeline"]
    INV["ProjectInventory L0"]
    ROS["RoslynAnalyzer L1"]
    TNT["TaintEngine L2"]
    IL["DnlibAnalyzer L3"]
    ASPX["AspxAnalyzer L4"]
    ASP["ClassicAspAnalyzer L5"]
    PIPE --> INV --> ROS --> TNT
    INV --> IL
    INV --> ASPX
    INV --> ASP
  end

  CSE -->|"sanitizeRunId + rulePack + artifactPath"| CLI
  CLI -->|"POST /worker/v1/analysis-runs"| PIPE
  PIPE -->|"GET result.facts = csharp-facts-v1"| CLI
```

扫描时序（M0 HTTP）：

```mermaid
sequenceDiagram
  participant SPW as ScanPipelineWorker
  participant CSE as CsharpStaticAnalysisEngine
  participant Client as CsharpAnalysisWorkerClient
  participant W as csharp-analysis-worker:18088
  participant DB as MySQL findings

  SPW->>CSE: submit(AnalysisRequest)
  CSE->>CSE: CsharpProjectDetector.detect
  CSE->>Client: analyzeRemote(req, artifactPath)
  Client->>Client: sanitizeRunId
  Client->>W: POST /worker/v1/analysis-runs
  W->>W: AnalysisPipeline.Run
  W-->>Client: handle state=COMPLETED|FAILED
  loop poll ≤ httpPollTimeoutSeconds
    Client->>W: GET /worker/v1/analysis-runs/{id}
  end
  Client->>W: GET .../result
  W-->>Client: {engine,state,facts}
  Client-->>CSE: envelope Map
  CSE->>CSE: CsharpFactMapper
  Note over CSE: M0: persist findings only; callGraph=empty; 无 Neo4j
  CSE->>DB: UnifiedFinding + 五档闸门（意外 PROVEN→CANDIDATE）
  CSE-->>SPW: collect(AnalysisResult)
```

### 模块与类名（M0 必须落地，禁止改名分叉）

| 类 | 模块 | 职责 |
|---|---|---|
| `AnalysisEngineCodes.CSHARP_SAST` | scan-orch | 常量 + `isCsharpSast` + normalize 别名 |
| `LanguageCodes.CSHARP` | scan-orch | `"csharp"`；别名 `cs` / `c#` / `csharp语言` / `.net` / `dotnet` |
| `AnalysisEngineLanguageSupport` | scan-orch | csharp 默认 `CSHARP_SAST`；`supports` = CSHARP_SAST 或 AI_MEM；csharp 上对 `isInternalFast`（**INTERNAL 与 INTERNAL_FAST**；`normalize("内置引擎")`→INTERNAL）改写为 CSHARP_SAST。**不要**只改写字面 `INTERNAL_FAST` |
| `CsharpStaticAnalysisEngine` | scan-orch `analysis/` | 六方法接缝 |
| `CsharpAnalysisWorkerClient` | scan-orch `analysis/worker/` | CLI + HTTP |
| `CsharpWorkerProperties` | 已存在，补字段 | `analysis.csharp.worker` |
| `CsharpFactMapper` | scan-orch `analysis/csharp/` | envelope → `AnalysisResult` |
| `CsharpFindingPersistenceService` | scan-orch `analysis/csharp/` | 抄 `NodeFindingPersistenceService` + SQL 精度闸门抄 PHP |
| `CsharpCallGraphPersistenceService` | scan-orch `analysis/csharp/` | **PR-5 才建**。抄 Node：`MethodCallGraphService.persistProjectCallGraph`。M0 类不存在、不注入 |
| `CsharpSastRuleConfigMigration` | scan-orch `analysis/csharp/` | `ApplicationRunner` 种子 `sast_rules` |
| `CsharpProjectDetector` | scan-orch `audit/csharp/` | 镜像 `PhpProjectDetector` 信号；**不改** `LanguageCodes`（空语言仍 JAVA） |
| `CsharpGraphCandidateService` | **PR-8 / M1** | M0 **不创建**。永不升 `maxCallDepth` |
| `AuditDialectResolver` | backend | `csharp-logical-v1` |
| `FeatureFlagsRegistryTest` | backend test | 登记 `CsharpWorkerProperties` |

`ScanPipelineWorker.executeAnalysisEngine` **不改**。

### 语言与引擎路由

`LanguageCodes.normalize` 增加：

- `csharp` / `cs` / `c#` / `csharp语言` / `c#语言` / `.net` / `dotnet` / `aspnet` → `csharp`

`defaultEngineForLanguage(csharp)` → `CSHARP_SAST`（**必须**，否则 unset engine 仍是 Java `INTERNAL`）。

`resolveEngineForLanguage`：语言 csharp 且 `AnalysisEngineCodes.isInternalFast(normalizedEngine)` 为 true 时 **改写**为 `CSHARP_SAST`。`isInternalFast` 覆盖 `INTERNAL` **与** `INTERNAL_FAST`（命名虽像 FAST-only）。前端 `ENGINE_INTERNAL = '内置引擎'` 经 `normalize` 变成 `INTERNAL`，因此中文别名自动被同一谓词覆盖。只改写 `INTERNAL_FAST` 会让存量「内置引擎」走 `assertSupported` 失败。未知引擎仍 `assertSupported` 失败。

`supports(engine, csharp)`：`CSHARP_SAST` 或 `AI_MEM` 为 true，其余 false。

空/`null` 语言：`LanguageCodes.normalize` 仍 → `JAVA`（Non-Goal，不在 M0 用探测器改语言）。

### Worker 内部（已有，M0 使用边界）

`ProjectInventory.Scan` 已实现框架探测：

- `Microsoft.NET.Sdk.Web` / `Microsoft.AspNetCore` → `aspnet-core`
- `System.Web` / `Microsoft.AspNet.Mvc` → `aspnet-mvc`
- `.aspx/.ascx/.master` → `webforms`
- `.asp` → `classic-asp`
- 仅 `.cs` → `classlib`
- `web.config` 记入 `signals`
- scanMode：aspx/asp → `LEGACY_WEB`；cs+dll → `HYBRID`；仅 dll → `BINARY`；否则 `SOURCE`
- 排除 `obj/`、`.git/`、`node_modules/`；文件帽 20000（`AnalysisPipeline.DefaultMaxFiles`）

M0 orch **不要重写**这套探测；`CsharpProjectDetector` 只为进度文案与 `analyzerOptions.framework` 提示，权威仍是 worker。

`RoslynAnalyzer` M0 继续 SyntaxTree：出 class/method symbols、HttpGet/Route、调用边、浅层 sink。跨文件调用 `confidence=MEDIUM/LOW`。虚调用/接口不展开（M2 CHA）。

`TaintEngine` **现状**（须在文档与代码对齐前写明）：行级 YAML `string.Contains`；当 `usesTaint && sourceHits.Count > 0` 时**已经**赋 `verdict="PROVEN"`、`confidence=0.85`。`ruleCodes` 未被 worker 引用。

M0 **必须改代码**后再宣称「无 PROVEN」：

- clamp：cs 制品 `verdict` max = `CANDIDATE`（TaintEngine 一处；Classic ASP 同样）
- 同行 source+sink → `CANDIDATE`
- 仅 sink → 不上报（推荐）或 `INCONCLUSIVE`
- sanitizer → `SANITIZED`
- 禁止把 `string.Contains("SqlCommand")` 当证明
- orch persist：M2 前入站 `PROVEN` **降级为 CANDIDATE** 再走闸门

### 编排引擎提交逻辑（M0 只抄 Node 的 fail-closed 路由，不抄 Node 的图 persist）

```text
validate language is csharp
analysisRunService.start
resolve artifact path (directory or zip — worker M0 要求目录；zip 由 orch 解到 uploads 后传目录，与 PHP 后期 zip 支持分开：M0 只传目录)
# 不构造 CsharpCallGraphPersistenceService / CsharpGraphCandidateService
# 不修改 maxCallDepth
if remoteAvailable: analyzeRemote
  on fail if localAvailable: CLI + degraded=http_to_cli
  else if fallbackToCompat: (M0 默认 false → 不进入) else fail
else if localAvailable: CLI
else fail "C# Worker 未启用"
map facts → persist findings only
result.setCallGraph(emptyMap()); skip graph persist
```

Zip：M0 若 `artifactPath` 是 `.zip`，orch 必须先解压（复用现有 Scan 解包，不在 worker 内解）。Worker `ProjectInventory` 对非目录 `throw ArgumentException`。

### 增量

- `ArtifactManifestService.readDirectory` 增加扩展名见 Goals。
- `changedFiles` 经既有 `AnalysisRequest.fromScanContext` 传入；M0 worker **可忽略**（全量分析）；M1 worker 按 changedFiles 收窄 + `affectedFiles` 回传做增量图替换（抄 `PhpCallGraphPersistenceService.persistIncremental`）。
- `ScanScopeVersionService`：`isCsharpSast` → `scan.analysis.csharp-sast-model-version` 默认 `csharp-sast-contract-1`。规则种子/污点语义变更必须 bump。  
  **不要对齐 PHP**：`PHP_SAST` 今天**没有**专用 modelVersion 特判，会落到 `external-engine-contract-1:PHP_SAST`。C# 对齐 **Node** 的独立 property，避免规则 bump 无法使 IDENTICAL 失效。

### 性能预算（量化）

| 规模 | 目标（M0 语法+行污点） | 备注 |
|---|---|---|
| ≤500 `.cs`，无 DLL | p95 ≤ 60s | sdk-webapi 量级 |
| ≤5000 `.cs` | p95 ≤ 300s（CLI timeoutSeconds） | 超 20000 文件截断并 warning |
| HYBRID ≤50 DLL | 额外 ≤ 120s | `DnlibAnalyzer` 已 `Take(50)` |
| 内存 | worker compose 1536m | Roslyn 全 compilation 可能不够，故 M0 不建全量 Compilation |
| 并发 | M0 单 run（POST 同步） | 第二请求可重叠跑，无槽位；M0.5 加 queue=1 返回 `SCAN_RESOURCE_BUSY` |

---

## API / Interface Changes

### `AnalysisEngineCodes`（新增）

```java
public static final String CSHARP_SAST = "CSHARP_SAST";

// normalize 增加：
// csharp-sast / csharp_sast / C#内置引擎 / C# 内置引擎 → CSHARP_SAST
public static boolean isCsharpSast(String engineCode) {
    return CSHARP_SAST.equals(normalize(engineCode));
}
```

`normalize` 对完全未知码仍 `toUpperCase()`，因此前端必须把「C#内置引擎」纳入别名，否则变成错误码。

### `CsharpStaticAnalysisEngine.engineCodes()`

```java
PHP 同构：
CSHARP_SAST, "csharp-sast", "csharp_sast", "C#内置引擎", "C# 内置引擎"
```

### `AnalysisRequest`

不新增必填字段。C# 使用已有：

- `artifactPath`、`analysisRunId`、`engine`、`language`
- `ruleCodes` / 未来 `rulePack`
- `changedFiles`、`candidateSinkMethods`、`maxCallDepth`
- `analyzerOptions.framework` / `analyzerOptions.scanMode`（worker 已读）

`AnalysisRequest.fromScanContext` 的 profile：**M0 固定 `BALANCED`**（与 PHP_SAST / NODE_SAST 相同）。**不**把 `CSHARP_SAST` 加入 DEEP 列表（DEEP 今天仅 `JAVA_DEEP` / `GO_DEEP` / `AI_MEM`）。单测断言 `fromScanContext` 对 csharp 不是 DEEP。若以后超时/规则包要吃 DEEP，另 PR 并点名消费者。

### Worker HTTP（已实现，orch 必须遵守）

见下一节。Capabilities JSON 已含 `auditDialect.signatureDialect = csharp-logical-v1`。backend `AuditDialectResolver` M0 必须与之对齐，否则 AI 复核围栏不对。

### 前端

`analysisEngine.ts` 增加 `ENGINE_CSHARP_SAST = 'C#内置引擎'`（与 PHP `ENGINE_PHP_SAST = 'PHP内置引擎'` 同构）、`LANGUAGE_CSHARP = 'csharp'`、normalize/label/矩阵。

---

## Worker 契约

### 端口与进程

| 项 | 值 |
|---|---|
| HTTP | `http://0.0.0.0:18088`（`ASPNETCORE_URLS` / `CSHARP_WORKER_URL`） |
| Compose 服务名 | `csharp-analysis-worker` |
| 镜像 | `csharp-analysis-worker/Dockerfile`（sdk:8.0 build → aspnet:8.0） |
| 卷 | `uploads_data:/app/uploads:ro` |
| 内存 | 1536m / 1 CPU |
| CLI | `dotnet CsharpAnalysisWorker.dll analyze --project <dir> --output <file> [--framework auto] [--scan-mode auto]` |

### HTTP 路径（worker-v1）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/worker/v1/capabilities` | `contractVersion=worker-v1`，`engine=CSHARP_SAST`，`language=csharp` |
| POST | `/worker/v1/analysis-runs` | body 必须含 `artifactPath`（或历史键 `projectPath`）；`analysisRunId` 可选 |
| GET | `/worker/v1/analysis-runs/{id}` | status |
| GET | `/worker/v1/analysis-runs/{id}/result` | `{ analysisRunId, engine, state, facts }`；未完成 409 `WORKER_RESULT_NOT_READY` |
| POST | `/worker/v1/analysis-runs/{id}/cancel` | 仅 RUNNING 时 CANCELLED |

错误体：`{ success:false, errorCode, message, retryable }`，码与 `contracts/worker-v1` 对齐：`VALIDATION_FAILED` / `NOT_FOUND` / `METHOD_NOT_ALLOWED` / `INTERNAL_ERROR` / `WORKER_RESULT_NOT_READY`。M0.5 再加 `SCAN_RESOURCE_BUSY`。

### 超时

与 Node/PHP 对齐（写入 properties + application.properties）：

| 键 | 默认 |
|---|---|
| `timeout-seconds`（CLI） | 300 |
| `http-connect-timeout-millis` | 2000 |
| `http-read-timeout-millis` | 600000 |
| `http-poll-timeout-seconds` | 900 |
| `http-poll-interval-millis` | 500 |
| RunStore TTL | worker 已 1h |

认证：补 `http-token` + `X-Worker-Token`（空 token = 不校验，与 Node 出厂一致）。Worker M0 可暂不校验；orch 仍发送头，避免以后加校验时客户端落后。

### 请求体（orch 发送）

```json
{
  "engine": "CSHARP_SAST",
  "analysisRunId": "42_CSHARP_SAST_main",
  "artifactPath": "/app/uploads/proj",
  "ruleCodes": ["csharp-sql-injection"],
  "changedFiles": ["Controllers/HomeController.cs"],
  "candidateSinkMethods": ["csharp:Controllers/HomeController.cs#HomeController.Index"],
  "maxCallDepth": 8,
  "analyzerOptions": { "framework": "auto", "scanMode": "auto" }
}
```

Worker M0 已读 `artifactPath`/`analyzerOptions.framework|scanMode`；**应补** `ruleCodes` 过滤（未实现则全量规则，orch 侧仍按 enabled 规则过滤入库）。

### 制品布局

Worker 看到的是解压后的项目根：

```text
/app/uploads/<task>/
  *.sln / *.csproj
  **/*.cs
  bin/**/*.dll          # 仅 bin 下 DLL 进入 L3
  **/*.aspx *.ascx *.master
  **/*.asp
  web.config
```

排除：`obj/`、`.git/`、`node_modules/`。不扫描全局 GAC。不写制品。不 `dotnet restore`。

### Capabilities 示例（与现实现一致）

```json
{
  "contractVersion": "worker-v1",
  "engine": "CSHARP_SAST",
  "language": "csharp",
  "auditDialect": {
    "language": "csharp",
    "engine": "CSHARP_SAST",
    "engineVersion": "csharp-analysis-worker/0.1.0",
    "signatureDialect": "csharp-logical-v1",
    "supplementFence": "csharp",
    "logicalIdPrefix": "csharp:"
  },
  "capabilities": [
    { "id": "analysis.runs", "method": "POST", "path": "/worker/v1/analysis-runs", "sync": false }
  ]
}
```

`sync: false` 与当前 POST 内同步执行略不一致——M0 **保持 JSON 声明 async**（客户端总是 poll），实现可同步完成。不要改成 sync:true 以免 orch 不 poll 直接 GET result 竞态。

Java 侧复用现有 `WorkerCapabilitiesResponse` 作为 wire DTO（javadoc 仍写「PHP worker-v2」，字段 `contractVersion/engine/language/auditDialect/capabilities[].sync` 已够用）。**不要**再 fork 一个 v1 类。Go/PHP Client 已用该 DTO；C# Client 同样。

---

## Finding schema mapping

### facts finding → `UnifiedFinding`

| facts 字段 | UnifiedFinding | 说明 |
|---|---|---|
| `ruleCode` | `ruleCode` | 必须等于 `sast_rules.rule_name` |
| `type` | `type` | `SQL_INJECTION` 等，对齐 `VulnerabilityTypeCatalog` |
| `severity` | `severity` | critical/high/medium/low |
| `verdict` | `proofStatus` | `FindingVerdict.resolve` |
| `confidence` | `confidenceScore` | 0..1 |
| `file` | `file` | 相对路径 `/` |
| `line` | `line` | |
| `methodName` | `methodName` | |
| `logicalId` | evidence `logicalId` | |
| `message` | `title`/`description` | |
| `fix` | `recommendation` | |
| `trace[]` | `evidence` `EvidenceStep` | kind: source/propagation/param/sink → role |
| `sanitizers` | `sanitizers` | |
| `artifactKind` | evidence attributes | cs/il/aspx/asp |
| — | `engine` | 强制 `CSHARP_SAST` |
| — | `engineVersion` | `csharp-analysis-worker/0.1.0` |
| — | `algorithmVersion` | M0 `csharp-taint-lite/1`；M2 bump |
| — | `findingKey` | `UnifiedFindingFingerprint.compute` |

`aspFindings` 与 `findings` **合并**后再映射（schema 已说明）。

### 入库闸门（`CsharpFindingPersistenceService`）

抄 PHP/Node：

- **M2 前**：入站 `verdict=PROVEN` **先改写成 CANDIDATE**（防御 worker clamp 漏网），再走下列闸门
- `SANITIZED` / `NOT_REACHABLE` / `INCONCLUSIVE` → **只落证据，不落漏洞行**（`evidence-only-verdicts=true`）
- `SQL_INJECTION` 仅 **真实** `PROVEN` 落漏洞行。M0 clamp 之后不会有 PROVEN ⇒ SQL **不进漏洞列表**（只进证据）。这是故意的，避免行匹配当 SQLi。**禁止**在 worker 仍输出 PROVEN 时合入本 persist
- 其他类型 `CANDIDATE` 可落漏洞行，UI 必须显示「候选」而非「已证实」
- 指纹：`UnifiedFindingFingerprint`（类型 + evidence logicalId 序列）

调用图 envelope 建议 `schemaVersion=csharp-call-graph/v1`（PHP 为 `php-call-graph/v1`），随 `FindingEvidencePersistenceService.persist` 的 callGraphJson 传入。

### `VulnerabilityDTO`

不新增表。走既有 `FindingEvidencePersistenceService` → 漏洞行。`engine` 列存 `CSHARP_SAST`。前端 `analysisEngineLabel` 必须识别，避免显示 raw 码。

---

## Data Model Changes

### MySQL

不新增表。`sast_rules` 种子行 `language='csharp'`。`rule_name` 与 YAML `ruleCode` 一致：

| rule_name | severity | rule_type | pattern 摘要 |
|---|---|---|---|
| csharp-sql-injection | high | SQL_INJECTION | SqlCommand / FromSqlRaw / ExecuteSqlRaw |
| csharp-xss | medium | XSS | Response.Write / Html.Raw |
| csharp-path-traversal | high | PATH_TRAVERSAL | File.Open / Path.Combine |
| csharp-insecure-deserialization | critical | UNSAFE_DESERIALIZATION | BinaryFormatter / TypeNameHandling |
| csharp-command-injection | critical | COMMAND_INJECTION | Process.Start |
| asp-sql-injection | high | SQL_INJECTION | ADODB.Execute |
| asp-xss | medium | XSS | Response.Write / `<%=` |

`CsharpSastRuleConfigMigration` 镜像 `NodeSastRuleConfigMigration`：幂等 `rule_name` 判重，失败不阻断启动。

M2+ 可加：csharp-ssrf、csharp-ldap-injection、csharp-xxe、csharp-open-redirect、csharp-log-forging（对照 CodeQL CWE-918/090/611/601/117）。M0 不阻塞。

### Neo4j

不新增节点类型作为 M0 必选项。M1 使用现有：

- `:Method` 属性：`id=MethodNeo4jIds.storageId(projectId, logicalId)`、`logicalId`、`name`、`className`、`signature`、`projectId`、`language="csharp"`、`file`、`startLine`、`endLine`、`graphBuildId`
- 关系 `[:CALLS]`：PHP/Node 边字段 `callType`/`line`/`confidence`；**不写** argumentMap
- `graphBuildId = "csharp-sast:" + analysisRunId`
- 失败 `rollbackProjectGraphBuild`
- 虚调用扇出帽 20 + 溢出聚合节点（抄 `PhpCallGraphEdgeBuilder.FANOUT_CAP`）

IL 节点 `logicalId` 以 `csharp-il:` 开头，与源码节点并存；HYBRID 模式允许两边都在。UI by-file 对 DLL 用 assembly 路径。

可选 M2 语义层（非必须）：`:CsharpRoute` 不作为 M0。PHP 的 `:PhpFile/:PhpClass/:PhpRoute` 是后期增强；C# M0 只走通用 Method/CALLS。

### 迁移策略

无 schema migration。种子是 `ApplicationRunner`。增量 modelVersion bump 使 IDENTICAL 复用失效。

---

## Call-graph / CPG mapping

`CsharpCallGraphPersistenceService.buildGraph(facts)`：

- nodes ← `symbols` 中 `kind in {method, function, il-method}` 且有 `logicalId`
- edges ← `calls`：`from/to` 或 `callerLogicalId/calleeLogicalId` 映射为 `callerId/calleeId`（存储前再经 `MethodNeo4jIds.storageId`）
- `language=csharp`
- payload file 名：`csharp-analysis-worker`

与 PHP 的差异：M0 不做 semantic 分层图、不做 graph snapshot，除非复用成本极低。优先抄 **Node** 的薄 persistence（`NodeCallGraphPersistenceService`），而不是 PHP 全套 M-G1/M-G4。

`SastCallChainQueryService` / 前端调用链：依赖 `:Method` + `CALLS` + logicalId。AI 取码用 `file`+行号；IL 无行号时用 PDB sequence points（`DnlibAnalyzer.SequencePoints` 已尝试）。

---

## Rule pack / SAST rule config

- Worker 规格真源：`Specs/sources-sinks-sanitizers.yml`
- 平台台账真源：`sast_rules` 种子（ruleName = ruleCode）
- 规则中心启停：orch 把 enabled `ruleCodes` 放进 worker 请求；worker 过滤 sink 规格；**M0 若 worker 未实现过滤，orch persist 时丢弃未启用 ruleCode**
- 不新增 `sast_rules` 列
- 自定义规则编辑：M0 只读（PHP 也是种子 + 轻量维护）。C# YAML 热更新不进 M0
- `scan.analysis.csharp-sast-model-version` 在规则/污点语义变时 bump

---

## Frontend + i18n + feature-flag + tests 影响清单

### 前端

| 文件 | 改动 |
|---|---|
| `frontend/src/utils/analysisEngine.ts` | 常量、normalize、label、默认引擎、矩阵。`getDefaultEngineForLanguage('csharp')` ≠ `ENGINE_INTERNAL`；`isEngineSupportedForLanguage('csharp')` **仅** CSHARP_SAST + AI_MEM；`getEnginesByLanguage` **不得**保留 JAVA_DEEP / INTERNAL / CodeQL。PR-3 必须原子合入（语言选项与矩阵同一 PR），否则 csharp 会默认「内置引擎」 |
| `frontend/src/pages/ProjectConfig.tsx` | languages 增加 `{ value: 'csharp', label: 'C#' }` |
| `frontend/src/pages/SystemManagement.tsx` | 批量模板语言（若有 JAVA/Go/PHP/JS 列表） |
| `frontend/src/pages/Projects.tsx` | 创建项目语言 Option |
| `frontend/src/pages/sastRules/constants.ts` | `RULE_LANGUAGE_ORDER` 加 `csharp`；tag |
| `frontend/src/types/sastRule.ts` | language 注释 |
| `frontend/src/pages/sastRules/index.tsx` | 非 go/php/js 不要 fallback 成 Java |
| `frontend/src/pages/ProjectVulnerabilityList.tsx` | 降级文案不要写死 Go；识别 CSHARP_SAST |
| 规则帮助卡 | 可选：C# 种子只读说明 |

i18n：若项目无独立 locale 文件、文案写在 TSX 中文，则直接中文「C# 内置引擎」。不要引入新 i18n 框架。

### Feature flags（`contracts/feature-flags.md` §2 追加）

| 开关 | 类型 | 出厂 | 入口 |
|---|---|---|---|
| `analysis.csharp.worker.enabled` | 路由 CLI | 属性类 false；**application 出厂 true** | `CSHARP_ANALYSIS_WORKER_ENABLED` |
| `analysis.csharp.worker.http-enabled` | 路由 HTTP :18088 | false；overlay true | `ANALYSIS_CSHARP_WORKER_HTTPENABLED` |
| `analysis.csharp.worker.fallback-to-compat` | 降级 | **false** | `ANALYSIS_CSHARP_WORKER_FALLBACK_TO_COMPAT` |

`FeatureFlagsRegistryTest.GOVERNED_PROPERTY_CLASSES` 加入 `CsharpWorkerProperties`。

### 出厂 properties（两处必须都有，**格式对齐各自现有 Node 块**，禁止互抄）

**A. `backend-scan-orch-app/src/main/resources/application.properties`**（env 占位，生产源）：

```properties
analysis.csharp.worker.enabled=${CSHARP_ANALYSIS_WORKER_ENABLED:true}
analysis.csharp.worker.command=${CSHARP_ANALYSIS_WORKER_COMMAND:dotnet}
analysis.csharp.worker.script-path=${CSHARP_ANALYSIS_WORKER_SCRIPT_PATH:${user.dir}/../csharp-analysis-worker/CsharpAnalysisWorker.csproj}
analysis.csharp.worker.framework=${CSHARP_ANALYSIS_WORKER_FRAMEWORK:auto}
analysis.csharp.worker.timeout-seconds=${CSHARP_ANALYSIS_WORKER_TIMEOUT_SECONDS:300}
analysis.csharp.worker.http-enabled=${ANALYSIS_CSHARP_WORKER_HTTPENABLED:false}
analysis.csharp.worker.http-base-url=${ANALYSIS_CSHARP_WORKER_HTTPBASEURL:http://127.0.0.1:18088}
analysis.csharp.worker.http-token=${CSHARP_ANALYSIS_WORKER_TOKEN:}
analysis.csharp.worker.http-auth-header-name=${CSHARP_ANALYSIS_WORKER_AUTH_HEADER:X-Worker-Token}
analysis.csharp.worker.http-connect-timeout-millis=${ANALYSIS_CSHARP_WORKER_HTTP_CONNECT_TIMEOUT_MILLIS:2000}
analysis.csharp.worker.http-read-timeout-millis=${ANALYSIS_CSHARP_WORKER_HTTP_READ_TIMEOUT_MILLIS:600000}
analysis.csharp.worker.http-poll-timeout-seconds=${ANALYSIS_CSHARP_WORKER_HTTP_POLL_TIMEOUT_SECONDS:900}
analysis.csharp.worker.http-poll-interval-millis=${ANALYSIS_CSHARP_WORKER_HTTP_POLL_INTERVAL_MILLIS:500}
analysis.csharp.worker.fallback-to-compat=${ANALYSIS_CSHARP_WORKER_FALLBACK_TO_COMPAT:false}
scan.analysis.csharp-sast-model-version=${SCAN_ANALYSIS_CSHARP_SAST_MODEL_VERSION:csharp-sast-contract-1}
```

**B. 单体 `backend/src/main/resources/application.properties`**（对齐该文件现有 Node 块：**字面量**，不要 `${ENV:default}`）：

```properties
analysis.csharp.worker.enabled=true
analysis.csharp.worker.command=dotnet
analysis.csharp.worker.script-path=${user.dir}/../csharp-analysis-worker/CsharpAnalysisWorker.csproj
analysis.csharp.worker.framework=auto
analysis.csharp.worker.timeout-seconds=300
analysis.csharp.worker.http-enabled=false
analysis.csharp.worker.http-base-url=http://127.0.0.1:18088
analysis.csharp.worker.http-token=
analysis.csharp.worker.http-auth-header-name=X-Worker-Token
analysis.csharp.worker.http-connect-timeout-millis=2000
analysis.csharp.worker.http-read-timeout-millis=600000
analysis.csharp.worker.http-poll-timeout-seconds=900
analysis.csharp.worker.http-poll-interval-millis=500
analysis.csharp.worker.fallback-to-compat=false
scan.analysis.csharp-sast-model-version=csharp-sast-contract-1
```

`docker-compose.csharp-deep.yml` **今天只给 `backend:` 注入** `ANALYSIS_CSHARP_WORKER_*`，**不**给 `scan-orchestrator`。M0：scan-orch 仍是准备件时 **PR-0 不改** `docker-compose.scan-orch.yml`。若某环境已启用 scan-orch + HTTP overlay，必须另开 overlay 片段给 `scan-orchestrator` 注入同名变量，否则 orch-app 的 `${ENV:default}` 会停在 `http-enabled=false`。

CLI `script-path`：开发可用 csproj（`dotnet run --project` 需在 Client 里把 command 拼成 `dotnet run --project <path> -- analyze ...` **或** 要求预 publish DLL）。**推荐 Client 与 PHP 一样：command + scriptPath + 固定 args**。M0 文档钉死两种之一：

**选定：CLI = `dotnet <scriptPath> --project ...`，scriptPath 指向 publish 出的 `CsharpAnalysisWorker.dll`；dev 可用 `dotnet run --project ... -- analyze` 仅当 command=`dotnet` 且 scriptPath 以 `.csproj` 结尾时 Client 自动插入 `run --project` 与 `--`。** 必须单测这两种 argv。

### Compose

更新 `docker-compose.csharp-deep.yml`：

- 保持 worker `:18088`、`uploads_data:ro`、1536m
- `backend` 环境变量已有；**注释写明** scan-orchestrator 仍是准备件。**PR-0 不改** `docker-compose.scan-orch.yml`
- HTTP overlay **启动门禁**：网关/反代 read timeout ≥ 600s，否则不要把 `http-enabled` 打开
- 不要改 node 18089

### 测试

| 测试 | 断言 |
|---|---|
| `AnalysisEngineLanguageSupport` 单测 | csharp 默认 CSHARP_SAST；`isInternalFast` 改写 INTERNAL **与** INTERNAL_FAST **与**「内置引擎」；拒绝 JAVA_DEEP 作为最终引擎；AI_MEM 放行 |
| `ScanPipelineService.resolveEngine` | `language=csharp, engine=null` **不是** `INTERNAL`，是 `CSHARP_SAST` |
| `StaticAnalysisEngineRegistry` | 有 bean 时 resolve 不抛 |
| `CsharpStaticAnalysisEngine` | 无 worker + fallback false → 抛；语言非 csharp → 抛；M0 `collect()` callGraph 空、无 Neo4j |
| `AnalysisRequest.fromScanContext` | CSHARP_SAST profile = BALANCED |
| `ArtifactManifestServiceTest` | `.cs` / `.csproj` 进入清单 |
| `ScanScopeVersionService` | csharp-sast-contract-1（独立 property，不对齐 PHP 缺特判） |
| `ScanPipelineServiceTest` | skipCallGraph true for CSHARP_SAST |
| `CsharpFactMapperTest` | facts finding → UnifiedFinding；aspFindings 合并 |
| `CsharpFindingPersistenceServiceTest` | 入站 PROVEN 降为 CANDIDATE；SQL 无 PROVEN 不落漏洞行 |
| `CsharpSastRuleConfigMigration` | 7 条种子幂等 |
| `WorkerContractConformanceTest` | Go/Java golden 仍绿；可选 `analysis-result.with-facts.json` 已存在则 C# 不改 required 字段 |
| `FeatureFlagsRegistryTest` | 新布尔键出现在 feature-flags.md |
| `AuditDialectResolverTest` | **csharp 分支写在任何 `contains("JAVA")` 之前**；`languageFromEngine("CSHARP_SAST")==csharp`；方言 `csharp-logical-v1` |
| Worker 侧 | CLI 对空 fixture 退出 0；HTTP capabilities engine 字段；TaintEngine 不再输出 PROVEN |
| 前端 | 矩阵单测：csharp 可选值不含 JAVA_DEEP / INTERNAL / CodeQL；默认不是「内置引擎」 |

`java-analysis-worker` / `go-analysis-worker` 的 `WorkerContractConformanceTest` 不得因 C# 改 fixture required 字段而红。

---

## Alternatives Considered

### A1. 以 CodeQL C# 作为 `CSHARP_SAST` 实现

- 优点：本仓已 vendored `codeql-codeql-cli-v2.25.1/csharp/`，查询覆盖 CWE-078/079/089/502 等，数据流库成熟。
- 缺点：autobuild 需要 MSBuild/NuGet；zip 制品 + Linux 只读卷经常 `build-mode none`，官方标明精度差；扫描 SLA 与 Java CodeQL 路径已饱受 `docs/codeql-failure-analysis.md` 一类问题困扰；无法原生覆盖 Classic ASP；与「语言 worker 出 facts」模式不一致。
- **结论**：否决为默认。`CODEQL` 引擎保持独立；csharp `supports()` M0 不开放。

### A2. 在 JVM 内嵌 Roslyn（IKVM / 外部 `dotnet` 每次 fork 无 HTTP）

- 优点：少一个长期进程。
- 缺点：IKVM 不现实；仅 CLI fork 可以作 **dev 形态**（本方案保留，与 PHP 相同），但生产仍要 HTTP overlay。把分析塞进 scan-orch JVM 违反分离方案。
- **结论**：CLI 作本地形态，HTTP 作容器形态；分析不进 JVM。

### A3. 纯 IL（dnlib/Infer#）不做 Roslyn

- 优点：不依赖源码，适合仅有 bin 的交付。
- 缺点：无 PDB 则无行号；ASP.NET Core 源码级 `[FromQuery]` 丢失；无法审计 `.aspx` 标记。本平台用户上传多为源码仓库。
- **结论**：HYBRID 保留 IL，默认 SOURCE 走 Roslyn。

### A4. Semgrep / Security Code Scan 包一层当 worker

- 优点：规则现成。
- 缺点：facts/callGraph/五档 verdict/Neo4j logicalId 全要适配；IL/ASPX 缺口；许可证与离线交付。
- **结论**：规则对照，不替换管线。

---

## Security & Privacy Considerations

| 威胁 | 严重度 | 缓解 |
|---|---|---|
| Worker 编译/执行用户代码 | 高 | **禁止** `dotnet build/run` 用户项目；Roslyn ParseText / Compilation 分析 only；dnlib 只读 Load |
| Zip-Slip / 路径穿越 | 高 | 制品由平台解压；worker `artifactPath` 必须落在 uploads 根下（Client 侧 `normalize.startsWith(uploadRoot)`，抄 Node 模块解析约束） |
| 反序列化扫描器自身 | 中 | 不加载用户 DLL 到默认 AssemblyLoadContext 执行；dnlib 解析元数据与 CIL，不 JIT 用户方法 |
| SSRF 打 worker | 中 | worker 仅绑定 overlay 内网；token 头预留；不上公网 |
| 源码泄漏进日志 | 中 | 日志只打相对路径/ruleCode/runId，不打源码正文 |
| 多租户图串号 | 高 | `MethodNeo4jIds.storageId(projectId, logicalId)` 已强制 |
| 把 Java 引擎跑在 C# 仓库 | 高 | LanguageSupport fail-closed；UI 不展示默认引擎给 csharp |
| Classic ASP `Execute` 误报当 PROVEN | 中 | M0 禁止 PROVEN |
| `bin/*.dll` 第三方框架噪音 | 中 | 只扫制品树内 bin；可选排除 `*.Resources.dll`；不扫 NuGet cache |

隐私：facts 含源码行表达式 `trace.expr`，存 MySQL 证据 JSON，权限模型与 PHP 相同，不新增外发。

---

## Observability

- 日志前缀 `[CSHARP_SAST]` / `[CSHARP_WORKER]`（对齐 `[PHP_SAST]`）
- `AnalysisResult.metrics.elapsedMs`；warnings 含 `PARSE_ERROR`（由 parseErrors 映射）
- `degradedReason`：`http_to_cli` / 无（fail-closed 无 compat）
- capabilities 缓存 TTL 60s（抄 PHP Client，可选 M0.5）
- 指标（M0.5）：`csharp_worker_runs_total{state}`、`csharp_worker_duration_ms`、facts 规模（symbol/call/finding counts）
- 告警：连续 FAILED / poll timeout；worker 容器 OOM（1536m）
- 健康检查：compose 可对 `:18088/worker/v1/capabilities` 做 HTTP GET（当前 Dockerfile 未加 HEALTHCHECK，M0 overlay 建议补）

---

## Rollout Plan

区分 **PR-0 原子合入** 与 **M0 列车**（PR-0…PR-4 + worker PROVEN clamp）。PR-0 单独合入后即使 `COMPOSE_OVERLAYS=csharp-deep` **也不能**跑分析（无 Client）。HTTP overlay 可用路径从 **PR-1** 开始。

1. **PR-0 合入后**：语言码与 bean 就位；无 worker → 任务失败（预期）。UI 语言选项仍可能未出（等 PR-3）。文档写明需 `dotnet` 或 overlay。
2. **M0 列车完成（PR-0–PR-4 + clamp）后灰度**：内部项目开 `COMPOSE_OVERLAYS=csharp-deep`。`http-enabled` 仅 overlay true。**门禁**：网关 read timeout ≥ 600s，否则保持 CLI / 禁止 HTTP。
3. **feature flag**：不引入第二套百分比灰度；全局布尔足够（C# 无历史基线）。
4. **回滚**：
   - 紧急：`ANALYSIS_CSHARP_WORKER_HTTPENABLED=false` 且 `enabled=false` → 新任务失败，不破坏其他语言
   - 撤默认引擎：必须同时撤 bean 或保留 bean 仅 fail
   - **禁止**回滚成 INTERNAL
5. **里程碑**

| 里程碑 | 能力 | 完成定义 |
|---|---|---|
| **M0 列车** | 路由+bean（PR-0）+ Client（PR-1，含 TaintEngine clamp）+ facts 入库（PR-2）+ UI 矩阵（PR-3）+ 方言 stub（PR-4）+ 清单/flags | sdk fixture CLI 绿；无 worker 任务 FAILED；csharp **不能选** Java/INTERNAL/CodeQL；worker 不再输出 PROVEN；unset engine ≠ INTERNAL |
| **M0 HTTP overlay** | 同上 + `http-enabled` | 网关 timeout ≥ 600s **或** 只走 CLI。overlay 不是 PR-0 的完成条件 |
| **M0.5** | HTTP 异步队列、SCAN_RESOURCE_BUSY、capabilities 缓存、HEALTHCHECK、scan-orch overlay 键 | 并发 2 不打爆；60s 网关可开 HTTP |
| **M1** | Neo4j CALLS 落图（PR-5）、GraphCandidate（PR-8）、changedFiles 收窄 | 前端调用链非空 |
| **M2** | `CSharpCompilation`+IOperation/CFG 污点；YAML 摘要；允许 PROVEN；规则 SSRF/XXE/LDAP | 评测集：参数化 SQL 为 SANITIZED；字符串拼接 SqlCommand 为 PROVEN |
| **M3** | IL 值流增强、ASPX/ASP 质量、可选 decompiler | hybrid-bin / webforms-demo / classic-asp fixture 门禁 |
| **M4** | AI 方言正文加厚、Inspect csharp 分支 | HitDefect 走 csharp fence。`language-profiles/csharp.md` **文件已在 PR-4 建 stub**，M4 只补内容 |
| **对照** | 可选 CODEQL csharp，独立 PR 改 supports | 非默认 |

---

## Risks

| 风险 | 严重度 | 缓解 |
|---|---|---|
| 现 TaintEngine 被当成商业级 IFDS | 高 | M0 禁止 PROVEN；capabilities.analysisLevel 声明 `AST_HEURISTIC`；文档与 UI 显示「候选」 |
| POST 同步跑大仓库导致网关超时 | 高 | **HTTP overlay 启动门禁：网关 ≥ 600s**；否则 CLI-only。M0.5 异步后才允许 60s 网关 |
| Linux 上 WebForms 路径大小写 | 中 | Inventory Rel 统一 `/`；CodeBehind 回退 ignore-case（SOTA 文档已写） |
| Roslyn 4.11 与 C# 13 语法 | 中 | parseErrors 进 warnings，completeness=PARTIAL |
| DLL 无 PDB 无行号 | 中 | line=0 的 finding 最高 CANDIDATE；指纹走 logicalId |
| `languageFromEngine` 未改导致 AI 围栏错误 | 中 | PR-0 同步改 AuditDialectResolver |
| 增量忽略 `.cs` 导致 IDENTICAL 误复用 | 高 | PR-0 改 ArtifactManifestService |
| compose 只改 backend 环境、scan-orch 未注键 | 中 | properties 默认 + 文档；scan-orch 仍为准备件 |
| 规则种子 language 漏写被规则页当成 Java | 中 | 前端 RULE_LANGUAGE_ORDER + 种子 language=`csharp` |
| 双写 INTERNAL 改写遗漏「内置引擎」中文 | 中 | 单测覆盖中文别名 |

---

## Open Questions

产品拍板（2026-09-18）：

1. **M0 是否允许任何 PROVEN？** **否。** 行匹配不够；worker 现状已错误输出 PROVEN，必须 clamp。演示只展示「候选」。
2. **是否对 csharp 开放可选 CODEQL？** **M0 不打开。** `supports()` 仅 CSHARP_SAST + AI_MEM；CodeQL 留独立 PR。
3. **CLI argv 形态（csproj vs dll）** 仍按 properties 节：scriptPath 为 `.csproj` 时 Client 自动 `dotnet run --project`；否则 `dotnet <dll>`。Dev overlay 走 HTTP，不依赖 CLI。无需再拍板。
4. **`.cshtml` / `.razor` 是否挤进 M0 清单指纹？** **否。** Blazor 改 razor 不触发增量重扫。
5. **NuGet 漏洞是否并入 CSHARP_SAST？** **否，走 COMPONENT_SCAN。**

已关闭：**网关超时** — HTTP overlay 要求 read timeout ≥ 600s，否则禁止 `http-enabled` 或先做 M0.5 异步。**Profile DEEP vs BALANCED** — M0 = BALANCED。**空语言自动识别 csharp** — M0 Non-Goal。

---

## References

### 本仓库

- `AICodeaudit/docs/node-sast-engine-design.md`
- `AICodeaudit/docs/csharp-sast-sota-design.md`
- `AICodeaudit/docs/csharp-facts-schema-v1.json`
- `AICodeaudit/docs/php-sast-sota-neo4j-design.md`
- `AICodeaudit/contracts/worker-v1/api.md`
- `AICodeaudit/contracts/worker-v1/schema/analysis-result.schema.json`
- `AICodeaudit/contracts/feature-flags.md`
- `AICodeaudit/codeql-codeql-cli-v2.25.1/csharp/codeql-extractor.yml`
- `AICodeaudit/codeql-codeql-cli-v2.25.1/csharp/ql/lib/semmle/code/csharp/dataflow/TaintTracking.qll`
- `AICodeaudit/codeql-codeql-cli-v2.25.1/csharp/ql/src/Security Features/CWE-089/SqlInjection.ql` 等
- `AICodeaudit/csharp-analysis-worker/`（README、Program、Pipeline、Roslyn、Taint、Il、Aspx、ClassicAsp、Specs、Dockerfile）
- `AICodeaudit/docker-compose.csharp-deep.yml`
- `AICodeaudit/扫描引擎与Server分离落地方案.md`

### 外部（本轮 HEAD/打开结果）

- Roslyn SDK：https://learn.microsoft.com/en-us/dotnet/csharp/roslyn-sdk/ （200）
- roslyn-analyzers：https://github.com/dotnet/roslyn-analyzers （200）
- Security Code Scan：https://security-code-scan.github.io/ （200）
- SonarAnalyzer.CSharp：https://github.com/SonarSource/sonar-dotnet （200）
- CodeQL for C# 文档：https://codeql.github.com/docs/codeql-language-guides/codeql-for-csharp/ （200）
- Puma Scan：https://pumascan.com/ （301 → pumasecurity.io）
- Semgrep languages：https://semgrep.dev/docs/supported-languages （301 → docs.semgrep.dev）
- ILSpy：https://github.com/icsharpcode/ILSpy （200）
- dnlib：https://github.com/0xd4d/dnlib （200）
- CWE-502：https://cwe.mitre.org/data/definitions/502.html （200）
- OWASP .NET Cheat Sheet：https://owasp.org/www-project-dotnet-security-cheat-sheet/ （308）
- FreeBuf 首页：https://www.freebuf.com/ （200；**具体文章 URL 未打开**）
- 先知：https://xz.aliyun.com/ （302 `/news`；**具体文章未打开**）
- 安全客：https://www.anquanke.com/ （200；**具体文章未打开**）

### 学术（标题引用；PDF 本轮未获取则标明）

- Reps, Horwitz, Sagiv. *Precise Interprocedural Dataflow Analysis via Graph Reachability*. POPL 1995.（arXiv 标题检索 0 条）
- Sridharan et al. *F4F: A Framework for Frameworks*. OOPSLA 2011.（ACM DL 403，**unreachable**）
- SharpChecker（ISP RAS ~2017）。（arXiv 检索 0 条，**unreachable as PDF**）
- Microsoft Infer# / CIL 分析 IR：工程对照，非默认引擎

---

## PR Plan

每条可独立评审合入；**PR-0 不可拆成「只改 LanguageSupport」**。

**列车**：

- **M0 列车**（可演示扫描）：PR-0 → PR-1（含 worker clamp）→ PR-2 →（PR-3、PR-4 可与 PR-1 并行，但 UI 矩阵必须原子）。overlay HTTP 在 PR-1 之后才可用。
- **M1 列车**：PR-5、PR-8。
- PR-6 现仅 HEALTHCHECK / ruleCodes 补全（clamp 已前移到 PR-1）。
- PR-7 = M2，不阻塞 M0。

### PR-0 — 注册 CSHARP_SAST 路由与 fail-closed 引擎 bean

- **Title**：`feat(sast): register CSHARP_SAST engine routing (fail-closed)`
- **Files**：`AnalysisEngineCodes.java`；`LanguageCodes.java`；`AnalysisEngineLanguageSupport.java`；新建 `CsharpStaticAnalysisEngine.java`（无 worker 即 fail；**不**注入图服务）；`ScanPipelineService.resolveSkipCallGraph`；`CsharpWorkerProperties.java`（补 token/fallback）；`backend-scan-orch-app/.../application.properties`（`${ENV:default}`）**与** 单体 `backend/.../application.properties`（字面量，对齐该文件 Node 块）；`contracts/feature-flags.md`；`FeatureFlagsRegistryTest.java`；`ArtifactManifestService.java`；`ScanScopeVersionService.java`（独立 `csharp-sast-contract-1`，**不要抄 PHP 缺特判**）；对应单测。**不改** `docker-compose.scan-orch.yml`
- **Depends on**：无
- **Description**：注册 Spring bean 后再把 `defaultEngineForLanguage(csharp)` 设为 CSHARP_SAST。`supports` 仅 CSHARP_SAST+AI_MEM。csharp + `isInternalFast`（INTERNAL / INTERNAL_FAST / 「内置引擎」）改写 CSHARP_SAST。flags 一次登记。出厂 fallback=false。无 worker 任务失败。单测：**unset engine** 不是 INTERNAL；拒绝 JAVA_DEEP 作为最终引擎；registry.resolve 不抛；manifest 含 `.cs`；modelVersion `csharp-sast-contract-1`。本 PR **不能**单独宣称 M0 完成。回滚：还原 LanguageSupport csharp 分支且同步撤默认。

### PR-1 — Worker Client + PROVEN clamp（PR-2 硬依赖）

- **Title**：`feat(sast): CsharpAnalysisWorkerClient and cap taint verdict at CANDIDATE`
- **Files**：新建 `CsharpAnalysisWorkerClient.java`（复用 `WorkerCapabilitiesResponse`，不 fork v1 DTO）；`CsharpStaticAnalysisEngine` 接 Client；`sanitizeRunId`；HTTP poll；CLI argv（dll vs csproj）；**`csharp-analysis-worker/Taint/TaintEngine.cs` clamp PROVEN→CANDIDATE**；单测（Mock RestTemplate / Process；worker 侧不再输出 PROVEN）
- **Depends on**：PR-0
- **Description**：对齐 `NodeAnalysisWorkerClient` 的传输层。远程优先，失败回 CLI 并标 `http_to_cli`。不落库、不写 Neo4j。**必须**先合入 worker verdict cap，PR-2 才能安全抄 SQL 闸门。HTTP overlay 从此 PR 起才是可调用路径。

### PR-2 — facts 映射、规则种子、finding 落库（无图）

- **Title**：`feat(sast): import csharp-facts-v1 into UnifiedFinding`
- **Files**：`analysis/csharp/CsharpFactMapper.java`；`CsharpFindingPersistenceService.java`；`CsharpSastRuleConfigMigration.java`；`CsharpProjectDetector.java`（可选同 PR）；引擎 `submit`：**只 persist findings**，`setCallGraph(emptyMap())`；单测闸门（含入站 PROVEN→CANDIDATE）
- **Depends on**：PR-1（含 clamp）
- **Description**：合并 findings+aspFindings；M2 前 persist 把 PROVEN 当 CANDIDATE；SQL 因此不落漏洞行；种子 7 条 rule_name 与 YAML 一致。**禁止**注入 `CsharpCallGraphPersistenceService` / `CsharpGraphCandidateService`。

### PR-3 — 前端语言/引擎矩阵与规则中心

- **Title**：`feat(ui): add C# language and CSHARP_SAST engine selector`
- **Files**：`frontend/src/utils/analysisEngine.ts`；`ProjectConfig.tsx`；`Projects.tsx`；`SystemManagement.tsx`；`sastRules/constants.ts`；`types/sastRule.ts`；`ProjectVulnerabilityList.tsx`；矩阵单测
- **Depends on**：PR-0（码已稳定）
- **Description**：C# 选项只出 C# 内置引擎 + AI 技能引擎。**同一 PR** 改语言选项与 `analysisEngine.ts`（禁止先加语言、矩阵仍 fallback INTERNAL）。csharp 矩阵不含 JAVA_DEEP / INTERNAL / CodeQL。规则语言 csharp 不被当成 Java。

### PR-4 — AI 方言 csharp-logical-v1 + profiles stub

- **Title**：`feat(ai-audit): csharp-logical-v1 dialect for CSHARP_SAST`
- **Files**：`AuditDialect.java`；`AuditDialectResolver.java`（**csharp 分支必须写在任何 `contains("JAVA")` 之前**）；`AuditDialectResolverTest.java`；**新建 stub** `language-profiles/csharp.md`（消除索引 404；正文加厚留 M4）
- **Depends on**：PR-0
- **Description**：`languageFromEngine("CSHARP_SAST")=csharp`；fence=`csharp`；prefix=`csharp:`。不把 CSHARP 误判为 JAVA。

### PR-5 — Neo4j CALLS 落图（M1）

- **Title**：`feat(sast): persist C# call graph to Neo4j Method/CALLS`
- **Files**：新建 `CsharpCallGraphPersistenceService.java`；引擎 persist；单测 node/edge 映射；`graphBuildId` 回滚
- **Depends on**：PR-2
- **Description**：此时才抄 `NodeCallGraphPersistenceService`。`language=csharp`。扇出帽 20 可随后加。M0 列车不含本 PR。

### PR-6 — Worker：ruleCodes 过滤 + HTTP 健康检查（M0 非阻塞）

- **Title**：`feat(csharp-worker): honor ruleCodes and HTTP HEALTHCHECK`
- **Files**：`csharp-analysis-worker/Host/WorkerEndpoints.cs`；规格过滤；`Dockerfile`/`docker-compose.csharp-deep.yml` HEALTHCHECK；可选 `changedFiles`
- **Depends on**：PR-1
- **Description**：PROVEN clamp 已在 PR-1。本 PR 补 ruleCodes 与健康检查。POST 仍可同步。orch persist 在 worker 未过滤时仍丢弃未启用 ruleCode。

### PR-7 — M2 污点（独立，不阻塞 M0）

- **Title**：`feat(csharp-worker): IOperation/CFG taint with proven verdicts`
- **Files**：worker Roslyn Compilation、Taint 重写、评测 fixtures、bump `csharp-sast-contract-1` → `csharp-sast-contract-2`；persist 去掉「PROVEN→CANDIDATE」降级
- **Depends on**：PR-6、PR-2
- **Description**：允许 PROVEN；过程间 summary；深度帽 8。

### PR-8 — 增量图 + GraphCandidate（M1）

- **Title**：`feat(sast): C# incremental call graph and sink candidates`
- **Files**：新建 `CsharpGraphCandidateService`（**永不升 maxCallDepth**）；worker `affectedFiles`；`persistIncremental`
- **Depends on**：PR-5、PR-6
- **Description**：抄 PHP M-G4 的最小集。M0 不创建此类。

以上 PR 均不修改 `ScanPipelineWorker.executeAnalysisEngine` 签名，不改 worker 端口，不把 csharp 指到 INTERNAL。
