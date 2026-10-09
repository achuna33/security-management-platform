# 开发设计方案：Agent 扫描能力通用性整改——真实项目漏报/误报根因治理

| 项 | 内容 |
|----|------|
| 议题 | 从 buildadmin（项目 63）ZCode 对比扫描暴露的 75% 误报率与 24 条漏报出发，治理 Agent 的六个结构性底层问题 |
| 状态 | **v1 提案，待评审**（未走专家会议室；证据来自 2026-10-09 真实项目对比实证，见 `outputs/ZCode与Agent扫描对比-buildadmin-项目63.md`） |
| 实证基线 | 任务 303：PHP_SAST 单引擎 4.3s，14 candidates → 12 落库（1 critical + 11 high）；ZCode 核验 9/12 为误报或虚高，另发现 7 高 / 8 中 / 9 低共 24 条漏报 |
| 红线 | ① 不牺牲既有合成基准指标（`eval/php-sast` 已达标口径不回退） ② 兼容现有任务/台账模型，不做破坏性迁移 ③ 每个里程碑独立可验收、可独立合入 |

---

> **实施记录（2026-10-09，TODO-095~101 全部完成，详见 TODO.md 台账）**
> - **M1**：`sqlFirstArg/sqlSecondArg` argFilter、preg_match 白名单守卫（分支/守卫子句两形态）、realpath 包含守卫、SANITIZED 证据可见化、RulePack `sanitizers` 段——php worker 新增 SanitizerSemanticsTest（7 用例）。
> - **M2**：`New_` 接收者解析、ThinkPHP 斜杠路由 + `think\facade\Route`、入口 authContext（unauthenticated/low_privilege/privileged/authenticated）随 entryReach 透出、orchestrator `applyAuthContextAdjustment` 升降档——ReachabilitySemanticsTest（3 用例）。
> - **M3**：`ArtifactLanguageDetectionService` + `maybeFanOutPolyglotTasks`（显式引擎不 fan-out、`polyglot-fanout` 不级联、幂等按 engine）+ `languageForEngine` 引擎语言域 + node worker 子目录 manifest 识别 + node zip 解压改**中央目录驱动**（流式 zip 修复）+ SCA 默认开启。
> - **M4**：`HygieneRuleScanService` 5 规则全引擎执行；开关登记 feature-flags.md §4b。
> - **M5**：`ProjectGlobalContextService`（project_scan_context 表）+ backend `appendProjectGlobalContextSection`（FULL_ONCE/SEGMENTED 双挂载）。
> - **M6**：eval 5 个 realworld-buildadmin 样本 + schema `source` 字段 + eval-runner bySource 双口径 + AnalysisMetrics 三值化（attempts/evidenceRows/vulnRows）+ v1/v2 契约 fixtures 同步。
> - **验证**：php worker 222 tests 全绿；eval PASS（synthetic 210：100%/0% 零回归；realworld 5：100%/0%）；Java 改动面全绿（既有环境性失败经空工作树基线确认与本次无关）；**buildadmin 端到端重扫**（任务 312 PHP + 313 NODE fan-out 成功）——误报消解 6/9、`Terminal.exec` critical 复活、4 条卫生规则、前端 6 条 NODE findings、verdictSanitized=5（此前恒 0）、三值 12/12/7、project_scan_context 落库。
> - **偏差**：① M2.5 未做——「PROVEN 钉死 1.0」是 php/go-deep/Java 三端校准契约（测试断言精确 1.0），单独折扣需三端同步重校准，单列下批；② SCA「manifest 在但开关关」提示性 finding 未做（默认已开，提示属 Could 级）；③ node worker 应补跳过前端构建产物目录（public/install/assets 误入 6 条 findings 的来源）；④ 部署为 jar/源码热更，容器重建前需重新热更。

> **实施记录补二（2026-10-09 第二轮，三项验收门禁补齐）**
> - **误报消解 8/9 ≥8（Must 达标）**：第二轮补三处净化语义——M1.2d 两参（松散）`in_array` 白名单守卫（仅认全非数字字符串字面量数组，PHP8 字符串松散比较等价严格；15380 消解）、M1.2e HTTP 客户端 `request($method,$uri,$options)` 只查 URL 实参位 `httpClientUrl`（options.query 携污不是 SSRF；15372 消解）、M1.2c 点号归一净化放宽 replace 侧接受 `DIRECTORY_SEPARATOR` 常量、M1.2f 净化回调 HOF（`array_map('escapeshellarg', $args)` 应用同款档位清除）。任务 317 实测：9 误报集中 8 条消解，真阳性 2 条保留、Terminal::exec 可达性复活。
> - **依赖发现 ≥2（大幅超额）**：项目 63 开启 SCA 重扫——23 个组件（18 npm 来自 web/ 子目录 manifest，M3 fan-out 与 SCA 联动）+ **67 条依赖漏洞**（axios 族含对比报告 N14 的 NO_PROXY 旁路与原型污染系；OSV 在线源）。
> - **零漂移（指纹级 A/B）**：Java（项目 65）新旧 jar 双跑 5 条指纹全等；Go（新建项目 66 go_vuln 靶场）双跑 32 条指纹全等；CSharp worker 源码零改动（git diff 空）+ 共享编排路径已被 Java/Go A/B 覆盖 + 契约测试绿。A/B 有效性以新 metrics 字段仅存于新 jar 任务为证。
> - **残留与偏差追加**：15378（Helper.writeFile）与 15381（getOutputFromProc critical 虚高）——根因均为「跨方法数组返回粗粒度聚合」，单列二期专项「数组返回槽位精度」（per-slot return summary）。eval 终态：synthetic 210 + realworld 5 双口径 P0 100%/FP 0%，php worker 225 tests 全绿。

## 一、实证摘要（为什么是通用问题，不是个案 bug）

buildadmin 是"PHP 后端 + `web/` 子目录 Vue 前端 + 双 manifest + 安装器"的典型现代 polyglot 项目。它触发的不是某条规则写错，而是六类结构性缺陷，每类都能在其他真实项目上复现：

| # | 现象（buildadmin 实测） | 通用命题 |
|---|---|---|
| 现象 A | 133 个 Vue 文件零扫描；node worker 容器 healthy 但未参与；SCA 引擎完整存在但开关默认关 | 能力存在 ≠ 能力被调度 |
| 现象 B | 6 条 SQL 注入误报全部源于 `query($sql, $bind)` 的**绑定参数数组**被当污点；`preg_match` 白名单、`realpath` 包含检查、`in_array` 白名单未消解污点 | 误报根因是**安全语义缺失**，不是规则太宽 |
| 现象 C | 唯一 critical 是误报；真正超管可触发的 `Terminal::exec()` 被判 NOT_REACHABLE 丢弃（`(new X())->m()` 解析失败）；置信度 1.0/0.4 完全由 verdict 档位决定 | 严重性 ≠ 污点贯通性；**入口的权限语境从未进入判定** |
| 现象 D | 弱随机 token、`verify=false`、硬编码 key、cookie flags、install.lock 状态——0 条被报 | 判定只看代码内数据流，看不到**配置/密码学/运行时状态** |
| 现象 E | 合成评测集 210 样例误报率 0%，真实项目 75% | **评测集与规则集同源**，质量度量没有真实世界锚点 |
| 现象 F | metrics 记 14、evidence 落 13、台账 12，三处口径不一致；NOT_REACHABLE 证据行不进 AI 复核候选，不可达误判无人纠正 | 计量语义混乱 + **反馈断链** |

---

## 二、底层问题与代码锚点

### BP-1 调度以「用户声明的单一主语言」为输入，制品事实不参与

- 语言 = 项目配置单选框（`frontend/src/pages/ProjectConfig.tsx:214-221`），CI/制品上传链路无语言检测（`scan/ScanArtifactIngestService.java` 无 detect 逻辑）。
- 引擎映射是硬闸门：`analysis/AnalysisEngineLanguageSupport.java:55-80`——每语言只允许一个专属引擎，PHP 请求 NODE_SAST 直接抛错。
- 任务模型单引擎：`model/AuditTask.java:65-66`（engine 单列）；`ScanPipelineWorker.java:341-350` 只 resolve/执行一个引擎；幂等键 `ScanPipelineService.java:459-474` 按 `projectId:revision:engine` 构造（**这点对 fan-out 友好**）。
- 后果链：polyglot 项目非主语言部分 100% 漏报；SCA（`ScanPipelineWorker.java:402-418`）与 ∪ 图候选（`PhpStaticAnalysisEngine.java:92-99`，`graph-candidates-enabled` 默认 false）两处"已建成的能力"均默认不参与。
- 附带缺陷：node worker 框架识别只读**制品根目录** `package.json`（`node-analysis-worker/src/pipeline.js:305-321`），monorepo 前端子目录（buildadmin 的 `web/`）即使被调度也识别为 NONE。

### BP-2 污点引擎只有「污点传播」模型，没有「安全语义」模型

全部在 `php-analysis-worker/src/Taint/`：

- **参数化绑定未建模**：`TaintRules.php:95` 的 `->query` sink 无 argFilter（缺省=任一参数污点即命中）；`TaintEngine.php:2473-2476` 逐实检查污点，`Db::query($sql, [$id])` 的 bind 数组整组被污（`evalExpr L1475-1494` 并污点）。→ 本次 6 条 SQL 误报的直接根因。
- **守卫式净化缺失**：`in_array` 白名单已有（`applyWhitelistGuards` L1345-1369，直接判净）；`preg_match` 仅在 `SAFE_TRANSFORMS`（L65-68）按"函数调用即判净"处理——**没有捕获分支语义**（`if (preg_match("/^\/[a-z0-9]+$/'", $x))` 后 `$x` 已净）；`realpath`+前缀包含完全未建模（只出现在修复建议文案 L56）。
- **verdictSanitized 恒 0 的三重机制**：① SSRF/XXE 等 `generic` 档无任何 sanitizer 覆盖（`sinkKind()` L3338-3354）；② 白名单/SAFE_TRANSFORMS"静默判净"，不产 SANITIZED 证据行；③ `dedup()` L3517-3536 按 `ruleCode|file|line` 同行取档位最高者，PROVEN 挤掉 SANITIZED。→ 净化生效的证据在产品里不可见，AI 复核也拿不到"此处有净化"的信号。

### BP-3 可达性判定与真实入口脱节；置信度=档位而非风险

- **动态接收者解析缺口**：`AstFactExtractor.php:524-560` `receiverTypeHint` 与 `TaintEngine.php:3176-3194` `typeOfReceiver` 均无 `New_` 分支 → `(new Terminal())->exec()` 解析为空 → `applyReachability` L547-549 判 NOT_REACHABLE → 真入口可达的 sink 被 evidence-only 丢弃。调用解析率 1672/5293（32%）。
- **框架路由入口解析不完整**：ThinkPHP `Route::get('/x','index/controller/action')` 的 action 是 `/` 分隔，`routeEntryMetadata` L753-757 按 `@` 切分失败 → 路由 facts 不产入口，全靠控制器目录约定兜底（该兜底本例碰巧有效）。
- **置信度与定级无权限语境**：`ConfidenceScale.php:13-17` PROVEN 钉 1.0（`scoreWithHops` L2691-2728 无链长折扣）；入口是"未认证安装器"还是"超管专用工具"不影响 severity。buildadmin：install 类注入=未认证窗口期（真高危）与 CRUD 生成器=超管工具（低危）在台账里同为 high。

### BP-4 无第二检测面（配置/密码学/传输卫生）与全局状态视野

- 24 条漏报中 11 条（弱随机、verify=false、硬编码 key、cookie flags、debug、IDOR、noNeedPermission 越界面等）**不存在污点流**，任何 sink 规则都不会报。
- AI 复核上下文全是缺陷局部（`CallChainAuditContext.java:19-68`：链+码+图邻域），grep 全目录无 composer/lock/部署/全局上下文概念——"该文件仅安装未锁时可访问"这类一票定级的事实进不了复核。

### BP-5 评测集与规则集同源

- `eval/php-sast/README.md` 自述："合成基准的类别与引擎规则集对齐——100% 表征已建模形态上的泛化，不等同真实项目召回率"。safe 对照样本只会使用引擎已知的安全写法 → 真实世界安全写法（参数绑定、守卫白名单、包含检查）不在口径内 → 误报率恒 0 的假象。README 已预留真实样本扩展位（"后续真实样本可直接按标注规范放入 datasets/"）。

### BP-6 落库计量三口径 + 复核反馈断链

- `persistedFindingCount` = 证据落库**尝试数**（`PhpStaticAnalysisEngine.java:318-319`）；evidence 实际行数被"同 run 同 findingKey 后写覆盖"压缩（`FindingEvidencePersistenceService.java:69-72`，14→13）；台账再经 verdict 闸门（`php/PhpFindingPersistenceService.java:75-87`，SANITIZED/NOT_REACHABLE 不落漏洞行）+ `sastFingerprintV3` 合并（`FindingMergeService.java:401-440`）到 12。指标名与含义错位。
- evidence-only finding 不产生 vulnerabilities 行 → 不进 AI 复核候选（复核 target 全来自漏洞 DTO）→ **BP-3 的不可达误判没有任何自动通道能被纠正**。

---

## 三、方案总览

分五层治理，六个里程碑（M1–M6）。依赖关系：M6 先行（为其余提供验收标尺）→ M1/M2（引擎语义，治误报+丢真）→ M3/M4（覆盖面扩展，治漏报）→ M5（复核与定级上下文）。

```
┌ 度量层   M6 真实项目评测口径（buildadmin 36 条标注为第一个 golden case）
├ 复核层   M5 projectGlobalContext 注入 AI 复核 + NOT_REACHABLE 复核通道 + AI 建议定级回写
├ 调度层   M3 制品事实驱动的引擎 fan-out（多语言 + SCA 默认策略 + 子目录 manifest 识别）
├ 引擎语义层 M2 入口权限语境 + 路由/动态调用解析修复 + 置信度链长折扣
│           M1 安全语义知识库（argFilter/守卫净化/realpath 包含 + SANITIZED 证据可见化）
└ 检测面   M4 卫生规则组（配置/密码学/传输，挂 ArtifactSimpleDetector 骨架，跨语言）
```

---

## 四、分里程碑设计

### M1 安全语义知识库（php-analysis-worker，治 6 条 SQL 误报类）

**目标**：把"安全写法"从隐式启发升级为显式知识库；净化生效产出可见证据。

1. **argFilter 扩展**：新增 `sqlFirstArg` 过滤器（只查第 0 参，bind 数组豁免），挂到 `->query`、`db::query`、`pdo::query` 等 SQL sink（复用 `TaintEngine.php:2438-2471` 现有 pregE/curloptUrl/fgcScheme 三过滤器模式）。
2. **守卫式净化知识库**：`TaintEngine` 新增 `GuardSanitizerKnowledge`（数组表 + RulePack overlay）：
   - `preg_match` 捕获成功分支（`if (preg_match($re, $x))` 分支作用域内 `$x` 净化，`$re` 为 `^…$` 锚定白名单时全档净化）；
   - `realpath($x)` + 后续 `str_starts_with($y, $root)` 包含检查 → `$y` 路径档净化（数据流反向标注）；
   - 已有 `in_array` 严格白名单保持。
3. **SANITIZED 可见化**：守卫/SAFE_TRANSFORMS 判净时产出 SANITIZED 证据行（而非静默）；`dedup()` 改为"同行多实参"时保留最高档 finding + 附净化实参清单（不动 dedup 键，避免指纹漂移导致台账回归）。
4. **RulePack JSON 契约扩展**：`src/Rule/RulePack.php` 增加 `sanitizers` 段（fail-closed 校验，同 sinks overlay 模式），支持客户侧框架私有净化函数。

**验收**：buildadmin 重扫——#3/#8/#11/#12（4 条参数化绑定误报）不再 PROVEN；#4（preg_match 白名单）、#2（realpath 包含）判 SANITIZED 且证据可见；`verdictSanitized > 0`；`eval/php-sast` 合成口径不回退（P0 召回 ≥85%、HIGH 误报 ≤20%）。

### M2 入口权限语境与可达性修复（worker + orchestrator，治丢真与定级虚高）

1. **动态接收者**：`receiverTypeHint`/`typeOfReceiver` 补 `New_` 分支（new 表达式类名即 receiver 类型）。
2. **ThinkPHP 路由入口**：`routeEntryMetadata` 兼容 `/` 分隔 action（`a/b/c` → `controller@action` 映射），路由 facts 恢复产入口。
3. **入口权限语境（authContext）**：入口元数据增加三值 `UNAUTHENTICATED | AUTHENTICATED | PRIVILEGED`：
   - 提取：类/方法注解属性（ThinkPHP `noNeedLogin`/`noNeedPermission`、Laravel `middleware` 惯例）+ 安装器/命令行入口特判；
   - 消费：orchestrator 定级调整——UNAUTHENTICATED 入口的注入类 finding severity 提一档，PRIVILEGED（超管专用工具链）降一档并标注"管理员后置条件"；`applyRuleGating`（`PhpStaticAnalysisEngine.java:414-458`）旁新增 `applyAuthContextAdjustment`。
4. **NOT_REACHABLE 纠错通道**：evidence-only 的 NOT_REACHABLE finding 以低优先级进 AI 复核（新增批量通道，仅审"不可达判定是否成立"），复核推翻则回填可达性。
5. **置信度链长折扣**：`scoreWithHops` 对 PROVEN 按 originHops 加 0.02/跳折扣（下限 0.8），1.0 仅留给源点即汇点的单帧链。

**验收**：`(new Terminal())->exec()` 被解析为可达（入口=admin Ajax，PRIVILEGED）；buildadmin #10 由 critical 降为 low/medium 并带"超管前置条件"标注；#5（install SQLi）被标 UNAUTHENTICATED 窗口期、保持 high。

### M3 制品事实驱动的多引擎调度（orchestrator，治覆盖面）

**核心决策：采用「编排层 fan-out」而非扩展 AuditTask.engine 为数组。** 理由：幂等键已按 engine 构造（`ScanPipelineService.java:459-474`），`analysis_runs` 天然按 engine 记录，台账按指纹聚合不感知任务数；fan-out 对现有模型零迁移。

1. **ArtifactLanguageDetector**（新组件，scan-orch）：解包后扫描制品文件树，输出语言集合+证据（文件数分布、manifest 位置）。复用 `PhpProjectDetector` 的判定思路泛化到 5 语言；**递归发现子目录 manifest**（`web/package.json`、`packages/*/package.json`）。
2. **引擎计划（EnginePlan）**：扫描提交时依据检测结果生成计划——主语言引擎（用户声明语言优先，检测结果纠正提示）+ 次语言引擎（检测到的其他语言）+ COMPONENT_SCAN（检测到任一 manifest 即纳入）+ 可选 AI_MEM。引入 `scan_submission` 聚合概念（一个提交 N 个引擎任务），前端扫描页按提交聚合展示。
3. **默认策略**：`ScanConfigTemplate.scanComponentVulnerabilities` 默认改 FALSE→TRUE（`ScanConfigTemplate.java:56`），存量项目不动（显式 opt-out 可关）；检测到 manifest 但开关关闭时，任务结果里出一条"依赖扫描未启用"提示性 finding。
4. **node worker 子目录支持**：`pipeline.js detectFramework` 改为全树搜索 package.json（深度上限 3，跳过 node_modules/dist），以最深/最近前端的目录为前端根。
5. **∪ 图候选开关**：`graph-candidates-enabled` 评估随 M3 打开（先在 buildadmin 试运行两周观察 Neo4j 写入量）。

**验收**：buildadmin 重扫自动派生 PHP_SAST + NODE_SAST + COMPONENT_SCAN 三任务；SCA 报出 composer/package 声明依赖与"无 lockfile"提示；`project_components` 非空。

### M4 卫生规则组（第二检测面，治 11 条非污点漏报）

**落点：扩展 `ArtifactSimpleDetectorScanService` 检测器骨架**（管线已有挂点 `ScanPipelineWorker.java:353-379`，按文件粒度、语言无关），新增 `hygiene` 规则族（文本/AST 正则级，不进 StaticAnalysisEngineRegistry，不新增引擎码）：

| ruleCode | 检测 | buildadmin 对应 |
|---|---|---|
| php-weak-random-in-auth | `mt_rand\|uniqid\|rand(` 出现在 token/secret 生成语境（函数名/变量名含 token/key/secret/salt） | N2 弱随机 |
| tls-verify-disabled | Guzzle `'verify' => false`、curl `CURLOPT_SSL_VERIFYPEER => false`、Node `rejectUnauthorized: false` | N5 verify=false |
| hardcoded-default-key | 已知开源默认密钥字典（按仓库指纹）+ 高熵常量在 key/secret 命名字段 | N10 硬编码 key |
| cookie-security-flags-off | cookie 配置 httponly/secure/samesite 显式 false | N11 |
| debug-enabled-in-release | `.env*`/config 中 `APP_DEBUG.*true` 且同文件无环境守卫 | N15 部分 |
| upload/IDOR 类 | **不做**（需数据流，超出文本检测面；留给引擎语义层二期） | — |

规则产出走统一 finding 管线（带 file:line 证据、ruleCode、severity=medium 起步），与 SAST finding 同台合并进台账。

**验收**：buildadmin 重扫 ≥4 条卫生发现（N2/N5/N10/N11）；对 Java/Go 靶场（`go_vuln_scan_target`、Vul）零误增。

### M5 复核全局上下文与定级回写（backend AI 层）

1. **projectGlobalContext**（新表或 project_configs 扩展）：扫描时采集事实快照——install.lock 类锁文件存在性+内容、debug 开关、.env 存在性、manifest/lock 完整性、docroot 惯例信号。写入点：ScanPipelineWorker 收尾阶段（与 componentScanResult 并列）。
2. **注入复核**：`HitDefectAuditOrchestrator` prompt 管线新增 `appendProjectGlobalContextSection(prompt, projectId)`（与 `appendChainContractSection` 等并列，L828-833 / L1052-1054 两处挂载）；同时渲染进 `AuditPromptBuilder.appendEvidenceContext` 的静态事实段（复核护栏 `reviewGuardReason` 可感知其缺失）。
3. **AI 建议定级回写（有限）**：`ParsedAiAnswer` 增加 `suggestedSeverity`（可选字段，仅允许降级或维持，不允许升级——升级仍走人工），复核结论"仅安装窗口期可达"类语义落 `remark`，台账 severity 联动降级需人工确认（保持 first-seen-wins 的保守性）。
4. **待人工比例收敛目标**：buildadmin 复扫后"需要人工复核"占比 ≤25%（本次 4/12=33%，叠加 M1 净化证据可见化后预期 ≤2 条）。

### M6 真实项目评测口径（eval 扩展，先行的标尺）

1. **golden case 落库**：buildadmin 36 条 ZCode 核验结论（12 条 SAST 判定 + 24 条漏报标注）转成 `eval/php-sast/datasets/realworld/buildadmin-*` 标注样本（`countsTowardMetrics: true`，新增 `source: realworld` 字段区分口径）。
2. **双口径报表**：eval-runner 输出 `synthetic*` 与 `realworld*` 两套指标（realRecall / realHighFPR）；M1–M5 每个里程碑以 realworld 口径出前后对比。
3. **计量口径修正**：metrics 三值化——`evidencePersistAttempts`（原 persistedFindingCount 改名）/ `evidenceRows` / `ledgerRows`，`ResultSummaryJson` 透出（`copyIfPresent` 已支持缺省兼容）。
4. **真实样本扩充机制**：每次人工复核终态（确认/误报）自动回写 eval 标注建议（草稿态，人工审核后转正），让复核工作反哺评测集。

---

## 五、MoSCoW 与不做清单

| 优先级 | 项 |
|---|---|
| Must | M1（argFilter+守卫净化）、M2.1/2.2（New_ 与路由解析）、M3.1/3.2（检测+fan-out）、M6.1/6.3（golden case+计量改名） |
| Should | M2.3（authContext 定级）、M3.3（SCA 默认开）、M4（卫生规则组）、M5.1/5.2（全局上下文） |
| Could | M2.4（NOT_REACHABLE 复核通道）、M2.5（置信度折扣）、M5.3（定级回写）、M6.4（复核回哺） |
| Won't（本期） | IDOR/越权数据流检测（需归属语义建模，二期）、前端 Vue 专属规则（v-html/srcdoc，依赖 M3 落地后单列）、SBOM 格式扩展、跨语言联合污点（PHP→JS 边界） |

**不做清单理由**：前端规则依赖 M3 的调度改造先跑通（否则规则写了也无入口）；IDOR 需要模型层归属推断，独立成期；跨语言联合污点投入远大于本期收益。

## 六、排期建议与依赖

```
M6.1/6.3（标尺先行，~2d）
   └→ M1（~5d）─┐
       M2.1/2.2（~3d，可与 M1 并行）
       M2.3/2.4/2.5（~4d，依赖 M2.1）
   └→ M3.1/3.2/3.4（~6d）
       M3.3/3.5（~2d）
       M4（~4d，依赖 M3 挂点验证）
       M5（~4d，依赖 M6 事实采集 + M1 净化证据）
验收：buildadmin 全量重扫（~1d，双口径对比报告）
```

## 七、建议 TODO 拆分（进入 TODO.md 台账，编号顺延）

- TODO-095 M1 安全语义知识库（argFilter sqlFirstArg / 守卫净化 / SANITIZED 可见化 / RulePack sanitizers 段）
- TODO-096 M2 入口可达性修复（New_ 接收者 + ThinkPHP 路由 action 兼容）
- TODO-097 M2 入口权限语境 authContext 与定级调整 + NOT_REACHABLE 复核通道
- TODO-098 M3 制品事实检测与引擎 fan-out（EnginePlan / scan_submission / 子目录 manifest）
- TODO-099 M4 卫生规则组（hygiene 检测器族）+ SCA 默认开启策略
- TODO-100 M5 projectGlobalContext 采集与复核注入 + 定级建议回写
- TODO-101 M6 buildadmin golden case 标注入库 + 双口径 eval 报表 + metrics 三值化

## 八、总验收（buildadmin 作为回归基线）

1. 误报：12 条中 9 条误报/虚高被消解（≥8 条为 Must）；2 条真阳性保留且 #5 带 UNAUTHENTICATED 窗口语境。
2. 漏报：M3+M4 后 24 条漏报中 ≥8 条被自动报出（前端 3 + 依赖 2 + 卫生 4，其余属 Won't 项不计）。
3. 度量：`verdictSanitized > 0`；三值计量一致；realworld 口径进入 eval 报表。
4. 回归：`eval/php-sast` 合成口径零回退；go/java/csharp 靶场扫描结果零漂移（指纹级对比）。
