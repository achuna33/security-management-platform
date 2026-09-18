# PHP 扫描引擎上下文调用链（开发方案）

| 字段 | 内容 |
|---|---|
| 文档标题 | PHP 扫描引擎上下文调用链（开发方案） |
| 作者 | TBD |
| 日期 | 2026-09-16 |
| 状态 | Draft |
| 适用系统 | AICodeaudit PHP_SAST、缺陷审计页、AI 审计帧提取 |
| 触发现场 | 项目 60（存款保险报送系统，制品 pikachu zip）；任务 #229（2026-09-16） |
| 上位文档 | `AICodeaudit/docs/php-commercial-grade-sast-execution-guide.md`（§10.1 红线）；`AICodeaudit/docs/php-facts-schema-v1.json`；`AICodeaudit/docs/php-sast-callchain-residual-closure-plan.md` |

---

## Overview

缺陷审计页「缺陷细节分析」消费 `callGraph.relationship`（多路径时再读 `mapperCallerGraph.chains`）。**空链文案有两支，不可混用：**

| 落库 | `parseSelectedCallGraph()` | 缺陷细节分析文案 |
|---|---|---|
| `callGraph` null / `""`（正则降级） | 进不去解析 | **暂无调用链数据** |
| 非空 JSON 但无 `relationship`（今日 Worker envelope 仅有 `workerGraph`/`entryReach`） | 返回 null | **调用链数据解析失败** |

项目 60 全量扫描后 16 条 SAST 进台账、主缺陷页「暂无调用链数据」，走的是 **第一支**（regex 空 `callGraph`）。另有一条独立断链：即便 Worker 跑通，主缺陷页仍可能走到 **第二支**。

1. **Worker 未真正跑通（项目 60 / 任务 #229）**：出厂 `analysis.php.worker.enabled=true`、`analysis.php.worker.http-enabled=false`，主路径是 **CLI**。`PhpStaticAnalysisEngine.resolveArtifactPath` 把 uploads 下的 `.zip` 原样交给 Worker；`CliApplication` 在进 `AnalysisPipeline` 之前用 `is_dir` 拒绝文件，`exitCode=2` 后走正则降级。降级红线明确 **不合成调用图**，落库 `callGraph` 为空 → 「暂无调用链数据」。
2. **即便 Worker 跑通，主链仍可能缺失**：`TaintEngine` 已为 PROVEN 生成最多 8 条 `entryReach`。`toFindingCallGraphJson` 把它塞进 envelope，但 `relationship` 只从 evidence 中带 `logicalId` 且能对上图节点的步骤投影。source/propagation 步经常没有 `logicalId`（仅 call RHS 才写），结果最多单节点 sink，或连 `relationship` 都没有 → 非空 envelope 显示「调用链数据解析失败」。多路径列表只认 `mapperCallerGraph.chains`。`entryReach` 目前只在「项目漏洞列表」侧栏展示。

本方案把「上下文调用链」定义为 **入口→中间方法→Sink 的结构/污点证据链**（供 UI 跳源码与 AI 审计帧提取），**不上 k-CFA**，`capabilities.contextSensitive` 保持 `false`。

平台契约一句说清：**编排与 Java 引擎始终传递原始制品路径（zip/phar/dir），从不预解包；目录项目根只存在于 Worker `ZipArtifactExtractor` 的单次 run 临时目录。** 落地分三刀：CLI 与 HTTP 共用已有解压管线（S1）、`entryReach` 投影为与 Java Mapper 同构的 `relationship` + `mapperCallerGraph.chains`，并把「无 relationship 的非空 envelope」文案收成「暂无」（S2）、根路径跳转硬化与 AI `php:` 帧（S3）。正则降级产物继续 `callGraph` 为空、`hit=false`。

---

## Background & Motivation

### 现场

- 项目 60，制品为 pikachu zip，落在 `~/.aicodeaudit/uploads/`（配置项 `uploadFilePath`，默认 `${user.home}/.aicodeaudit/uploads/`）。
- 全量扫描后 16 条 SAST 进入台账，缺陷审计「缺陷细节分析」为「暂无调用链数据」（`callGraph` 空，不是「解析失败」）。
- 任务 #229（2026-09-16）日志：

```text
PHP Worker failed with exitCode=2: Project path does not exist or is not a directory:
~/.aicodeaudit/uploads/f24264e0-9ee8-4346-b425-d765aece1624.zip
```

该文案只出现在 CLI 入口，不是 HTTP worker-v2：

```22:26:AICodeaudit/php-analysis-worker/src/CliApplication.php
            $projectPath = realpath($project);
            if ($projectPath === false || !is_dir($projectPath)) {
                fwrite(STDERR, "Project path does not exist or is not a directory: {$project}\n");
                return 2;
            }
```

出厂配置（不是 HTTP 主路径）：

| 配置 | 默认 | 出处 |
|---|---|---|
| `analysis.php.worker.enabled` | **true**（TODO-021 转默认启用） | `backend/src/main/resources/application.properties`；`backend-scan-orch-app/.../application.properties` 的 `${PHP_ANALYSIS_WORKER_ENABLED:true}` |
| `analysis.php.worker.http-enabled` | **false** | `PhpWorkerProperties.httpEnabled=false`；`ANALYSIS_PHP_WORKER_HTTPENABLED:-false`（`docker-compose.scan-orch.yml`） |
| HTTP overlay | 叠加 `docker-compose.php-deep.yml` 才把 HTTP 翻 true | worker 只读挂载 `uploads_data`，memory **512m** |

因此 #229 是 **出厂 CLI 路径** 的失败，不是 overlay 特例。

### 断链 1：zip 当项目根，CLI 失败后正则降级，明确不合成调用图

扫描编排 **不会** 把 zip 物化成源码目录。`ScanPipelineWorker.resolveTaskArtifactPath` 返回 uploads 下的原文件；`AnalysisRequest.fromScanContext` 把 `ctx.artifactPath` 原样写入请求。PHP 引擎同样原样转发：

```658:670:AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/PhpStaticAnalysisEngine.java
    private Path resolveArtifactPath(AnalysisRequest request, ScanExecutionContext ctx) {
        String path = request != null ? request.getArtifactPath() : null;
        if (!StringUtils.hasText(path) && ctx != null) {
            path = ctx.getArtifactPath();
        }
        // ...
        Path artifactPath = Paths.get(path).normalize();
        if (!Files.exists(artifactPath)) {
            throw new IllegalArgumentException("PHP_SAST 制品路径不存在: " + artifactPath);
        }
        return artifactPath;
    }
```

`ArtifactStore.toLocalPath` / `S3ArtifactStore.materialize` 只把对象存储缓存成 **同一个 zip 文件**，不是解包工作区。`ArtifactPathNormalizer` 只做路径字符串归一（`.php` 是否算代码条目），不解压。

HTTP 形态（overlay）已经能解 zip：`ServerRouter` / `bin/php-run` 把 `artifactPath` 交给 `AnalysisPipeline::run`（`is_dir || is_file`），再 `ZipArtifactExtractor::extractIfArchive`，单顶层包裹目录下钻，`finally` 里 `remove`。Java CLI 客户端也已放行 `.zip`：

```95:103:AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/worker/PhpAnalysisWorkerClient.java
        // worker 已支持 zip 制品安全解压（AnalysisPipeline/ZipArtifactExtractor），
        // 此处沿用目录或 .zip 文件均放行；...
        boolean zipArtifact = Files.isRegularFile(projectDirectory)
                && projectDirectory.getFileName() != null
                && projectDirectory.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".zip");
        if (projectDirectory == null || !Files.isDirectory(projectDirectory) && !zipArtifact) {
            throw new IllegalArgumentException("PHP Worker requires an unpacked project directory or a .zip artifact");
        }
```

但 CLI **进程**在进管线前就被 `CliApplication` 挡掉。出厂 HTTP=false，或 HTTP 失败改走 CLI 时，必然 `exitCode=2`。引擎捕获后走 `submitCompat` → `decorateDegradedFinding`：

```569:571:AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/PhpStaticAnalysisEngine.java
     * 降级产物装饰（红线 §10.1）：hit=false、severity 封顶 medium、
     * 描述标注 degraded=regex、不合成调用图（callGraph 留空）。
```

`submitCompat` 直接 `vulnerabilityService.addVulnerabilityReturnId`，**不经过** `PhpFindingPersistenceService`，DTO 不写 `callGraph`。`PhpStaticAnalysisEngineTest` 锁定「红线：不合成调用图」。这与执行方案 §10.1 第 3 条一致：无图时 callGraph 留空，禁止合成单节点假图。

项目 60 的 16 条台账命中这条路径：有漏洞行、无调用链，主缺陷页走「暂无调用链数据」分支（`DefectAuditContent.tsx` 约 1781 行：`selectedVulnerability.callGraph` 为空）。

### 断链 2：Worker 主路径 envelope 有 `entryReach`，但没有 UI 能消费的 `relationship`

污点引擎只给 **PROVEN** 写入口链，上限 8 条，节点是 `php:` logicalId：

```441:454:AICodeaudit/php-analysis-worker/src/Taint/TaintEngine.php
        foreach ($findings as &$finding) {
            if (($finding['verdict'] ?? '') !== 'PROVEN') {
                continue;
            }
            $logicalId = (string) ($finding['logicalId'] ?? '');
            if ($logicalId === '') {
                continue;
            }
            $finding['entryReach'] = $this->entryReachForSink(
                $logicalId,
                $entries,
                $entryMetadata,
                $adjacency
            );
```

`applyReachability` 先给每个 PROVEN 写 `entryReach`，再用 **无深度帽** 的 BFS 判断 sink 是否从入口可达；不可达才降为 `NOT_REACHABLE`（不落漏洞行）。`entryReachForSink` / `findEntryPath` 则受 `$this->maxCallDepth`（默认 8，有图候选帽 12）约束。因此 **可以出现：仍是 PROVEN、漏洞行落库、但 `entryReach=[]`**（存在更长路径，深度帽内找不到）。Worker 在 `count($chains) >= MAX_ENTRY_REACH`（8）时也不写截断标记。

`mapWorkerFindings` 把 `entryReach` 拷进 `UnifiedFinding`（**没有**独立的 `UnifiedFinding.logicalId` 字段；sink 的 `php:` id 在 evidence sink 步 / Worker row，Java 侧用 `methodName` 存 `#` 后缀）。落库时 `toFindingCallGraphJson` 会 `envelope.put("entryReach", ...)`，但 `relationship` 只扫描 evidence 的 `logicalId`：

```149:201:AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/php/PhpFindingPersistenceService.java
        List<EvidenceStep> evidence = ...
        for (EvidenceStep step : evidence) {
            if (step == null || !StringUtils.hasText(step.getLogicalId())) {
                continue;
            }
            // 仅当 graphNodes 含该 logicalId 才写入 php0/php1/... 与 relationship
        }
        if (relationship.length() > 0) {
            envelope.put("relationship", relationship.toString());
        }
```

今日该方法在 **没有** `relationship` 时仍写出 `schemaVersion` / `workerGraph` / `entryReach`。前端：

```1776:1781:AICodeaudit/frontend/src/pages/DefectAuditContent.tsx
                {selectedCallGraph ? (
                  renderCallChain(selectedCallGraph)
                ) : selectedVulnerability.callGraph ? (
                  <Text type="secondary" style={{ fontSize: 12 }}>调用链数据解析失败</Text>
                ) : (
                  <Text type="secondary" style={{ fontSize: 12 }}>暂无调用链数据</Text>
                )}
```

trace 里只有两类步骤带 `logicalId`：

| 步骤 | 代码 | 是否有 logicalId |
|---|---|---|
| source / propagation | `TaintEngine.assignTo`：仅 RHS 为 `CallLike` 时写 `$rhsCallee` | 经常没有 |
| sink | `TaintEngine.finding`：始终写 `$state['logicalId']` | 有 |

因此投影结果最多是单节点 sink；图节点对不上时连 `relationship` 都没有 → **「调用链数据解析失败」**，不是「暂无」。S2 若只删 evidence 投影、又不做单节点 fallback、又不改这行文案，CANDIDATE / 空 `entryReach` 行会从「单节点」变成「解析失败」，是可见回归。

前端契约（与 Java Mapper / Go 深度引擎同构，**本轮不另做 PHP UI**）：

| 消费方 | 认什么 | 文件 |
|---|---|---|
| 缺陷细节分析主链 | `callGraph.relationship`；无 relationship 且 JSON 非空 → 「解析失败」；JSON 空 → 「暂无」 | `frontend/src/pages/DefectAuditContent.tsx` |
| 多路径列表 / 侧栏 | **必须** `mapperCallerGraph.chains.length` | `frontend/src/utils/callGraphPaths.ts` `extractCallGraphPaths` |
| 跳源码 | `relationship` 各段 `properties.className`（Go 用 `properties.file`）→ `GET /api/files/jar-file-content?className=` | `navigateCallChainHop` |
| 项目漏洞列表「入口可达链」 | DTO `entryReach`（证据 JSON，不经 relationship） | `ProjectVulnerabilityList.tsx` |
| AI 帧 | `relationship` + `mapperCallerGraph.chains`；`entryReach` 只做邻域摘要 | `CallChainCodeExtractor.parseCallGraphVariants` / `buildPhpGraphNeighborhood` |

Go 深度引擎的 `GoDeepFindingPersistenceService.toFindingCallGraphJson` 与 PHP 当前实现同构（也只投影 evidence `logicalId`），但 Go worker 的 trace 步带齐 logicalId。PHP 不能靠「把 source 步补上 logicalId」单独解决问题：UI 要的是 **入口方法链**，不是 intra-procedural 赋值步。入口链的权威数据已经在 `entryReach.nodes`。CANDIDATE 没有 `entryReach`，今日能出现 `php0` **仅因为** evidence 投影还在；S2 必须把这条约定为显式 fallback，而不是删掉。

### 能力声明（本轮不改）

```103:124:AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/PhpStaticAnalysisEngine.java
        return AnalysisCapabilities.builder()
                ...
                .callGraph(worker)
                .pointsTo(false)
                .contextSensitive(false)
                .fieldSensitive(false)
                .flowSensitive(worker)
                ...
```

「上下文调用链」≠ k-CFA。本方案输出的是结构可达 + 污点证据链，供跳源码和 AI 帧，不引入调用点敏感堆抽象。

---

## Goals & Non-Goals

### Goals

- **传输契约**：平台 / Java 始终把 **原始制品路径**（`.zip` / `.phar` / 已是目录）传给 Worker，禁止把 `.zip` 文件当作 `is_dir` 项目根。Worker 内部由 `ZipArtifactExtractor` 物化临时目录再分析；分析结束删除。Java **不得**预解包。
- Worker 主路径落库的 `callGraph` 含 `relationship`（有可投影节点时）；多条入口链写入 `mapperCallerGraph.chains`（与 Java Mapper / 缺陷审计 JSON 同构）。
- 缺陷审计选中漏洞后能展示调用链跳点。pikachu 的 `vul/**/*.php`（路径含 `/`）在 S2 之后即可用现有 hop 打开文件；根目录无斜杠的 `index.php` 跳转属 S3 硬化，不是项目 60 的阻塞项。
- 正则降级产物仍 `callGraph` 为空、`hit=false`、severity 封顶 medium。
- 非空 envelope 但无 `relationship` 时，缺陷细节分析显示「暂无调用链数据」，不再显示「调用链数据解析失败」。该文案修正与 S2 **同一 PR** 合入。

### Non-Goals

- 不上 k-CFA；不改 `capabilities.contextSensitive=false`。
- 正则降级路径不伪造调用链（§10.1 红线保持）。
- 不另做 PHP 专用调用链 UI；不改漏洞类型 / 台账指纹语义（`UnifiedFindingFingerprint` 不动）。
- 旧空 `callGraph` 历史漏洞不回填；只有新的全量覆盖扫描才带链。
- 不走 `ArtifactFindingCallGraphResolver`（那是 Java 制品 / MyBatis XML 反向查链）。
- 不把 CANDIDATE 编造成入口链。
- 不把 Neo4j CALLS 当作缺陷页主链来源（图层继续只做索引 / 候选收窄 / 邻域）。
- 不把「至少入口与 sink 两点」作为 pikachu 验收硬门槛（file-scope 同方法一跳是合法 PROVEN 形态）。

---

## Key Decisions

1. **解包只发生在 Worker `ZipArtifactExtractor`；Java / 编排传递原始 zip/phar/dir，不预解包。**  
   Rationale：出厂 `worker.enabled=true`、`http-enabled=false`，**CLI 是生产默认路径**，这正是 #229 的失败面。扫描编排没有「zip → 源码工作树」；`ArtifactStore` 只缓存 blob。HTTP overlay（`docker-compose.php-deep.yml`）已经走 `AnalysisPipeline::runExtracted`，且 worker 只读挂载 `uploads_data`，看不见 Java `Files.createTempDirectory`。Java 再解会双份磁盘、生命周期分裂，HTTP 还用不上。S1 把 CLI `is_dir` 门闸改到与 HTTP 同一条管线，而不是在 `PhpStaticAnalysisEngine` 解第二份。

2. **解包目录生命周期 = 单次 run，不跨扫描复用。**  
   Rationale：这是已识别最高风险。与现网 HTTP 一致：`sys_get_temp_dir()/php-worker-artifact-{uniqid}`，分析结束 `ZipArtifactExtractor::remove`。增量每次重解；增量收益走 `ExtractCache`（内容 hash）和 `changedFiles` 闭包。避免「扫完没清 / 增量复用脏树 / 并发 run 抢目录」。

3. **`relationship` 的权威源是 `entryReach.nodes`，不是 evidence `logicalId` 序列。**  
   Rationale：evidence 是方法内污点步，source/propagation 经常无 `logicalId`；`entryReach` 已是入口→sink 的方法级结构链（最多 8 条，含 `entryType` / `routeUri`）。缺陷页和 AI 帧要的是方法跳点。**例外**：无 `entryReach` 或投影结果为空时，允许用 **单条** sink evidence `logicalId` 生成单节点 `php0`（见 KD5 / S2 分支），这不是「用 evidence 序列覆盖主链」。

4. **多路径写入 `mapperCallerGraph.chains`，外层 `relationship` 取最长链（并列时取 pathKey 字典序较小者）。胜出链提升到 envelope 根 **并且** 留在 `chains` 里（有意重复）。**  
   Rationale：`extractCallGraphPaths` / `sidebarPathsByDefectId` **只**在 `mapperCallerGraph.chains.length` 非空时列出多路径；`selectLongestCallGraph` 把外层 + chains 合并后按更深 `relationship`、再按更小 `callGraphPathKey` 去重。Java `ArtifactFindingCallGraphResolver.buildCallGraph` 同样「根 = 主链 + 全量放 chains」。PHP 复用该形状，前端主缺陷页可零改（文案一行除外）。

5. **CANDIDATE 不编造入口链；最多单节点 sink。PROVEN 但 `entryReach` 为空（含深度帽截断）同样不补路由，只允许单节点 sink。**  
   Rationale：`TaintEngine` 只给 PROVEN 写 `entryReach`。CANDIDATE 是「Sink 命中、无值流证明」。深度帽内找不到路径但无帽 BFS 仍可达的 PROVEN 会落漏洞行且 `entryReach=[]`——不得假装有入口链。编造入口违反 §10.1。

6. **正则降级继续 `callGraph=""` / null，不写 envelope，且不调用 `PhpFindingPersistenceService`。**  
   Rationale：`submitCompat` 走 `vulnerabilityService.addVulnerabilityReturnId`；测试已锁定。不得为了「主缺陷页好看」给 regex 补链。

7. **AI 帧只消费 `relationship` / `mapperCallerGraph.chains`；`entryReach` 继续只做邻域摘要，禁止双套路径语义。**  
   Rationale：`parseCallGraphVariants` 已经按 relationship 展开；`buildPhpGraphNeighborhood` 另读 `vulnerability.entryReach` 做摘要。S2 之后同源，但不得把 `entryReach` 再解析成第三套 pathFrames。

8. **不调用 `ArtifactFindingCallGraphResolver`，不改 `contextSensitive`。**  
   Rationale：Resolver 依赖 Neo4j Java Method + MyBatis namespace，对 `php:` logicalId 会误匹配或空转。k-CFA 超出本轮产品定义。

9. **历史空链不回填。**  
   Rationale：项目 60 这 16 条是 regex 产物。回填要么造假链，要么要重跑 Worker。产品约定：新全量覆盖扫描才带链。

10. **PHP `mapperCallerGraph` 只含 `{schemaVersion, chains, pathCount, limit, truncated}`，不填 `sink` / `directCallers`。**  
    Rationale：前端 / AI 只读 `chains`（外加根 `relationship`）。照抄 `MapperCallerGraphQueryResult.toMap()` 会假装跑过 Mapper 查询。`truncated=true` 仅当 Worker 标明入口链被 8 条帽或深度帽截断。

11. **无 `relationship` 的非空 envelope：缺陷页文案改为「暂无调用链数据」，与 S2 同一 PR 合入。**  
    Rationale：S2 之后 CANDIDATE / 空 reach / 图节点缺失仍会持久化 `workerGraph`（以及可能的 sanitizers）。若等 S3 再改文案，PR2 单独上线会把这些行从「单节点」或「暂无」变成「解析失败」。

---

## Proposed Design

### 总体数据流

```mermaid
flowchart TD
  Upload["uploads/{uuid}.zip<br/>ArtifactStore 只缓存 blob"] --> Pipeline["ScanPipelineWorker<br/>artifactPath = 原始 zip/dir"]
  Pipeline --> Engine["PhpStaticAnalysisEngine.submit"]
  Engine --> Resolve["resolveArtifactPath<br/>原样转发，禁止解第二份"]
  Resolve --> HTTP{"http-enabled 且可达?<br/>出厂 false → CLI"}
  HTTP -->|yes overlay| Remote["analyzeRemote<br/>artifactPath=原始 zip"]
  HTTP -->|no / HTTP 失败| CLI["analyze CLI<br/>--project 原始 zip"]
  Remote --> Pipe["AnalysisPipeline.runExtracted"]
  CLI --> CliApp["CliApplication<br/>S1: 允许 dir 或 zip/phar 文件"]
  CliApp --> Pipe
  Pipe --> Unzip["ZipArtifactExtractor<br/>仅此处物化目录"]
  Unzip --> Taint["TaintEngine<br/>PROVEN → entryReach≤8"]
  Taint --> Facts["php-facts-v1 findings"]
  Facts --> Persist["toFindingCallGraphJson<br/>S2 分支见下文"]
  Persist --> DB["vulnerability.call_graph"]
  DB --> UI["DefectAuditContent<br/>有 relationship 画链<br/>无 relationship 且 JSON 非空 → 暂无"]
  DB --> AI["CallChainCodeExtractor<br/>S3b: php: 帧"]
  Engine -->|Worker 失败且 fallback| Regex["submitCompat<br/>不经过 PersistenceService"]
  Regex --> DB
```

### S1 — CLI 接受 zip/phar，目录只在 Worker 内物化

**契约（负向同样强制）：**

- 传入 Worker 的永远是原始 `artifactPath`（文件或目录）。
- 目录形态只出现在 `ZipArtifactExtractor::extractIfArchive` 的返回值，并在 `runExtracted` 的 `finally` 删除。
- `PhpStaticAnalysisEngine.resolveArtifactPath` / `ScanPipelineWorker` / `ArtifactStore` **不创建** `php-worker-artifact-*` 或任何 unzip 临时目录。单测负向锁定（见 Test Plan）。

**现状复用点（必须用，禁止再造一套 Java unzip）：**

| 能力 | 位置 | 本轮动作 |
|---|---|---|
| zip 安全解压、剥壳、清理 | `php-analysis-worker/src/Artifact/ZipArtifactExtractor.php` | **与 CLI 门闸同一 commit**：`extractIfArchive` 识别 `.zip` **和** `.phar`（大小写无关）。今日只判断 `substr($path, -4)==='.zip'`；若只放行 CLI 的 `.phar` 而不改 extractor，会落到 `runDirectory` 的 `is_dir`，再次「not a directory」 |
| 解压后分析 | `AnalysisPipeline::runExtracted` | 不变 |
| HTTP 提交 zip | `ServerRouter::submit` → `AnalysisPipeline::run` | 已通，回归锁定 |
| CLI 门闸 | `CliApplication.php` L22–26 | **改**：`is_dir` **或**（`is_file` 且后缀 zip/phar）。`realpath` 对文件有效。随后把 **原始路径** 交给 `AnalysisPipeline` |
| Java CLI 客户端 | `PhpAnalysisWorkerClient.analyze` | 后缀集合加上 `.phar` |
| Java 引擎 | `PhpStaticAnalysisEngine.resolveArtifactPath` | **不解包**。debug：`artifactKind=zip\|phar\|dir` |
| 项目识别 | `PhpProjectDetector.detect` | 已能 `scanArchive` |
| 编排物化 | `ArtifactStore` / `ScanPipelineWorker` | **不改** |

**phar：** 平台上传以 zip 为主（#229）。`.phar` 能被 `ZipArchive::open` 则走同一解压；open 失败抛 `RuntimeException` → Worker 非 0 → 正则降级（不造链）。不 `include` phar、不走 phar 流包装器。

**失败与降级：** 解压失败（损坏、超上限、无 Zip 扩展）→ Worker 非 0 → 现有 `submitCompat`。**禁止**用正则命中补 `relationship`。无新 feature flag、无新熔断；解压失败沿用已有 regex fallback。

**HTTP overlay OOM：** extractor `MAX_TOTAL_BYTES=1GiB`，但 `docker-compose.php-deep.yml` 给 `php-analysis-worker` **512m**。接近 1GiB 的解压会 OOM-kill，`finally` 不跑，`/tmp/php-worker-artifact-*` 泄漏；Java 侧看成 Worker 失败 → regex。S1 **不把全局解压帽降到 512MiB**（CLI/宿主机大包会误伤）。PR1 在 php-deep overlay **把 memory 提到 1536m**（给 1GiB 解压 + PHP 运行时留余量），并在 overlay 头注写明原因。CLI/无 overlay 不受 512m 限制。崩溃/损坏 zip 的单测仍断言 `remove`（正常失败路径）；OOM 泄漏登记为 operability 风险，本轮不做宿主机 tmp 清扫器。

**增量：** `changedFiles` 仍是 zip 内相对路径；`AnalysisPipeline` 已按剥壳后项目根做 wrapper 归一。每次增量 run 重新解压 + `ExtractCache`。

### S2 — `entryReach` 投影 + 单节点 fallback + 空链文案

只改 `PhpFindingPersistenceService.toFindingCallGraphJson`（及单测）+ `DefectAuditContent.tsx` 一行文案。不要改 `PhpCallGraphPersistenceService.buildGraph` 的 Neo4j 形状。Worker 不必为 UI 再输出一份链。

**`UnifiedFinding` 没有 `logicalId` 字段。** 单节点 sink id 只能从 evidence 取：优先 `kind=="sink"` 且带 `logicalId` 的步骤；否则从后往前第一条带 `logicalId` 的步骤。对不上 `nodeByLogicalId` 则不写 `relationship`。

保持 envelope 既有字段：`schemaVersion=php-call-graph/v1`、`language=php`、`workerGraph`（**对象数组**，不是字符串）、`sanitizers` / `sanitizerStatus`、`entryReach`。

#### 算法（实现必须按分支，不得理解成「只投影 entryReach」）

```
toFindingCallGraphJson(callGraph, finding) -> String|null
  if callGraph == null or empty: return null   // worker 主路径不会走到；regex 根本不进本方法

  envelope = {
    schemaVersion: "php-call-graph/v1",
    language: "php",
    workerGraph: callGraph,          // 原样 nodes/edges 对象
  }
  copy sanitizers / sanitizerStatus if present
  copy entryReach if non-empty
  if finding.entryReachTruncated == true or mapper cap binds:
    truncated = true
  else truncated = false

  nodeByLogicalId = index(callGraph.nodes by logicalId)

  // —— 分支 A：PROVEN（或任意）且 entryReach 可投影 ——
  chains = []
  for reach in finding.entryReach (cap 8):
    phpNodes = []
    for lid in reach.nodes:
      src = nodeByLogicalId[lid]
      if src == null: continue          // 跳过缺口，不整链丢弃
      phpNodes.append(projectNode(src, lid, reach, finding))
    if phpNodes.size < 1: continue
    chains.append(selfContainedChain(phpNodes, reach))
  if chains not empty:
    winner = max(chains by relationship.split("->").length,
                 tie = min callGraphPathKey)   // 与 selectLongestCallGraph 一致
    promote winner onto envelope root          // relationship + phpN
    envelope.mapperCallerGraph = {
      schemaVersion: "mapper-caller-graph/v1",
      chains: chains,       // 含 winner，有意与根重复
      pathCount: chains.size,
      limit: 8,
      truncated: truncated
    }
    return json(envelope)

  // —— 分支 B：PROVEN 但 entryReach 空/不可投影，或 CANDIDATE ——
  // 不编造路由/控制器入口；最多单节点 sink；不写 mapperCallerGraph.chains
  sinkLid = first evidence step with kind=="sink" and logicalId
            or last evidence step with logicalId
  src = nodeByLogicalId[sinkLid]
  if src != null:
    envelope.relationship = "php0"
    envelope.php0 = { properties: projectNode(src, sinkLid, null, finding) }
    log entryReachEmpty=true chains=0 sinkNode=1
    return json(envelope)

  // —— 分支 C：连 sink 节点都对不上图 ——
  // 仍返回 envelope（workerGraph / sanitizers / 空 entryReach），无 relationship
  // 前端 PR2 文案：非空 JSON 且无 relationship → 「暂无调用链数据」
  log entryReachEmpty=true chains=0 sinkNode=0
  return json(envelope)

// regex：本方法不会被调用（submitCompat → addVulnerabilityReturnId）
```

`projectNode`：

- 拷贝图节点字段；强制 `logicalId`、`id`、`language=php`。
- `className` 保持相对 PHP 文件路径（`buildGraph` 已是 file）。
- `name` 缺省用 logicalId `#` 后缀。
- `line`：**字符串**。sink 用 `finding.line`；其余用图 `startLine`；再缺用匹配 evidence 行号。
- 入口节点（reach 的第一个成功投影点）可抄 `entryType` / `routeUri` / `routeHttpMethod` / `routeFramework` / `polymorphic`。Worker 文件入口的 `entryType` 是 `"file"`（不是 `"file-scope"`）；`#file-scope` 是 logicalId 后缀。

**不要**再用 evidence `logicalId` **序列**生成多跳主链。分支 B 只用 **一个** sink id。

**Worker 可选小补丁（PR2，非阻塞）：** finding 增加 `entryReachTruncated: true`，当 `count($chains)==MAX_ENTRY_REACH` 或（sink 在无帽 BFS 可达集中但 `entryReach` 为空）。S2 映射到 `mapperCallerGraph.truncated`。未合此补丁时 `truncated` 默认 false，并打 `entryReachEmpty` 日志。

**前端（必须进 PR2，不是 PR3）：** `DefectAuditContent.tsx` 在 `selectedCallGraph` 为空时统一显示「暂无调用链数据」（或仅当 JSON 无 `relationship` 时走该文案）。不再用「调用链数据解析失败」表达空链。这不是新 UI 组件。

### S3 — 跳转硬化（非 pikachu 阻塞）与 AI `php:` 帧

S2 同构后，主缺陷页对 **含 `/` 的相对路径**（pikachu `vul/sqli/sqli.php`）**不改 hop 也能跳**：`buildGraph` 的 `className` 已是 file，`looksLikeArchiveEntryHint` 因含 `/` 为 true。S3a 只覆盖根目录无斜杠文件与和 Go 对齐的 `language=php`→`file`。S3b 是 AI 帧，与缺陷页跳转无关。

#### S3a — 根路径 / 无斜杠 hop（对项目 60 `vul/**` 非前置）

- `AICodeaudit/backend-scan-orch/.../controller/FileUploadController.java` 的 `looksLikeArchiveEntryHint`：在现有 `contains / \`、`.java/.xml/.class` 之外增加 `.php`。
- `DefectAuditContent.tsx` 的 `extractCallGraphNodeInfo` / `renderCallChain`：`language=php` 与 Go 一样优先 `properties.file`。

#### S3b — AI 帧：可实现的最小算法

今日 `CallChainCodeExtractor.resolveMethodBlockForNode`（`AICodeaudit/backend/.../audit/ai/CallChainCodeExtractor.java`）：`go:` → `resolveGoMethodBlock`，否则 JNI `session.resolveMethodBlock`。`ProjectArchiveSession.classFqnFromSignature`（**scan-orch** 模块 `AICodeaudit/backend-scan-orch/.../audit/ai/ProjectArchiveSession.java`）要求 `.` + `(`，对 `php:app/Foo.php#bar` 返回 null → `MISSING`。

`loadScriptSourceResource` 已能按 `.php` 路径读全文，**没有** PHP 方法裁剪器。本轮 **不**做 brace-matching / token 扫描。

算法：

```
if AuditLanguageResolver.isPhpSignature(logicalSignature) or language==php:
  file = properties.file
      or substring between "php:" and first "#"
  method = properties.name or substring after last "#"
  text = session.loadScriptSourceResource(file)
  if text == null: codeSource=MISSING; return
  if method is empty or equals "file-scope" (ignore case):
      methodBlock = text.content          // 整文件
      codeSource = PROJECT
  else:
      // 最小裁剪：以 properties.line / lineHint 为中心取 ±40 行；
      // 无行号则从全文找第一条匹配 /function\s+preg_quote(method)/ 起取 ±40 行；
      // 再找不到则整文件（仍 PROJECT，避免 MISSING 占满控制链）
      methodBlock = slice(text.content, line, 40) or whole file
      codeSource = PROJECT
```

编码：`loadScriptSourceResource` 已按 UTF-8 读，沿用。不在 extractor 里再解析 `entryReach` 为 pathVariants。

测试 fixture：zip 内 `vul/sqli/sqli.php` 顶层脚本，logicalId `php:vul/sqli/sqli.php#file-scope` → 整文件、`codeSource=PROJECT`。

有 `relationship` 后，`VulnerabilityAuditPathService.materializePaths` 与路径级 AI 沿用现有逻辑。

### zip 制品全量扫描时序

```mermaid
sequenceDiagram
  participant U as 用户/项目60
  participant SP as ScanPipelineWorker
  participant PE as PhpStaticAnalysisEngine
  participant CLI as PhpAnalysisWorkerClient
  participant W as php-analysis-worker
  participant ZX as ZipArtifactExtractor
  participant TE as TaintEngine
  participant PS as PhpFindingPersistenceService
  participant UI as DefectAuditContent

  U->>SP: 全量扫描 pikachu.zip
  SP->>PE: artifactPath=~/.aicodeaudit/uploads/{uuid}.zip
  Note over PE: 原样转发 zip，不创建解压目录
  alt 出厂 HTTP=false → CLI
    PE->>CLI: analyze(zipPath)
    Note over CLI,W: S1 后 CliApplication 接受 zip 文件
    CLI->>W: --project {uuid}.zip
  else HTTP overlay
    PE->>CLI: analyzeRemote(artifactPath=zip)
    CLI->>W: POST analysis-runs artifactPath=zip
  end
  W->>ZX: extractIfArchive + singleRootDirectory
  ZX-->>W: /tmp/php-worker-artifact-...
  W->>TE: analyze(dir)
  TE-->>W: PROVEN + entryReach（可能 1 节点 file-scope）
  W-->>PE: php-facts-v1
  W->>ZX: remove(解压根) finally
  PE->>PS: persist
  PS->>PS: 分支 A 多跳 / 分支 B php0 / 分支 C 无 relationship
  PS-->>UI: vulnerability.call_graph
  UI->>UI: 有 relationship 则跳点；否则「暂无」
  UI->>U: GET /api/files/jar-file-content?className=vul/sqli/sqli.php
```

HTTP 与 CLI 失败且 `analysis.php.fallback-to-detector=true` 时转入 `submitCompat`，**不**进入 S2，台账无链。

---

## API / Interface Changes

对外 REST 无新 endpoint。变化在 `vulnerability.call_graph` JSON、一行前端文案、AI 帧输入。

`capabilities()` 不变：`callGraph` 随 worker 可用性，`contextSensitive=false`，`flowSensitive` 随 worker。

### 调用图 envelope：Before / After

现场（Worker 失败、regex 降级）实际落库：`null` 或 `""`。前端：**暂无调用链数据**。

Worker 已跑通、S2 之前：即使 `entryReach` 有多节点，`relationship` 也可能只有 sink，或完全没有。无 `relationship` 的非空 JSON 前端：**调用链数据解析失败**。

S2 之后（多 callable 的 PROVEN，golden fixture 形状；`workerGraph.nodes` 必须是对象数组）：

```json
{
  "schemaVersion": "php-call-graph/v1",
  "language": "php",
  "workerGraph": {
    "nodes": [
      {
        "logicalId": "php:vul/sqli/sqli.php#file-scope",
        "name": "file-scope",
        "className": "vul/sqli/sqli.php",
        "signature": "php:vul/sqli/sqli.php#file-scope",
        "language": "php",
        "file": "vul/sqli/sqli.php",
        "startLine": 1
      },
      {
        "logicalId": "php:vul/sqli/sqli.php#insert",
        "name": "insert",
        "className": "vul/sqli/sqli.php",
        "signature": "php:vul/sqli/sqli.php#insert",
        "language": "php",
        "file": "vul/sqli/sqli.php",
        "startLine": 42
      }
    ],
    "edges": [
      {
        "from": "php:vul/sqli/sqli.php#file-scope",
        "to": "php:vul/sqli/sqli.php#insert"
      }
    ]
  },
  "entryReach": [
    {
      "entryType": "file",
      "entryLogicalId": "php:vul/sqli/sqli.php#file-scope",
      "sinkLogicalId": "php:vul/sqli/sqli.php#insert",
      "depth": 1,
      "nodes": [
        "php:vul/sqli/sqli.php#file-scope",
        "php:vul/sqli/sqli.php#insert"
      ],
      "polymorphic": false
    }
  ],
  "relationship": "php0->php1",
  "php0": {
    "properties": {
      "logicalId": "php:vul/sqli/sqli.php#file-scope",
      "id": "php:vul/sqli/sqli.php#file-scope",
      "name": "file-scope",
      "className": "vul/sqli/sqli.php",
      "file": "vul/sqli/sqli.php",
      "language": "php",
      "line": "1",
      "entryType": "file"
    }
  },
  "php1": {
    "properties": {
      "logicalId": "php:vul/sqli/sqli.php#insert",
      "id": "php:vul/sqli/sqli.php#insert",
      "name": "insert",
      "className": "vul/sqli/sqli.php",
      "file": "vul/sqli/sqli.php",
      "language": "php",
      "line": "48"
    }
  },
  "mapperCallerGraph": {
    "schemaVersion": "mapper-caller-graph/v1",
    "pathCount": 1,
    "limit": 8,
    "truncated": false,
    "chains": [
      {
        "relationship": "php0->php1",
        "php0": {
          "properties": {
            "logicalId": "php:vul/sqli/sqli.php#file-scope",
            "id": "php:vul/sqli/sqli.php#file-scope",
            "name": "file-scope",
            "className": "vul/sqli/sqli.php",
            "file": "vul/sqli/sqli.php",
            "language": "php",
            "line": "1",
            "entryType": "file"
          }
        },
        "php1": {
          "properties": {
            "logicalId": "php:vul/sqli/sqli.php#insert",
            "id": "php:vul/sqli/sqli.php#insert",
            "name": "insert",
            "className": "vul/sqli/sqli.php",
            "file": "vul/sqli/sqli.php",
            "language": "php",
            "line": "48"
          }
        }
      }
    ]
  }
}
```

`PhpFindingPersistenceServiceTest` 冻结一份与上例同构的 golden（真实对象数组，禁止 `"nodes": ["…同上…"]` 占位）。根上的 `php0->php1` 与 `chains[0]` 重复是故意的，供 `extractCallGraphPaths` 看到 `chains.length`；`parseCallGraphVariants` 按 pathKey 去重。

**pikachu 更常见的 After（同文件 file-scope，一跳合法）：**

```json
{
  "schemaVersion": "php-call-graph/v1",
  "language": "php",
  "workerGraph": { "nodes": [ { "logicalId": "php:vul/sqli/sqli.php#file-scope", "name": "file-scope", "className": "vul/sqli/sqli.php", "language": "php", "file": "vul/sqli/sqli.php", "startLine": 1 } ], "edges": [] },
  "entryReach": [
    {
      "entryType": "file",
      "entryLogicalId": "php:vul/sqli/sqli.php#file-scope",
      "sinkLogicalId": "php:vul/sqli/sqli.php#file-scope",
      "depth": 0,
      "nodes": ["php:vul/sqli/sqli.php#file-scope"],
      "polymorphic": false
    }
  ],
  "relationship": "php0",
  "php0": {
    "properties": {
      "logicalId": "php:vul/sqli/sqli.php#file-scope",
      "id": "php:vul/sqli/sqli.php#file-scope",
      "name": "file-scope",
      "className": "vul/sqli/sqli.php",
      "file": "vul/sqli/sqli.php",
      "language": "php",
      "line": "48",
      "entryType": "file"
    }
  },
  "mapperCallerGraph": {
    "schemaVersion": "mapper-caller-graph/v1",
    "pathCount": 1,
    "limit": 8,
    "truncated": false,
    "chains": [
      {
        "relationship": "php0",
        "php0": { "properties": { "logicalId": "php:vul/sqli/sqli.php#file-scope", "name": "file-scope", "className": "vul/sqli/sqli.php", "file": "vul/sqli/sqli.php", "language": "php", "line": "48", "entryType": "file" } }
      }
    ]
  }
}
```

单节点仍写入 `chains`（长度 1），这样 `extractCallGraphPaths` 能列出一条路径；**不要**用它冒充多入口。CANDIDATE 则 **不写** `mapperCallerGraph`（或 `chains: []`）。

`line` 保持字符串（`parseCallChainNodes` 按 string-map 读 properties；`resolveNodeLineNumber` 两种都收）。

Laravel 路由链把 `routeUri` / `routeHttpMethod` / `routeFramework` 写在入口节点 properties。`callGraphNodeCompactDisplayName` 不强制消费。

---

## Data Model Changes

无新表、无新列。

- `vulnerability.call_graph` 已是 MEDIUMTEXT。
- `finding_evidence.evidence_json` 继续内嵌 `callGraph` 字符串 + `finding.entryReach`。
- `UnifiedFinding.entryReach` / `VulnerabilityDTO.entryReach` / 前端 `EntryReachChain` **保持**。
- 指纹：`UnifiedFindingFingerprint.compute` 不纳入 callGraph。覆盖扫描允许用新 JSON 覆盖空 `call_graph`。
- 不迁移历史空链。
- 现有 sanitizer 单测（`PhpFindingPersistenceServiceTest`）必须作为 PR2 回归保留，S2 不得改 sanitizer 字段语义。

---

## CANDIDATE / 正则降级 / 空 entryReach 行为（强制）

| 产物 | 是否落漏洞行 | `callGraph` / envelope | `relationship` | `mapperCallerGraph.chains` | `hit` | 缺陷细节分析 |
|---|---|---|---|---|---|---|
| PROVEN 且 `entryReach` 可投影出 ≥1 节点 | 是（SQL 注入亦要求 PROVEN） | `php-call-graph/v1` 完整 | 最长链（file-scope 可为 `php0` 一跳） | 全部投影成功的入口链（≤8）；胜出链同时在根上与 chains 里 | `true`（仅 PROVEN→`toLegacyHit`） | 有 relationship 即可跳；**不要求两点** |
| PROVEN、漏洞行落库、但 `entryReach=[]` 或投影 0 条（深度帽截断：无帽 BFS 可达，帽内无路径） | **是** | envelope + `entryReachEmpty` 日志 | **不编造路由**。分支 B：sink evidence 对上图 → 单节点 `php0`；对不上 → 无 relationship | **不写**（或空数组） | `true` | 单节点可跳该文件；无 relationship → 「暂无」（PR2 文案） |
| PROVEN 随后被标 NOT_REACHABLE（无帽 BFS 不可达） | 否 | 证据 JSON 可含投影，供回放 | 不进缺陷页 | — | 不进台账 | 不可见 |
| CANDIDATE（污点未证 / Pattern / 代码执行 Sink 命中即报） | 是（SQL 注入 CANDIDATE 只落证据） | 有 workerGraph；**禁止**把路由写成入口 | **最多单节点 sink**（sink evidence `logicalId` 在图中）；对不上则无 relationship | **不写** | `null`（CANDIDATE `toLegacyHit`） | 单节点则显示一点；否则 「暂无」 |
| envelope 非空但无 `relationship` | 视 verdict | 允许（分支 C）；保留 sanitizers/workerGraph | 无 | 无 | — | PR2：**暂无调用链数据**（不再「解析失败」） |
| 正则降级 `submitCompat` | 是 | **必须空**；**永不**调用 `PhpFindingPersistenceService` | 无 | 无 | `false` | 「暂无调用链数据」 |
| SANITIZED / INCONCLUSIVE | 否（`evidence-only-verdicts`） | 证据 JSON 可含投影 | 不进缺陷页 | — | 不进台账 | 不可见 |

Worker **不得**为 CANDIDATE 补 `entryReach`。Java 不得用 Neo4j 路径「补」CANDIDATE 入口。单节点 CANDIDATE **展示**（跳文件有价值），沿用「来源/污点源」标签，不新增「未证明」徽章。

---

## Alternatives Considered

### A. 在 `PhpStaticAnalysisEngine.resolveArtifactPath` 解压到 Java 临时目录再传给 Worker

- 优点：CLI 无需改 PHP；Worker 只收目录，与旧 `CliApplication` 契约一致。
- 缺点：与已有 `ZipArtifactExtractor` 重复。HTTP overlay 的 worker **只读挂载 uploads 卷**，看不见 Java tmp，远程时必须继续传 zip。生命周期（谁删、增量是否复用、双容器）正是最高风险。
- **否决**。否决理由不是「HTTP 已是默认主路径」（它不是；出厂 HTTP=false）。否决理由是：默认 CLI 应进入已有 Worker 解压管线；HTTP overlay 只能看见 uploads 上的原始 zip。

### B. 扫描编排层做持久 workspace（uploads/{uuid}/unpacked/），增量复用

- 优点：多引擎共享、增量可少解一次。
- 缺点：今天 **不存在**；引入清理、配额、并发锁、与 `changedFiles` 一致性。超出本轮。
- **否决为 S1 前置**。Worker 对已是目录的路径自动跳过 `extractIfArchive`（现有行为）。

### C. 只补 evidence `logicalId`（给 source/propagation 步都写当前 callable）

- 优点：改动面只在 `TaintEngine.assignTo`。
- 缺点：投影是方法内赋值链，不是入口→sink；多路径仍无 `chains`。
- **否决作为主方案**。分支 B 保留 **单个** sink logicalId fallback。

### D. 缺陷页直接渲染 `entryReach`（PHP 专用面板）

- 优点：少改 persistence。
- 缺点：违反 non-goal；路径级 AI、`materializePaths`、`callGraphPaths` 不认。
- **否决**。

---

## Security & Privacy Considerations

| 威胁 | 严重度 | 缓解 |
|---|---|---|
| Zip Slip（`../`、绝对路径、盘符） | 高 | `ZipArtifactExtractor::isSafeEntryName`：跳过危险条目 |
| 解压炸弹 | 高 | `MAX_ENTRIES=50000`、`MAX_TOTAL_BYTES=1GiB`；超限抛错 → regex（无链） |
| HTTP overlay 512m vs 1GiB 帽 → OOM，`finally` 不跑 | 中 | PR1 将 php-deep memory 提到 1536m；不降低全局 1GiB 帽。OOM 仍可能 → Java 当 Worker 失败 → regex。泄漏的 tmp 登记风险，本轮无宿主机清扫器 |
| 临时目录残留（源码泄漏） | 中 | 正常路径 `finally { remove }`；损坏 zip 单测断言删除。禁止把解压根放到 `uploads/` |
| phar stub 执行 | 中 | 只用 `ZipArchive` 读条目 |
| 调用链 JSON 过大 | 低（已 MEDIUMTEXT） | chains≤8；`workerGraph` 只在根保留一份 |
| 伪造入口链抬高 CANDIDATE | 中 | 行为表 + 单测 |

Authz 无变化：跳源码仍走 `/api/files/jar-file-content`。

---

## Observability

写入对应 PR，不是可选项清单：

- **PR1 / S1 日志**：CLI 与 HTTP 各一条 `artifactKind=zip|phar|dir`、`extracted=true|false`、解压耗时、剥壳后根。CLI `exitCode=2` 且文案含 `is not a directory` 视为回归，应消失。
- **PR2 / S2 日志**：`[PHP_SAST] callGraph projected relationshipNodes={} chains={} entryReachEmpty={} findingKey={}`；CANDIDATE：`chains=0 sinkNode={0|1}`。
- **metrics（可选，不阻塞 PR）**：挂 `AnalysisMetrics.stageMetrics`：`phpCallGraphProjected`、`phpCallGraphChainsAvg`、`phpArtifactExtractMs`、`phpCliZipRejected`（期望 0）。
- **告警**：PHP 全量 `persistedFindingCount>0` 且所有 PROVEN 的 `relationshipNodes=0` 且 `degradedReason` 为空 → 可能 S2 回归。regex 已有 `PHP_SAST_COMPAT_FALLBACK`。
- pikachu 量级解压 < 5s，投影 per-finding < 5ms。不把 S2 做成 Neo4j 查询。

---

## Rollout Plan

- **无 feature flag。** 正确性修复。`worker.enabled` / HTTP / regex fallback 开关不动。解压失败没有新熔断，沿用 regex。
- **发布顺序**：PR1（S1）可独立上——Worker 跑通后 Neo4j 与 `entryReach` 侧栏可用；主缺陷页在 PR2 前仍可能单节点或「解析失败」。**PR2 必须带空链文案**，否则 CANDIDATE/空 reach 会从「单节点」变成「解析失败」。PR3a/3b 可与 PR2 同发或紧随；pikachu `vul/**` 跳转不依赖 PR3a。
- **回滚**：
  - S1 **禁止**恢复 CLI `is_dir` 门闸（会再现 #229）。解压崩溃修 extractor。
  - S2 回滚 = 恢复旧投影 + 恢复「解析失败」文案；已扫描的新 JSON 对旧前端仍是超集。
- **历史数据**：不回填。项目 60 需再跑全量覆盖扫描。
- **兼容**：旧前端有根 `relationship` 即可画主链；不认识 `mapperCallerGraph` 只是没有多路径列表。

---

## Test Plan

### 单元

**S1 — PR1 merge gate 是 PHP `CliApplication` 测试，不是 Java engine mock**

- **必须绿才能合 PR1：** `CliApplication` 对临时 zip 返回 0；对目录返回 0；对缺失路径返回 2；对 `.phar`（zip 容器）返回 0。可抽门闸为纯函数，避免起全量 Laravel。
- `ZipArtifactExtractorTest`：现有 Zip Slip / 剥壳 / remove 保留；新增 `.phar`；非 zip/phar 文件返回 null；损坏 zip 走异常路径后目录不残留。
- Java：`PhpAnalysisWorkerClient` 放行 `.phar`；非 zip/phar 文件仍抛 `requires an unpacked project directory`。
- `PhpStaticAnalysisEngineTest`：**保持**降级红线（`hit=false`、无 callGraph、`PHP_SAST_COMPAT_FALLBACK`）。**增加** `submitCompat` **从不** `verify(findingPersistenceService, never())`。
- **负向：** engine 单测断言未创建名为 `php-worker-artifact-*` 的临时目录（spy/tmp 扫描即可）。「`analyze(zipPath)` 被调用」**不是** #229 的回归锁——今日 mock 已能通过而 CLI 仍返回 2；若保留该断言，标注为文档性、非 merge gate。

**S2 — 扩展 `PhpFindingPersistenceServiceTest`；sanitizer 三例保持**

- Golden：PROVEN + 两条 `entryReach` → 根 `relationship` 为较长链，`mapperCallerGraph` **仅**含 schemaVersion/chains/pathCount/limit/truncated，`chains.length==2`，胜出链同时在根与 chains，节点 `logicalId` 带 `php:`，`className`/`file` 为相对路径，`line` 为字符串，`workerGraph.nodes` 为对象数组。与文档 After JSON 同构。
- 并列长度 → 较小 pathKey 在根上。
- evidence 无 logicalId、仅有 `entryReach` → 仍有多节点 `relationship`。
- CANDIDATE + 非空 workerGraph + 无 entryReach + sink logicalId 在图中 → `relationship=php0`，无 chains（或空）。
- CANDIDATE 且 logicalId 不在图中 → 无 `relationship`，仍有 envelope。
- PROVEN + `entryReach=[]` + sink 在图中 → `php0`，无 chains，不编造路由。
- PROVEN SQL 注入闸门不变。
- sanitizer 字段回归（现有三测不得删）。

**S3a**

- `looksLikeArchiveEntryHint("index.php")==true`；`vul/sqli/sqli.php` 今日已 true，不回归。
- 前端：`extractCallGraphPaths` 对多跳 After ≥1；对 regex 空字符串 `[]`；对仅 `php0` 的 file-scope After 返回 1 条。

**S3b**

- `CallChainCodeExtractor`：S2 After → `parseCallGraphVariants` size 去重后 = unique pathKeys（根+chains 重复不算两次）。
- **禁止**再从 `entryReach` 解析出额外 variants。
- `#file-scope` fixture：整文件、`codeSource=PROJECT`。
- 有函数名 + 行号：切片非空且含该方法名。

### 回归：项目 60 pikachu zip 全量扫描（PR5 矩阵）

前置：Worker 可用（出厂 CLI 即可，不必开 HTTP overlay）。不要关 Worker。

| 项 | 通过标准 | 失败则 |
|---|---|---|
| 解压/CLI | 不得出现 `Project path does not exist or is not a directory: ...zip` | PR1 回归 |
| 分档记录 | 记录 PROVEN / CANDIDATE / file-scope vs 多 callable 数量；**允许与历史 16 条不同** | 只记录，不拿 16 当门槛 |
| PROVEN=0 | **不阻塞 PR1/PR2**；在验收记录写明，主缺陷页可仅有 CANDIDATE 单节点或「暂无」 | 不视为 S2 失败 |
| PROVEN file-scope（期望 pikachu 主体） | 缺陷细节分析 **不是**「暂无」也 **不是**「解析失败」；`relationship` 可以是 `php0` 一跳；点击打开该 `.php` | S2/hop 失败 |
| PROVEN 多 callable（`entryReach.nodes.length>1`） | ≥2 hop；`chains.length>1` 时侧栏多路径 | 不得用「必须两点」去卡 file-scope 行 |
| CANDIDATE | 无伪造多入口；最多单点 | 行为表失败 |
| regex 再扫（关 Worker） | `degraded=regex`、`hit=false`、`callGraph` 空、「暂无」；且未调用 PersistenceService | §10.1 失败 |
| 临时目录 | 任务结束后无 `/tmp/php-worker-artifact-*`（正常完成路径） | S1 泄漏 |
| AI（依赖 PR4） | 一条 PROVEN prompt 含 `php:` 与方法体或整文件，控制链不是「项目内未找到实现」占满 | 记 PR4，不挡 PR1/PR2 |

**禁止**把「链上至少入口与 sink 两点」写成无条件门槛。

### 性能 / 资源

- pikachu 全量在 `analysis.php.worker.timeoutSeconds` 内完成。

---

## Risks

| 风险 | 严重度 | 缓解 |
|---|---|---|
| 解包目录泄漏或占满磁盘 | 高 | 单 run `finally` 删除；1 GiB 帽；禁止 Java 再解；禁止持久 workspace |
| HTTP overlay 512m OOM | 中 | PR1 提到 1536m；OOM→regex；tmp 可能残留 |
| HTTP 已解压、有人又在 Java 解压 | 高 | KD1；负向单测；CR 拒绝 engine 内 ZipInputStream |
| CANDIDATE 被写成入口链 | 中 | 行为表 + 单测 |
| PR2 无文案 → 「解析失败」 | 中 | KD11；文案进 PR2 |
| AI 双套路径 | 中 | KD7；variants 去重单测 |
| `php:` 帧走 JNI | 中 | S3b 整文件/±40 行，不做完整 PHP parser |
| 根目录 `index.php` 跳转 404 | 低 | S3a；**非** pikachu `vul/**` 前置 |
| 项目 60 历史 16 条仍无链 | 低（预期） | 覆盖扫描；不回填 |
| 把 file-scope 一跳当成产品 bug | 中 | 验收矩阵拆分 |
| CLI 与 HTTP 解压漂移 | 中 | 共用 `runExtracted`；phar 识别与 CLI 门闸同一 commit |
| S1 回滚恢复 `is_dir` | 高 | 明确禁止 |

---

## Open Questions

1. ~~pikachu PROVEN 是否为 0？~~ **已降为验收记录项**：file-scope 一跳是合法形态；PROVEN=0 不阻塞 PR1/PR2。重跑时记录分档数字即可。
2. ~~是否填 `directCallers` / `sink`？~~ **已定为 KD10：不填。**
3. 单节点 CANDIDATE 是否展示？**已定为展示**，不新增徽章。无需再决策。

本轮无未决产品问题。若后续要把 HTTP overlay 解压帽做成 env（低于 1GiB），另开任务，不挡本方案。

---

## References

- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/PhpStaticAnalysisEngine.java`
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/php/PhpFindingPersistenceService.java`
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/php/PhpCallGraphPersistenceService.java`
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/UnifiedFinding.java`
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/worker/PhpWorkerProperties.java`（`httpEnabled` 默认 false）
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/GoDeepFindingPersistenceService.java`
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/ArtifactFindingCallGraphResolver.java`（**不要接**）
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/MapperCallerGraphQueryResult.java`
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/controller/FileUploadController.java`（`looksLikeArchiveEntryHint`）
- `AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/ai/ProjectArchiveSession.java`（`loadScriptSourceResource` / `classFqnFromSignature`）
- `AICodeaudit/php-analysis-worker/src/Taint/TaintEngine.php`
- `AICodeaudit/php-analysis-worker/src/CliApplication.php`
- `AICodeaudit/php-analysis-worker/src/AnalysisPipeline.php`
- `AICodeaudit/php-analysis-worker/src/Artifact/ZipArtifactExtractor.php`
- `AICodeaudit/frontend/src/pages/DefectAuditContent.tsx`
- `AICodeaudit/frontend/src/utils/callGraphPaths.ts`
- `AICodeaudit/frontend/src/pages/ProjectVulnerabilityList.tsx`
- `AICodeaudit/frontend/src/types/defectAudit.ts`
- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/CallChainCodeExtractor.java`
- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/CallChainAuditContext.java`
- `AICodeaudit/docker-compose.php-deep.yml`（HTTP overlay，memory 512m → PR1 提到 1536m）
- `AICodeaudit/docs/php-commercial-grade-sast-execution-guide.md` §1.3.3、§10.1
- `AICodeaudit/docs/php-facts-schema-v1.json`
- `AICodeaudit/docs/php-sast-callchain-residual-closure-plan.md`

---

## PR Plan

### PR 1 — PHP Worker CLI 接受 zip/phar，与 HTTP 解压管线对齐

- **Files / components**：`php-analysis-worker/src/CliApplication.php`；`php-analysis-worker/src/Artifact/ZipArtifactExtractor.php`（**.phar 识别必须与 CLI 门闸同一 commit**）；`php-analysis-worker/tests/ZipArtifactExtractorTest.php`；**新增 `CliApplication` zip/phar/缺失路径测试（本 PR merge gate）**；`PhpAnalysisWorkerClient.java`（`.phar` 放行）；`PhpStaticAnalysisEngineTest.java`（降级红线 + `never()` PersistenceService + 负向「不创建解压目录」）；`docker-compose.php-deep.yml` memory `512m` → `1536m` + 头注。S1 日志：`artifactKind` / `extracted` / 耗时。
- **Dependencies**：无。
- **Description**：出厂 CLI 是 #229 的失败面。去掉 `is_dir` 误伤，让 `--project foo.zip` 进入已有 `runExtracted`。Java **不**预解包。解压失败沿用 regex，无新 flag。独立可测：临时 zip 退出码 0；缺路径仍 2。Java `analyze(zipPath)` mock **不是** merge gate。

### PR 2 — `entryReach` 投影 + 单节点 fallback + 空链文案

- **Files / components**：`PhpFindingPersistenceService.java`；`PhpFindingPersistenceServiceTest.java`（**保留 sanitizer 三例** + golden After JSON + 行为表各分支）；可选 Worker `entryReachTruncated`；`frontend/src/pages/DefectAuditContent.tsx`（无 relationship → 「暂无调用链数据」）。S2 日志：`relationshipNodes` / `chains` / `entryReachEmpty`。
- **Dependencies**：不依赖 PR1 才能编译；目录制品立刻受益。真实 zip 的 PROVEN 链需 PR1。
- **Description**：分支 A/B/C 见 S2 伪代码。CANDIDATE 无 chains、最多 `php0`。`mapperCallerGraph` 仅 schemaVersion/chains/pathCount/limit/truncated。不调用 `ArtifactFindingCallGraphResolver`。本 PR **必须**带文案，避免「解析失败」回归。

### PR 3 — 根路径跳转硬化（对 pikachu `vul/**` 非阻塞）

- **Files / components**：`backend-scan-orch/.../controller/FileUploadController.java`（`looksLikeArchiveEntryHint` + `.php`）；`DefectAuditContent.tsx` `extractCallGraphNodeInfo` / `renderCallChain`（`language=php` 用 `file`）。
- **Dependencies**：PR2 提供 `relationship`；项目 60 含 `/` 的路径不依赖本 PR。
- **Description**：只覆盖无斜杠 `index.php` 及与 Go 对齐。不是新调用链 UI。

### PR 4 — AI `php:` 帧提取

- **Files / components**：`backend/.../audit/ai/CallChainCodeExtractor.java`；`backend-scan-orch/.../audit/ai/ProjectArchiveSession.java`（仅当需要把切片辅助放到 session；否则 extractor 内用 `loadScriptSourceResource`）；`CallChainPhpGraphNeighborhoodTest` + `#file-scope` zip fixture。
- **Dependencies**：PR2。
- **Description**：`php:` / `file-scope` → 整文件或 ±40 行，`codeSource=PROJECT`。不把 `entryReach` 解析成第二套 pathVariants。不做 PHP brace parser。

### PR 5 — 项目 60 pikachu zip 全量扫描验收

- **Files / components**：无生产代码；验收记录按「回归矩阵」逐行打勾。可选最小 pikachu 子集 fixture 留在 worker tests。
- **Dependencies**：PR1+PR2 为解压与主链；跳转 `vul/**` 不强制 PR3；AI 断言依赖 PR4。
- **Description**：覆盖扫描项目 60。file-scope 一跳算通过。PROVEN=0 不判 S2 失败，只记录。历史 16 条空链不回填。
