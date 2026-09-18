# 组件分析集成到项目扫描 — 设计方案

本文档描述将 **组件风险分析**（依赖提取 + 漏洞匹配）集成进统一 **项目扫描流水线** 的架构、数据模型、API 与前端改造方案。

相关文档：

- [代码审计全流程逻辑梳理](code-audit-full-flow.md)
- [开发计划](development-plan.md)

---

## 1. 背景与目标

### 1.1 现状

| 模块 | 能力 | 缺口 |
|------|------|------|
| **项目扫描流水线** | `PREPARE → PARSE_CALLGRAPH → SAST_SCAN → PERSIST` | 只做代码 SAST，不分析第三方依赖 |
| **组件风险页** (`ComponentRisk.tsx`) | 手动按组件名/CVE 搜索，OSV + 本地漏洞库 | 与项目/扫描任务无关联 |
| **组件漏洞库** (`vuln_intel_*`) | OSV 批量同步、离线导入、NVD enrichment、本地检索 | 未与项目扫描流水线联动；缺批量精确匹配 API |
| **缺陷审计页** (`DefectAuditContent.tsx`) | 概览区已有「开源组件漏洞：组件 0 / 漏洞 0」占位 | 数据未接入 |
| **数据层** | `vulnerabilities` 表存 SAST 结果；`vuln_intel_entries` 存全局情报 | 无项目级组件清单与扫描快照 |

### 1.2 目标

- 用户触发「自动化审计」时，**自动**从上传制品中提取依赖清单，匹配已知漏洞，并与 SAST 结果一起展示。
- 复用现有 `ComponentRiskService` / `VulnIntelQueryService` 的查询能力，避免重复造轮子。
- 组件扫描失败**不阻断** SAST 主流程（软失败 + 告警）。
- 结果按 `audit_task_id` 快照落库，与 P0 结果一致性机制对齐。

---

## 2. 总体架构

```mermaid
flowchart TB
  subgraph trigger [触发层]
    UI[CodeAuditPage 自动化审计]
    CI[POST /api/scan-tasks]
  end

  subgraph pipeline [ScanPipelineWorker 扩展]
    PREPARE[PREPARE 校验 + 清理]
    PARSE[PARSE_CALLGRAPH 可选]
    SAST[SAST_SCAN]
    COMP[COMPONENT_SCAN 新增]
    PERSIST[PERSIST 汇总落库]
    DONE[COMPLETED]
  end

  subgraph extract [依赖提取]
    ZipRead[复用制品 ZIP 遍历]
    Maven[pom.xml 解析]
    Gradle[build.gradle 解析]
    Npm[package-lock.json 解析]
    FatJar[BOOT-INF/lib JAR 清单]
  end

  subgraph match [漏洞匹配]
    Local[VulnIntelQueryService 本地库]
    OSV[OSV API 并行查询]
    Cache[ComponentRiskQueryCache]
  end

  subgraph storage [存储]
    PC[(project_components)]
    CV[(component_vulnerabilities)]
  end

  UI --> pipeline
  CI --> pipeline
  PREPARE --> PARSE --> SAST --> COMP --> PERSIST --> DONE
  COMP --> extract
  extract --> match
  match --> storage
  PERSIST --> storage
```

**设计原则**

1. **制品只读一次**：在 `COMPONENT_SCAN` 阶段复用 `CallGraphParseService` 的 ZIP/目录遍历逻辑，不重复解压。
2. **I/O 与 CPU 分离**：组件匹配走 `ioScanExecutor` 已有线程池（与 CodeQL 同类），MVP 与 SAST **串行**；Phase 2 可改为并行。
3. **查询复用**：扩展 `ComponentRiskService`，新增批量接口，内部仍走 local-first + OSV fallback。

---

## 3. 流水线改造

### 3.1 新增阶段

```java
// ScanStage.java 新增
COMPONENT_EXTRACT,  // 从制品提取依赖清单（可选与 COMPONENT_SCAN 合并）
COMPONENT_SCAN,     // 批量漏洞匹配
```

**推荐 MVP**：合并为单一阶段 `COMPONENT_SCAN`，内部两步：提取 → 匹配。

### 3.2 进度映射

| 阶段 | 进度区间 | 说明 |
|------|----------|------|
| PREPARE | 2–5% | 不变 |
| PARSE_CALLGRAPH | 6–45% | 不变（内置引擎） |
| SAST_SCAN | 46–80% | 略压缩，为组件阶段留空间 |
| **COMPONENT_SCAN** | **81–93%** | **新增** |
| PERSIST | 94–99% | 汇总 SAST + 组件 |
| COMPLETED | 100% | |

### 3.3 ScanPipelineWorker 伪代码

```java
// ScanPipelineWorker.run() 扩展
Map<Long, List<Map<String, Object>>> sastResult = runSast(ctx);

ComponentScanResult componentResult = ComponentScanResult.skipped();
if (shouldRunComponentScan(ctx)) {
    reporter.update(81, ScanStage.COMPONENT_SCAN, "提取项目依赖...");
    List<ResolvedDependency> deps = dependencyExtractor.extract(artifactPath, config.getLanguage());
    reporter.update(85, ScanStage.COMPONENT_SCAN, "匹配组件漏洞...");
    componentResult = componentScanEngine.scan(ctx, deps); // 软失败
}

reporter.update(94, ScanStage.PERSIST, "汇总扫描结果...");
componentPersistenceService.persist(ctx, componentResult);
return ScanPipelineResult.fromCombined(sastResult, componentResult);
```

### 3.4 开关与配置

| 配置项 | 默认值 | 说明 |
|--------|--------|------|
| `scan.component.enabled` | `true` | 全局开关 |
| `ScanTaskCreateRequest.skipComponentScan` | `false` | 单次任务跳过 |
| `component.scan.max-packages` | `200` | 单项目最多扫描组件数 |
| `component.scan.fail-soft` | `true` | 失败只写 warning，不 fail 任务 |
| `component.scan.timeout-seconds` | `300` | 组件阶段独立超时 |

`shouldRunComponentScan` 逻辑：`enabled && !skipComponentScan && artifact 可解析`。

---

## 4. 依赖提取策略

### 4.1 输入来源（按优先级）

```
上传制品 (zip/jar/目录)
├── 构建清单（优先）
│   ├── pom.xml（多模块取全部）
│   ├── build.gradle / build.gradle.kts
│   ├── package-lock.json（精确版本）
│   ├── package.json（无 lock 时降级）
│   ├── requirements.txt / Pipfile.lock
│   └── go.mod
├── Spring Boot Fat JAR
│   └── BOOT-INF/lib/*.jar → META-INF/maven/**/pom.properties
└── 纯 JAR（兜底）
    └── META-INF/MANIFEST.MF + META-INF/maven/**/pom.properties
```

### 4.2 核心类设计

```
backend/.../component/
├── DependencyExtractor.java          // 门面：按 language/ecosystem 路由
├── ManifestParser.java               // 接口
├── MavenPomParser.java               // DOM/SAX 解析 dependency 节点
├── GradleDependencyParser.java       // 正则 + 简单 AST（MVP）
├── NpmLockParser.java
├── JarManifestDependencyParser.java  // Fat JAR / 嵌套 JAR
├── ResolvedDependency.java           // ecosystem, name, version, scope, sourceFile
└── DependencyExtractionResult.java   // deps + warnings + truncated
```

**ResolvedDependency 字段**

| 字段 | 说明 |
|------|------|
| `ecosystem` | Maven \| npm \| PyPI \| Go |
| `packageName` | `groupId:artifactId` 或 `@scope/name` |
| `version` | 解析到的版本号 |
| `scope` | compile / runtime / optional |
| `sourcePath` | pom.xml 或 BOOT-INF/lib/xxx.jar |
| `direct` | 是否直接依赖 |

### 4.3 与现有代码复用

- **ZIP 遍历**：抽取 `CallGraphParseService.readZipEntries()` 为 `ArtifactReader` 公共工具，供调用图与组件提取共用。
- **语言识别**：读 `ProjectConfig.language`，决定解析器优先级（Java 项目优先 Maven/Gradle/Fat JAR）。

### 4.4 SCA 准确性设计

> 原稿列出了依赖来源与解析器，但未系统说明**如何提高 SCA 准确率、如何控制误报/漏报**。SCA 准确 = **依赖坐标 + 版本** 正确 × **漏洞影响范围** 判定正确。本节给出分层策略。

#### 4.4.1 准确性公式与两阶段误差

```
SCA 结论 = f(依赖清单准确度, 漏洞匹配准确度)
```

| 阶段 | 典型漏报（FN） | 典型误报（FP） |
|------|----------------|----------------|
| **依赖提取** | 未解析传递依赖、BOM/属性未展开、仅读 pom 未读 lock | 把 test 依赖算进运行时、重复坐标未去重 |
| **漏洞匹配** | 情报库未覆盖、包名坐标不一致 | 版本未知仍报 CVE、无 affected 范围时保守报出、版本比较边界错误 |

两阶段都需在扫描结果中可解释（`warnings` + `confidence`），便于人工复核。

#### 4.4.2 依赖清单：来源可信度（Source of Truth）

**按准确性从高到低排序**（同一制品多种来源时，取更高优先级，低优先级仅作补充 diff）：

| 优先级 | 来源 | 准确性 | 适用场景 |
|--------|------|--------|----------|
| P0 | **Lock / 锁定文件** | 高 | `package-lock.json`、`yarn.lock`、`Pipfile.lock`、`go.sum`、Gradle lockfile |
| P1 | **运行时制品清单** | 高 | Spring Boot `BOOT-INF/lib/*.jar` + `META-INF/maven/**/pom.properties`（**实际打进包的版本**） |
| P2 | **构建解析输出** | 很高 | `mvn dependency:tree` / `gradle dependencies --write-locks` 产物（Phase 2，需可构建环境） |
| P3 | **声明式清单** | 中 | `pom.xml` / `build.gradle` / `package.json`（常含 `${property}`、版本范围、未解析传递依赖） |
| P4 | **模糊搜索** | 低 | 仅组件名、无版本（**禁止**用于项目 SCA 自动扫描，仅保留给组件风险页人工查询） |

**MVP 推荐组合（Java）**：

1. 若上传物为 **Fat JAR / 可执行 JAR** → 以 `BOOT-INF/lib` **为准**（运行时真相）。
2. 若为 **源码 ZIP** → 优先找 **lock**；若无 lock，解析 `pom.xml` 并标记 `confidence=medium`；多模块合并全部 `pom.xml`。
3. 若 pom 版本为 `${...}` 或未解析 → **不写入漏洞匹配队列**，写入 `project_components` 且 `version_resolved=false`，warning 提示。

**npm**：无 lock 时不应声称「准确 SCA」；`package.json` 中 `^` / `~` 范围需 lock 或 `node_modules` 目录（若上传包含）才能定版。

#### 4.4.3 依赖图：传递依赖与 Scope

| 规则 | MVP | Phase 2 |
|------|-----|---------|
| **传递依赖** | Fat JAR / lock 天然含传递依赖；纯 pom 只取 `<dependencies>` 直接声明 + warning「未展开传递依赖」 | 调用 Maven Resolver / `dependency:tree` 展开完整图 |
| **Scope 过滤** | 默认 **仅 runtime + compile**；`test` / `provided` 可配置排除（`scan.component.include-test-scope=false`） | 按 profile（prod）解析 |
| **去重** | `(ecosystem, packageName, version)` 合并；同包多版本保留 **最高版本** 或 **全部列出并 flag 冲突** | 依赖调解（Maven nearest-wins） |
| **可选依赖** | `optional=true` 默认纳入但 `confidence` 降一级 | 结合是否实际出现在 lib |

#### 4.4.4 坐标规范化（匹配前必做）

统一写入 `ResolvedDependency` 前经 `PackageCoordinateNormalizer`：

| 生态 | 规范形式 | 常见坑 |
|------|----------|--------|
| Maven | `groupId:artifactId`（小写 group 可选，**保持 OSV 入库一致**） | `groupId` 来自 property、Gradle `module()` 简写 |
| npm | `name` 或 `@scope/name` | lock 中 alias / git 依赖 |
| PyPI | `package-name`（normalized） | extras、本地 path |

与 `vuln_intel_entries.package_name` 对齐；对不上时尝试 **别名表**（Phase 2，如 `commons-logging` ↔ `commons-logging:commons-logging`）。

#### 4.4.5 漏洞匹配：版本影响判定（复用并收紧现有逻辑）

项目扫描**必须**走「包 + **精确版本**」路径，复用：

- `OsvAffectedVersionParser` — OSV affected 区间解析
- `ComponentVersionAdvisor.isVersionAffected` — 版本是否在影响范围内
- `ComponentRiskServiceImpl.applyVersionFilter` — 按请求版本过滤 findings

**现有行为需在设计中显式决策**（`ComponentVersionAdvisor` 源码）：

```java
// 无 affected 信息时返回 true（保守保留）→ 易误报
// 无 version 时返回 true → 易误报
```

**项目 SCA 扫描应比人工搜索更严格**：

| 条件 | 人工组件搜索（现状） | 项目 SCA 扫描（建议） |
|------|----------------------|------------------------|
| 组件 **无版本** | 展示全部 CVE | **跳过匹配**，`match_status=skipped_no_version` |
| finding **无 affected_versions** | 保留（保守） | 保留但 `confidence=low`，summary 标注「影响范围未明」 |
| 版本 **不在** affected 范围 | 过滤掉 | 过滤掉（与现 `applyVersionFilter` 一致） |
| 版本 **在** affected 范围 | 报告 | 报告，`confidence=high` |

**版本比较局限**（已知技术债，文档化并在 Phase 2 改进）：

- `compareVersions` 为简化 semver，对 `1.0.0-SNAPSHOT`、`2.14.1-jre` 等可能边界不准。
- 建议对 Maven 引入 **Maven ComparableVersion**（或 `io.github.zlika`: semver 库，Java 8 可用）作为 Phase 2 增强。

#### 4.4.6 置信度模型（写入扫描快照）

在 `project_components` / `component_vulnerabilities` 增加置信度字段，供 UI 排序与 CI 门禁：

**组件级 `resolution_confidence`**：

| 值 | 条件 |
|----|------|
| `high` | lock 或 Fat JAR `pom.properties` 解析出的精确版本 |
| `medium` | pom/gradle 声明且版本为字面量（非 `${}`） |
| `low` | 仅组件名、属性未解析、或来自 fallback 搜索 |
| `unresolved` | 有坐标无版本，不参与 CVE 匹配 |

**漏洞级 `match_confidence`**：

| 值 | 条件 |
|----|------|
| `high` | 有 affected 范围且 `isVersionAffected==true` |
| `medium` | 有 affected 但区间解析不完整（仅 versions 列表无 ranges） |
| `low` | 无 affected_versions，保守命中 |
| `not_applicable` | 版本已证不在影响范围内（不应入库，仅审计日志） |

CI 门禁默认只统计 `match_confidence in (high, medium)` 且 `resolution_confidence != low`。

#### 4.4.7 漏报与情报库质量

| 措施 | 说明 |
|------|------|
| 本地库 + OSV 回退 | 已有；扫描时对本地未命中包再走 OSV query |
| 生态对齐 | 提取器 `ecosystem` 与 `vuln.intel.sync.ecosystems` 一致 |
| 新鲜度 | `stale` 时 warning，不阻断但降低结论可信度 |
| 包名不一致 | Phase 2：CPE/GAV 映射表；MVP 依赖 OSV 生态包名 |

#### 4.4.8 可选增强：可达性（Phase 3，非 MVP）

静态 SCA 不报「漏洞代码是否被调用」。若要降低 FP：

- **Reachability**：结合 Neo4j 调用图，标记 `component_vulnerabilities.reachable`（依赖 jar 中类是否被项目代码引用）。
- 工作量大，与 SAST 调用图复用；**不作为 MVP 准确性前置条件**。

#### 4.4.9 准确性验证（Golden Projects）

维护 `backend/src/test/resources/sca-golden/` 固定样例：

| 样例 | 期望 |
|------|------|
| `log4j-2.14-fat.jar` | 命中 log4j-core CVE-2021-44228，`confidence=high` |
| `log4j-2.17-fat.jar` | 不命中 44228 |
| `pom-with-property-unresolved.zip` | 组件列出但 `unresolved`，无 CVE |
| `npm-with-lock.zip` | 传递依赖版本与 lock 一致 |

CI 跑 `ScaAccuracyIntegrationTest`，与 Syft+Grype 或 OSV-Scanner 输出 diff（允许已知差异文档化）。

#### 4.4.10 配置项（准确性相关）

```properties
# 无版本组件是否跳过 CVE 匹配（建议 true）
scan.component.require-resolved-version=true
# 是否排除 test scope
scan.component.include-test-scope=false
# 无 affected 范围是否仍报（false=不报，降低 FP；true=低置信度报）
scan.component.report-unknown-affected=true
# 依赖来源优先级（逗号分隔）
scan.component.source-priority=lock,runtime-lib,manifest
```

### 4.5 多语言 / 多生态支持

> 此处「多语言」指 **编程语言及其包管理生态**（Java/Maven、Node/npm 等），非 UI 国际化。

#### 4.5.1 总体策略

- **架构**：`DependencyExtractor` 按生态插件化；`project_components.ecosystem` 与 OSV 生态名对齐；**同一项目可混合多种生态**（如 Java 后端 + 前端 `package-lock.json`）。
- **路由**：读取 `ProjectConfig.language` 决定**默认可选解析器链**，同时**扫描制品内所有识别的 lock/manifest**（不因 language=Java 而忽略 `package.json`）。
- **与 SAST 分离**：SAST 已支持多语言（内置引擎 / CodeQL）；**组件 SCA 生态能力独立演进**，二者仅在同一 `audit_task` 下汇总展示。

#### 4.5.2 支持矩阵（设计目标 vs 现状）

| 语言/栈 | 包管理生态 | 依赖提取（项目扫描） | 漏洞库本地同步 | 在线 OSV | 说明 |
|---------|------------|----------------------|----------------|----------|------|
| **Java** | Maven | **Phase 1 MVP**（pom + Fat JAR） | ✅ Maven | ✅ | 主路径 |
| Java | Gradle | Phase 2（gradle + lockfile） | ⚠️ 复用 Maven 坐标部分组件 | ✅ | OSV 有 Gradle 生态，需单独解析器 |
| **JavaScript/TS** | npm | Phase 2（`package-lock.json`） | ✅ npm | ✅ | 组件风险页已支持 |
| Python | PyPI | Phase 2（`requirements.txt` / lock） | ❌ 需扩展 sync | ✅ | 需 `vuln.intel.sync.ecosystems` 增 PyPI |
| Go | Go | Phase 2（`go.mod` / `go.sum`） | ❌ 需扩展 sync | ✅ | 同上 |
| .NET | NuGet | Phase 3 | ❌ | ✅ | 需 NuGet 解析 + OSV 生态 |
| Rust | crates.io | Phase 3 | ❌ | ✅ | 需 `Cargo.lock` 解析 |

**当前已实现（组件风险页，非流水线）**：仅 **Maven + npm** 查询与漏洞库同步（`vuln.intel.sync.ecosystems=Maven,npm`）。

**Phase 1 项目扫描 SCA**：仅 **Java/Maven**（含 Spring Boot Fat JAR）；其他生态制品可扫但不产出组件 CVE，或 `componentScan.status=partial` + warning「当前生态尚未支持自动 SCA」。

#### 4.5.3 混合项目（Monorepo）

同一 ZIP 内可同时存在多种 manifest，提取器**并行识别、合并去重**：

```
repo.zip
├── backend/pom.xml          → Maven 依赖
├── frontend/package-lock.json → npm 依赖
└── service/go.mod           → Phase 2 起支持
```

`resultSummary.componentScan` 按生态拆分计数：

```json
"byEcosystem": { "Maven": 62, "npm": 24 }
```

#### 4.5.4 扩展新生态 checklist

新增一种生态时需同时交付：

1. `XxxLockParser` / manifest 解析器  
2. `PackageCoordinateNormalizer` 该生态规则  
3. `vuln.intel.sync.ecosystems` 与 OSV bucket 名对齐  
4. Golden 样例 + 准确性测试  
5. 前端组件列表 / 组件风险页生态 Tag（若尚未存在）

#### 4.5.5 配置

```properties
# 启用的 SCA 生态（空=全部已注册解析器）
scan.component.ecosystems=Maven
# Phase 2 示例：scan.component.ecosystems=Maven,npm,PyPI
```

---

## 5. 组件漏洞库（Vuln Intel）

> 原稿仅在匹配流程中提及 `VulnIntelQueryService` / local-first，本节补充**全局漏洞情报库**与**项目扫描结果**的分工、现有能力与待扩展点。

### 5.1 两层数据模型

| 层级 | 表 / 模块 | 职责 | 生命周期 |
|------|-----------|------|----------|
| **全局情报库** | `vuln_intel_entries`、`cve_metadata` | 存储 OSV/NVD 同步的「某生态 + 某包 + 某漏洞」知识 | 管理员同步/导入，全项目共享 |
| **同步任务** | `vuln_intel_sync_runs` | 记录 sync / import / nvd_enrich 任务进度与结果 | 运维审计 |
| **项目扫描快照** | `project_components`、`component_vulnerabilities`（新增） | 某次 `audit_task` 从制品提取的依赖 + 命中结论 | 随项目扫描覆盖/切换 |

**原则**：项目扫描**读取**情报库、**写入**快照；**不**把 OSV 全量数据复制进项目表，仅保存 `vuln_id`、严重度、摘要等展示字段及可选 `intel_entry_id` 溯源。

```mermaid
flowchart LR
  subgraph global [全局情报库 运维维护]
    OSV[OSV all.zip]
    NVD[NVD API]
    VIE[(vuln_intel_entries)]
    CVE[(cve_metadata)]
    OSV --> VIE
    NVD --> CVE
    CVE -.->|enrich cvss| VIE
  end

  subgraph scan [项目扫描 用户触发]
    DEPS[依赖清单]
    MATCH[批量匹配 + 版本过滤]
    PC[(project_components)]
    CV[(component_vulnerabilities)]
    DEPS --> MATCH
    VIE --> MATCH
    MATCH --> PC
    MATCH --> CV
  end
```

### 5.2 现有能力（可直接复用）

**存储**（`schema.sql`）：

- `vuln_intel_entries`：`ecosystem`、`package_name`、`osv_id`、`cve_ids`、`severity`、`affected_versions`、`cvss_score`、`primary_cve` 等；索引 `(ecosystem, package_name)` + FULLTEXT。
- `vuln_intel_sync_runs`：同步/导入/NVD enrichment 任务记录。
- `cve_metadata`：NVD CVSS 与描述缓存。

**同步与运维**（`backend/.../vulnintel/`）：

| 能力 | 入口 | 说明 |
|------|------|------|
| 在线 OSV 同步 | `POST /api/vuln-intel/sync` | 从 GCS 拉取生态 zip（默认 Maven、npm），支持 `force` 全量、条件跳过未变更 |
| 离线导入 | `POST /api/vuln-intel/import` | 上传 OSV `all.zip`，适合内网 |
| NVD  enrichment | `POST /api/vuln-intel/enrich-nvd` | 补全 CVSS/严重度 |
| 定时同步 | `VulnIntelSyncScheduler` | 默认每周日 03:00（`vuln.intel.sync.scheduled-enabled`） |
| 状态查询 | `GET /api/vuln-intel/status` | 条目数、各生态最后成功时间、`stale` 过期标记 |

**查询**（组件风险页与扫描共用）：

- `VulnIntelQueryService`：`searchLocal` / `searchLocalByVulnId`，走 `VulnIntelEntryRepository.findByEcosystemAndPackageNameIn...`。
- `ComponentRiskServiceImpl`：`vuln.intel.local-first=true` 时优先本地；未命中且 `online-fallback=true` 时走 OSV REST + `ComponentRiskQueryCache`。
- 版本判定：`OsvAffectedVersionParser`、`ComponentVersionAdvisor`（与手动搜索一致）。

**前端**：

- `VulnIntelSyncContext` + `VulnIntelSyncBanner`：全局同步进度条。
- `ComponentRisk.tsx`：展示本地库状态、触发同步（管理员）、搜索结果 `dataSource: local|hybrid|online`。

**默认配置**（`application.properties`）：

```properties
vuln.intel.enabled=true
vuln.intel.local-first=true
vuln.intel.online-fallback=true
vuln.intel.sync.ecosystems=Maven,npm
vuln.intel.sync.stale-days=7
```

### 5.3 与项目扫描的集成要点

#### （1）查询模式差异 — 需新增批量 API

现有 `ComponentRiskService.search(keyword, ...)` 面向**人工模糊搜索**（前缀 / FULLTEXT / 包名解析）。项目扫描持有**精确坐标列表** `(ecosystem, packageName, version)`，应新增：

```java
// VulnIntelQueryService 扩展
BatchLookupResult lookupByDependencies(List<ResolvedDependency> deps);

// 内部：按 ecosystem 分组 → findByEcosystemAndPackageNameIn（已有 Repository）
//      → OsvAffectedVersionParser 过滤当前 version 是否受影响
//      → 未命中且 onlineFallback → queryOsvParallel（复用 ComponentRiskServiceImpl）
```

避免对 200 个组件各调一次 `search(keyword)`（重复 FULLTEXT、重复 OSV 请求）。

#### （2）生态覆盖对齐

| 依赖提取生态 | 漏洞库已同步 | MVP 行为 |
|--------------|--------------|----------|
| Maven | ✅ 默认同步 | 本地优先匹配 |
| npm | ✅ 默认同步 | 本地优先匹配 |
| PyPI / Go 等 | ❌ 未默认同步 | Phase 2：扩展 `vuln.intel.sync.ecosystems` + 提取器；MVP 仅 online OSV 或 warning |

提取器产出的 `ecosystem` 必须与 `vuln_intel_entries.ecosystem` 命名一致（如 `Maven` 而非 `maven`）。

#### （3）情报库新鲜度与空库

扫描开始前（`COMPONENT_SCAN` 入口）调用 `VulnIntelAdminService.getStatus()`：

| 条件 | 行为 |
|------|------|
| `!hasLocalData()` 且 `!onlineFallback` | `componentScan.status=skipped`，warning：「请先同步组件漏洞库」 |
| `stale=true`（超过 `stale-days` 未成功同步） | 继续扫描，`warnings` 追加「漏洞库已超过 N 天未更新」 |
| `syncing=true` | 不阻塞；读库与在线回退并行可用 |

`resultSummary.componentScan` 增加：

```json
"intelSnapshot": {
  "localEntries": 125000,
  "lastSuccessSyncAt": "2026-06-28T03:12:00",
  "stale": false,
  "dataSource": "hybrid"
}
```

#### （4）快照与情报库溯源

`component_vulnerabilities` 建议增加可选字段：

```sql
intel_entry_id BIGINT NULL COMMENT '关联 vuln_intel_entries.id，便于追溯',
data_source VARCHAR(16) COMMENT 'local|online|hybrid',
```

扫描时若命中本地条目，写入 `intel_entry_id`；仅在线 OSV 命中则为 NULL。后续情报库更新**不自动**改写历史快照（与 SAST 任务快照策略一致）。

#### （5）运维与扫描职责分离

- **漏洞库同步**：仍由管理员在组件风险页 / API 触发，**不**随每次项目扫描自动拉 OSV zip（体量大、耗时长）。
- **项目扫描**：只消费已入库情报 + 可选在线补洞；扫描任务与 `vuln_intel_sync_runs` **无强依赖**。

### 5.4 待扩展（漏洞库侧）

| 项 | 优先级 | 说明 |
|----|--------|------|
| `lookupByDependencies` 批量 API | P0 | 项目扫描核心路径 |
| 扫描前 intel 状态探测 + warning | P0 | 空库/过期可感知 |
| PyPI / Go 生态同步 | P1 | 与依赖提取 Phase 2 对齐 |
| `component_vulnerabilities.intel_entry_id` | P1 | 溯源与 diff |
| 按项目统计「情报库命中率」 | P2 | 运营：local vs online 比例 |

---

## 6. 漏洞匹配引擎

### 6.1 扩展 ComponentRiskService

新增批量接口，避免 N 次 HTTP 往返：

```java
// ComponentRiskService
ComponentScanResult scanProjectDependencies(
    Long projectId,
    Long auditTaskId,
    List<ResolvedDependency> dependencies
);
```

内部流程：

1. **去重**：`(ecosystem, packageName, version)` 唯一键。
2. **版本过滤**：对每个包调用现有 `OsvAffectedVersionParser` / `ComponentVersionAdvisor` 判断当前版本是否受影响。
3. **查询策略**（见 §5.3）：`VulnIntelQueryService.lookupByDependencies` 批量本地查 → 版本过滤 → 未覆盖包 `queryOsvParallel`。
4. **截断保护**：超出 `max-packages` 时截断并写 warning。
5. **输出**：`List<ComponentVulnFinding>`，字段对齐 `ComponentRiskFindingDTO`，附带 `dataSource` / `intelEntryId`。

### 6.2 与 SAST 漏洞表的关系

| 方案 | 做法 | 优点 | 缺点 |
|------|------|------|------|
| **A. 独立表（推荐 MVP）** | `project_components` + `component_vulnerabilities` | 模型清晰，不影响 SAST 逻辑 | 前端需双数据源 |
| **B. 统一写入 vulnerabilities** | `type=使用含有已知漏洞的组件`, `file=依赖来源` | 缺陷审计页零改动 | 污染 SAST 语义，无 call_graph |

**推荐**：MVP 用方案 A；在 `GET /api/defects` 或新建聚合 API 中合并展示计数。

---

## 7. 项目 ID、扫描任务与漏洞对应关系

> 原稿在新表上写了 `project_id` + `audit_task_id`，但未说明与现有 SAST 落库/查询规则如何对齐。本节补齐**实体关系、写入时机、读取规则、覆盖扫描**四块，保证组件漏洞与代码漏洞属于**同一次扫描快照**。

### 7.1 现有 SAST 模型（应对齐的基准）

```mermaid
erDiagram
    projects ||--o{ audit_tasks : has
    audit_tasks ||--o{ vulnerabilities : produces
    projects ||--o{ vulnerabilities : owns

    projects {
        bigint id PK
    }
    audit_tasks {
        bigint id PK
        bigint project_id FK
        string revision
        string engine
        string status
    }
    vulnerabilities {
        bigint id PK
        bigint project_id FK
        bigint audit_task_id FK
    }
```

**写入**（`SastRuleNeo4jEngine` / `CodeQlEngine`）：

- 流水线上下文 `ScanExecutionContext` 携带 `taskId` + `projectId`。
- 每条 SAST 漏洞经 `VulnerabilityService.addVulnerabilityReturnId(dto, auditTaskId)` 落库，**同时**设置 `project_id` 与 `audit_task_id`。

**读取**（`VulnerabilityServiceImpl`）：

| 调用方式 | 解析规则 |
|----------|----------|
| 仅传 `projectId` | 查该项目 **最近一条 `status=success` 的 audit_task** → `findByAuditTaskId(taskId)` |
| 传 `projectId` + `auditTaskId` | 直接按任务查，并校验 `vuln.projectId == projectId` |
| 无成功任务 | 降级 `findByProjectId`（历史兼容） |

**前端缺陷列表**（`GET /api/defects?projectId=`）只传 `projectId`，底层走 `getVulnerabilitiesByProjectId`，即**默认展示最新成功扫描任务的 SAST 漏洞**。

**覆盖扫描**（`overwrite=true`）：

- `prepareProjectRescan(projectId)` → `deleteByProjectId` **删除该项目全部 SAST 漏洞**（不按 task 分批删）。
- 新任务扫描完成后，漏洞仅带**新** `audit_task_id` 写回。

### 7.2 组件扫描应对齐的规则

**核心约束**：同一次 `POST /api/scan-tasks` 产生的 SAST 漏洞与组件漏洞，必须共享**同一个** `audit_task_id`。

```mermaid
sequenceDiagram
    participant API as POST /api/scan-tasks
    participant Task as audit_tasks
    participant Pipe as ScanPipelineWorker
    participant SAST as SAST 引擎
    participant COMP as ComponentScanEngine
    participant V as vulnerabilities
    participant PC as project_components
    participant CV as component_vulnerabilities

    API->>Task: 创建 task(id=T, project_id=P)
    Pipe->>SAST: executeForTask(ctx.taskId=T)
    SAST->>V: INSERT ... project_id=P, audit_task_id=T
    Pipe->>COMP: scan(ctx.taskId=T)
    COMP->>PC: INSERT ... project_id=P, audit_task_id=T
    COMP->>CV: INSERT ... project_id=P, audit_task_id=T
```

**落库字段（每条组件记录）**：

| 字段 | 来源 | 说明 |
|------|------|------|
| `project_id` | `ctx.getProjectId()` | 与 SAST 一致，便于按项目清理 |
| `audit_task_id` | `ctx.getTaskId()` | **快照主键**，与 SAST 同任务 |
| `component_id` | 本任务内 `project_components.id` | 组件漏洞归属具体依赖行 |

**外键建议**（`schema.sql` 补充）：

```sql
FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
FOREIGN KEY (audit_task_id) REFERENCES audit_tasks(id) ON DELETE CASCADE
```

### 7.3 查询 API 与 SAST 对称

新增 `ComponentScanQueryService`，**复制** `VulnerabilityServiceImpl` 的解析逻辑：

```java
// 伪代码：与 getVulnerabilitiesByProjectId 对称
List<ComponentVulnDTO> getByProjectId(Long projectId) {
    AuditTask latest = auditTaskRepo.findTopByProjectIdAndStatusOrderByEndTimeDesc(
        projectId, success).orElse(null);
    if (latest != null) {
        return repo.findByAuditTaskId(latest.getId());
    }
    return repo.findByProjectId(projectId); // 降级
}

List<ComponentVulnDTO> getByFilter(Long projectId, Long auditTaskId, ...) {
    if (auditTaskId != null) { /* 按任务 + 校验 projectId */ }
    /* 否则同 getByProjectId */
}
```

| API | 参数 | 对应 SAST 接口 |
|-----|------|----------------|
| `GET /api/defects?projectId=` | 最新成功任务的 SAST | 已有 |
| `GET /api/projects/{id}/components` | 同上，组件侧 | 新增 |
| `GET /api/projects/{id}/components?taskId=` | 指定历史任务 | 对齐导出 `VulnerabilityExportService` |
| `GET /api/defects?projectId=&taskId=`（可选扩展） | SAST + 组件 summary 同一 task | Phase 2 |

**缺陷审计聚合**：`componentSummary` 必须与 SAST `defects` 使用**同一** `audit_task_id` 解析结果，避免「代码漏洞是任务 A、组件漏洞是任务 B」的错配。

### 7.4 覆盖扫描与增量扫描

| 模式 | SAST 现状 | 组件扫描应对齐 |
|------|-----------|----------------|
| `overwrite=true` | `deleteByProjectId` 删全部 SAST | PREPARE 阶段增加 `deleteComponentFindingsByProjectId(projectId)`（删 `project_components` + `component_vulnerabilities`） |
| `overwrite=false` | 旧漏洞保留，新 task 追加 | 组件结果同样追加；列表仍只展示**最新 success 任务** |
| 任务失败 | 不写 COMPLETED，漏洞可能半写入 | 组件阶段软失败：要么同事务回滚，要么仅 success 任务对外可见（与 P0 快照一致） |

**注意**：当前 SAST 在 `overwrite=true` 时按 **projectId 全删**，而非按 task 删历史快照；组件侧应保持一致，避免项目下残留旧 task 的组件数据。

### 7.5 与全局漏洞库的区别

| 维度 | `vuln_intel_entries` | `component_vulnerabilities` |
|------|----------------------|----------------------------|
| 绑定 project | ❌ 全局共享 | ✅ `project_id` |
| 绑定扫描任务 | ❌ | ✅ `audit_task_id` |
| 含义 | 「世界上某包某 CVE 是否存在」 | 「**本项目本次扫描**某依赖是否命中某 CVE」 |

同一 `vuln_id`（如 `CVE-2021-44228`）可在情报库只有一条，但在多个项目的多次扫描快照中各有一条 `component_vulnerabilities` 记录。

### 7.6 实现检查清单

- [ ] `ComponentScanEngine.scan(ctx)` 必须使用 `ctx.getTaskId()` / `ctx.getProjectId()`，禁止只写 projectId。
- [ ] `prepareProjectRescan` 扩展清理组件表（与 SAST 同生命周期）。
- [ ] 查询层提供 `findByAuditTaskId` +「最新 success 任务」解析，与 `VulnerabilityServiceImpl` 一致。
- [ ] `GET /api/defects` 的 `componentSummary` 与 `defects` 共用同一 task 解析。
- [ ] 导出/CI 门禁支持 `taskId` 参数时，SAST 与组件结果均可按同一 task 导出（Phase 2）。

---

## 8. 数据模型

### 8.1 新表（项目扫描快照，与 vuln_intel_* 分离）

```sql
-- 项目组件清单（按任务快照）
CREATE TABLE project_components (
    id              BIGINT PRIMARY KEY AUTO_INCREMENT,
    project_id      BIGINT NOT NULL,
    audit_task_id   BIGINT NOT NULL,
    ecosystem       VARCHAR(32) NOT NULL,
    package_name    VARCHAR(255) NOT NULL,
    version         VARCHAR(64),
    scope           VARCHAR(32),
    source_path     VARCHAR(512),
    direct          BOOLEAN DEFAULT TRUE,
    version_resolved BOOLEAN DEFAULT TRUE COMMENT '版本是否已可靠解析',
    resolution_confidence VARCHAR(16) COMMENT 'high|medium|low|unresolved',
    resolution_source VARCHAR(32) COMMENT 'lock|runtime-lib|manifest|tree',
    detected_time   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (audit_task_id) REFERENCES audit_tasks(id) ON DELETE CASCADE,
    INDEX idx_pc_project_task (project_id, audit_task_id),
    UNIQUE KEY uk_pc_task_pkg (audit_task_id, ecosystem, package_name, version)
);

-- 组件漏洞发现
CREATE TABLE component_vulnerabilities (
    id              BIGINT PRIMARY KEY AUTO_INCREMENT,
    project_id      BIGINT NOT NULL,
    audit_task_id   BIGINT NOT NULL,
    component_id    BIGINT NOT NULL,
    vuln_id         VARCHAR(64) NOT NULL,      -- CVE/GHSA/OSV ID
    severity        VARCHAR(20),
    summary         TEXT,
    cvss_score      DECIMAL(4,2),
    affected_versions TEXT,
    details_url     VARCHAR(512),
    intel_entry_id  BIGINT NULL COMMENT '关联 vuln_intel_entries.id',
    data_source     VARCHAR(16) COMMENT 'local|online|hybrid',
    match_confidence VARCHAR(16) COMMENT 'high|medium|low',
    match_status    VARCHAR(32) DEFAULT 'matched' COMMENT 'matched|skipped_no_version|unknown_affected',
    status          VARCHAR(20) DEFAULT 'open',
    detected_time   TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    FOREIGN KEY (audit_task_id) REFERENCES audit_tasks(id) ON DELETE CASCADE,
    FOREIGN KEY (component_id) REFERENCES project_components(id) ON DELETE CASCADE,
    INDEX idx_cv_project_task (project_id, audit_task_id),
    UNIQUE KEY uk_cv_task_vuln (audit_task_id, component_id, vuln_id)
);
```

### 8.2 resultSummary 扩展

```json
{
  "ruleGroupCount": 12,
  "totalVulnerabilities": 1271,
  "componentScan": {
    "enabled": true,
    "status": "success",
    "totalComponents": 86,
    "vulnerableComponents": 5,
    "totalComponentVulns": 12,
    "warnings": ["截断至 200 个组件"],
    "dataSource": "hybrid",
    "intelSnapshot": {
      "localEntries": 125000,
      "lastSuccessSyncAt": "2026-06-28T03:12:00",
      "stale": false
    }
  }
}
```

### 8.3 清理策略

`overwrite=true` 时，在 PREPARE 阶段除清理 SAST 漏洞外，同步删除该项目**上一任务**的组件快照（或仅保留最新成功任务的组件数据，与漏洞视图切换策略一致）。

---

## 9. API 设计

### 9.1 扫描任务（扩展）

```http
POST /api/scan-tasks
{
  "projectId": 1,
  "overwrite": true,
  "skipComponentScan": false
}
```

### 9.2 组件结果查询（新增）

```http
GET /api/projects/{projectId}/components?taskId={optional}
```

响应示例：

```json
{
  "total": 86,
  "vulnerableCount": 5,
  "vulnCount": 12,
  "components": [
    {
      "id": 1,
      "ecosystem": "Maven",
      "packageName": "org.apache.logging.log4j:log4j-core",
      "version": "2.14.0",
      "vulnCount": 2,
      "maxSeverity": "CRITICAL",
      "findings": []
    }
  ],
  "warnings": []
}
```

### 9.3 缺陷审计聚合（扩展）

```http
GET /api/defects?projectId=1
```

在现有响应中增加：

```json
{
  "total": 1271,
  "byType": {},
  "defects": [],
  "componentSummary": {
    "totalComponents": 86,
    "totalComponentVulns": 12
  }
}
```

---

## 10. 前端改造

### 10.1 扫描进度 UI

扩展 `frontend/src/utils/scanTaskProgress.ts`：

- 新增 stage 映射：`COMPONENT_SCAN → [3/3] 组件漏洞扫描（${pct}%）`
- 或保持 `[2/2]`，在 SAST 完成后显示子文案

`CodeAuditPage` 成功消息扩展：

```
扫描完成：发现 1271 个代码缺陷，86 个组件中有 5 个存在已知漏洞（共 12 条）
```

### 10.2 缺陷审计页

`DefectAuditContent.tsx` 概览区接入真实数据，替换硬编码「组件 0 / 漏洞 0」。

新增 Tab 或在「项目漏洞列表」旁增加 **「组件漏洞」** 子页，复用 `ComponentRisk.tsx` 的 Table/Tag 样式。

### 10.3 组件风险页与漏洞库联动

- 扫描结果页若 `intelSnapshot.stale` 或本地库为空，展示与 `VulnIntelSyncBanner` 一致的提示，引导管理员同步（不阻断查看 SAST 结果）。
- 组件行「查看详情」跳转组件风险页，预填 `keyword` / `version`。

扫描结果中的组件行增加「在组件风险页查看」链接，带 `?keyword=log4j&ecosystem=Maven&version=2.14.0` 预填搜索。

---

## 11. 失败处理与性能

| 场景 | 策略 |
|------|------|
| 无 pom.xml / lock 文件 | 尝试 Fat JAR 清单；仍无则 `componentScan.status=skipped`，warning 提示 |
| **本地漏洞库为空** | `onlineFallback=true` 时全走 OSV；否则 skipped +「请先同步漏洞库」 |
| **漏洞库过期（stale）** | 继续扫描，resultSummary / UI warning |
| OSV 超时/限流 | 单包失败跳过，汇总 warning；本地库命中仍可用 |
| 组件数过多 | 截断 + warning，优先 direct 依赖 |
| 与 SAST 并行（Phase 2） | SAST 与 COMPONENT_SCAN 同时跑，PERSIST 等待两者 Future |
| 离线环境 | `onlineFallback=false` 时仅本地库；**必须先** `POST /api/vuln-intel/import` 导入 OSV 包 |

**性能预估**（86 个 Maven 组件，local-first + 4 并行 OSV）：约 30–90 秒，可接受作为扫描第三步。

---

## 12. 分阶段实施计划

### Phase 1 — MVP（1–2 迭代）

- [ ] `DependencyExtractor`：Maven pom + Spring Boot Fat JAR，**来源优先级 lock > runtime-lib > manifest**（§4.4.2）
- [ ] `PackageCoordinateNormalizer` + **无版本跳过匹配**（§4.4.4–4.4.5）
- [ ] 扫描结果写入 `resolution_confidence` / `match_confidence`（§4.4.6）
- [ ] `VulnIntelQueryService.lookupByDependencies`（批量精确匹配，复用 `vuln_intel_entries`）
- [ ] `ComponentScanEngine` + 批量 `ComponentRiskService`（local-first + OSV 回退）
- [ ] `prepareProjectRescan` 同步清理组件表（§7.4）
- [ ] `ComponentScanQueryService`：与 `VulnerabilityServiceImpl` 相同的 projectId / taskId 解析
- [ ] 新表 + `ScanPipelineWorker` 集成 + 软失败
- [ ] `GET /api/projects/{id}/components`
- [ ] 扫描前 intel 状态探测（空库 / stale warning）
- [ ] `GET /api/defects` 的 `componentSummary` 与 SAST 共用同一 `audit_task_id`（§7.3）

### Phase 2 — 生态扩展与准确性提升

- [ ] Gradle、npm、Python 解析器 + lock 优先
- [ ] Maven `dependency:tree` / Resolver 传递依赖展开（§4.4.3）
- [ ] `ComparableVersion` 或等价 semver 库替换简化比较（§4.4.5）
- [ ] Golden 样例 + `ScaAccuracyIntegrationTest`（§4.4.9）
- [ ] 扩展 `vuln.intel.sync.ecosystems`（PyPI、Go 等）
- [ ] `component_vulnerabilities.intel_entry_id` 溯源
- [ ] 组件漏洞独立 Tab + 导出 CSV
- [ ] 与 CI 门禁集成（高危组件数阈值）

### Phase 3 — 治理闭环与可达性

- [ ] 组件漏洞 status / 误报 / 风险接受（对齐 P1-2）
- [ ] 跨版本 diff（新增/修复组件漏洞）
- [ ] 可选：Neo4j **可达性**标注，降低未使用依赖的 FP（§4.4.8）
- [ ] 可选：写入 `vulnerabilities` 统一 AI 审计队列

---

## 13. 关键改动文件清单

| 层级 | 文件 | 改动 |
|------|------|------|
| 流水线 | `ScanStage.java`, `ScanPipelineWorker.java`, `ScanPipelineResult.java` | 新增阶段与汇总 |
| 后端核心 | `component/DependencyExtractor.java`, `ComponentScanEngine.java` | 新建 |
| **漏洞库** | `VulnIntelQueryService.java`, `VulnIntelEntryRepository.java` | 批量 lookup API |
| 服务 | `ComponentRiskServiceImpl.java`, `VulnIntelAdminService.java` | 批量 scan + 扫描前状态 |
| 持久化 | `ComponentPersistenceService.java`, `ComponentScanQueryService.java`, `schema.sql` | 落库 + 查询与 SAST 对称 |
| 清理 | `SastRuleNeo4jEngine.prepareProjectRescan` | 扩展删除组件快照 |
| API | `ComponentScanController.java`, `DefectController` | 查询接口 |
| 前端 | `scanTaskProgress.ts`, `CodeAuditPage.tsx`, `DefectAuditContent.tsx` | 进度与展示 |
| 配置 | `application.properties` | `scan.component.*`（与现有 `vuln.intel.*` 协同） |

---

## 14. 验收标准

1. 上传含 `pom.xml` 的 Spring Boot 项目，**本地漏洞库已同步 Maven 生态**时，自动化审计完成后缺陷审计概览显示非零组件/漏洞数。
2. 已知漏洞组件（如旧版 log4j-core）出现在组件漏洞列表，severity 与 `vuln_intel_entries` / OSV 一致。
3. 本地库为空且 `online-fallback=false` 时，组件阶段 skipped 并提示同步；SAST 仍 success。
4. 组件阶段 OSV 不可用时，本地已同步条目仍可命中；`resultSummary.componentScan.status=partial`。
5. `overwrite=true` 重扫后，组件快照与 SAST 漏洞同步更新，无脏数据。
6. `resultSummary.componentScan.intelSnapshot` 正确反映同步时间与 stale 状态。
7. **同一 `audit_task_id` 下**，SAST `vulnerabilities` 与 `component_vulnerabilities` 均可查到；`GET /api/defects?projectId=` 与组件列表解析到**同一最新 success 任务**。
8. 指定 `taskId` 查询时，组件结果与 SAST 导出接口行为一致（任务须 `success`，且 `projectId` 匹配）。
9. **SCA 准确性**：log4j-core **2.14.x** Fat JAR 命中 CVE-2021-44228（`match_confidence=high`）；**2.17.x** 不命中。
10. 含 `${property}` 未解析版本的 pom **不产生** CVE 命中，组件标记 `version_resolved=false`。
11. CI 门禁仅统计 `match_confidence ∈ {high, medium}` 且 `resolution_confidence ≠ low` 的组件漏洞。
