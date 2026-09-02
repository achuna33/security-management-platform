# SCA 多语言组件分析能力评估

评估日期：2026-07-28

## 结论

当前 SCA 已具备较完整的多语言组件识别能力，覆盖 Java/Maven、Node.js/npm、Python/PyPI、PHP/Composer、Go Modules、Rust/Cargo、RubyGems、.NET/NuGet、Dart/Flutter Pub、CocoaPods，以及 Syft/CycloneDX SBOM 输入。整体能力已经从单一 Java 组件扫描扩展为“多语言清单解析 + 可选 Syft 增强 + 本地 OSV 漏洞情报匹配 + SBOM 快照沉淀”的体系。

当前最强的是 Java/Maven 与主流 lock 文件场景；对 package manifest 中无精确版本、动态版本、workspace/monorepo 复杂解析的支持属于中等可信度；对二进制专有锁文件和依赖求解能力有限，仍依赖 lock 文件或 Syft 作为补充。

## 扫描链路

```mermaid
flowchart LR
    A["扫描制品/源码目录"] --> B["DependencyExtractor"]
    B --> C["清单文件解析器"]
    B --> D["JAR/WAR/EAR/AAR 运行时库解析"]
    B --> E["可选 Syft CLI"]
    C --> F["ResolvedDependency"]
    D --> F
    E --> F
    F --> G["ComponentScanEngine"]
    G --> H["本地/在线漏洞情报匹配"]
    H --> I["project_components"]
    H --> J["component_vulnerabilities"]
    I --> K["SBOM 发布"]
    J --> K
    K --> L["sbom_documents / sbom_components / summary"]
```

核心入口与职责：

- `ComponentScanEngine`：控制 SCA 阶段开关、依赖提取、漏洞匹配、落库、可达性标注。
- `DependencyExtractor`：遍历目录/压缩包，识别依赖清单、Java 归档、可选 Syft 输出，并去重合并。
- `PolyglotManifestParser`：Node/Python/PHP/Go/Rust/Ruby/.NET/Pub/CocoaPods 等多语言路由。
- `JavaBuildManifestParser`：Maven/Gradle/Ivy/SBT/Bazel/SBOM 等 Java 生态路由。
- `ComponentPersistenceService`：写入组件与漏洞结果。
- `SbomBuildService`：将成功扫描结果发布为系统级 SBOM 快照，供组件涉及系统查询快速响应。

## 多语言能力矩阵

| 生态 | 支持文件/来源 | 当前能力 | 可信度 |
| --- | --- | --- | --- |
| Java / Maven | `pom.xml`、`gradle.lockfile`、`build.gradle`、`build.gradle.kts`、`libs.versions.toml`、`ivy.xml`、`build.sbt`、`MODULE.bazel`、`WORKSPACE(.bazel)`、`maven_install.json`、Maven lock JSON、JAR/WAR/EAR/AAR、Syft/CycloneDX | 支持 Maven 坐标、父 POM 属性继承、Gradle 版本目录、Bazel Maven 安装、运行时 JAR 解析；WAR/WEB-INF/lib 可识别 | 高 |
| Node.js / npm | `package-lock.json`、`npm-shrinkwrap.json`、`yarn.lock`、`pnpm-lock.yaml`、`bun.lock`、`package.json` | lock 文件可解析精确版本；`package.json` 可识别固定版本依赖；支持 npm scoped package | 高 |
| Python / PyPI | `requirements*.txt`、`poetry.lock`、`Pipfile.lock`、`Pipfile`、`pyproject.toml` | pin/lock 场景支持较好；manifest 中范围版本会降低准确性，默认要求已解析版本时可能跳过 | 中高 |
| PHP / Composer | `composer.lock`、`composer.json` | lock 文件可提取 runtime/dev；manifest 仅在版本明确时可靠 | 中高 |
| Go Modules | `go.mod`、`go.sum` | 支持 require、replace 部分版本修正、go.sum 去重 | 中高 |
| Rust / Cargo | `Cargo.lock`、`Cargo.toml`、workspace dependencies | lock 文件可靠；Cargo.toml 支持直接版本与 workspace 引用 | 中高 |
| Ruby / RubyGems | `Gemfile.lock`、`Gemfile` | lock 文件可靠；Gemfile 支持精确版本 | 中 |
| .NET / NuGet | `packages.lock.json`、`project.assets.json`、`.csproj`、`packages.config` | 支持 lock/assets 与 PackageReference；复杂 MSBuild 条件属性未做完整求值 | 中高 |
| Dart / Flutter | `pubspec.lock` | 支持 hosted 包、direct/dev scope | 中 |
| iOS / CocoaPods | `Podfile.lock` | 支持 PODS 段版本识别 | 中 |
| SBOM 输入 | Syft JSON、CycloneDX JSON、可选 Syft CLI | 可直接解析 PURL；Syft CLI 默认关闭，可作为跨生态补充 | 中高 |

## 文件识别范围

依赖文件候选由 `ArtifactPathNormalizer.isDependencyManifest` 与 `DependencyExtractor.isExtractionCandidate` 共同决定，当前可识别：

- Java：`pom.xml`、`build.gradle`、`build.gradle.kts`、`gradle.lockfile`、`libs.versions.toml`、`ivy.xml`、`build.sbt`、`*.sbt`、`MODULE.bazel`、`WORKSPACE`、`WORKSPACE.bazel`、`maven_install.json`、`lockfile.json`、`dependency-lock.json`、`dependencies-lock.json`、`pom.lock.json`
- Node：`package.json`、`package-lock.json`、`npm-shrinkwrap.json`、`yarn.lock`、`pnpm-lock.yaml`、`bun.lock`
- Python：`requirements*.txt`、`poetry.lock`、`Pipfile.lock`、`Pipfile`、`pyproject.toml`
- PHP：`composer.lock`、`composer.json`
- Go：`go.mod`、`go.sum`
- Rust：`Cargo.lock`、`Cargo.toml`
- Ruby：`Gemfile.lock`、`Gemfile`
- .NET：`packages.lock.json`、`project.assets.json`、`packages.config`、`*.csproj`
- Pub/CocoaPods：`pubspec.lock`、`Podfile.lock`
- SBOM：`*syft*.json`、`syft.json`、`cyclonedx.json`、`*.cdx.json`、`bom.json`、`sbom.json`
- 运行时归档：`.jar`、`.war`、`.ear`、`.aar`

## 版本解析与准确性策略

当前 `ResolvedDependency` 会记录：

- `ecosystem`：归一化为 OSV 生态，如 `Maven`、`npm`、`PyPI`。
- `packageName`：包坐标，Maven 使用 `groupId:artifactId`。
- `version`：解析出的版本。
- `scope`：如 `runtime`、`compile`、`test`、`dev`。
- `direct`：直接/间接依赖标记。
- `versionResolved`：是否为已解析版本。
- `resolutionConfidence`：`high`、`medium`、`low`、`unresolved`。
- `resolutionSource`：`lock`、`sbom`、`runtime-lib`、`manifest`。

合并优先级为：`lock` > `sbom` > `runtime-lib` > `manifest`。因此同一组件同时出现在 manifest 和 lock 中时，会优先保留更可信的 lock/SBOM 结果。

默认配置 `scan.component.require-resolved-version=true`，无版本或动态版本组件会跳过漏洞匹配，以减少误报。默认 `scan.component.include-test-scope=false`，测试依赖不会进入最终漏洞匹配。

## SBOM 与查询能力

当前系统级 SBOM 能力包括：

- 扫描成功后可自动发布 SBOM：`sbom.publish-on-scan-success=true`。
- 启动时可补偿当前 SBOM：`sbom.backfill-on-startup=true`。
- 组件涉及系统搜索时可按需构建缺失 SBOM。
- 全系统搜索默认不做重型制品解析补扫，避免系统多时搜索被拖慢。
- 搜索结果默认上限：`sbom.search-result-max-rows=1000`。
- 导出结果默认上限：`sbom.search-export-max-rows=10000`。

SBOM 查询已经能按组件名、生态、系统过滤，并在前端通过精确 `packageName` 候选减少模糊查询范围。

## 漏洞情报匹配能力

漏洞情报默认配置为本地优先：

- `vuln.intel.enabled=true`
- `vuln.intel.local-first=true`
- `vuln.intel.online-fallback=false`

同步生态包括：

`Maven,npm,PyPI,Packagist,Go,crates.io,RubyGems,NuGet,Pub,CocoaPods`

这与当前多语言组件识别生态基本一致，说明“组件提取”和“漏洞匹配”两端的生态覆盖是对齐的。

## 资源与容量控制

当前已有以下保护：

- 单个依赖清单条目读取上限：50 MB。
- 依赖清单总读取预算：256 MB。
- 默认最大组件数：`scan.component.max-packages=500`，代码硬上限 5000。
- Java 归档递归解析默认深度：`scan.component.jar-unpack-max-depth=3`。
- SCA 失败默认 fail-soft，不阻断整体扫描。
- 组件扫描阶段线程数与队列有独立配置。
- 系统级 SBOM 搜索有构建上限、结果上限和导出上限。

## 测试证据

已有测试覆盖：

- `PolyglotScaExtractionTest`：覆盖 Yarn、requirements、Composer、Cargo、Gemfile、NuGet、Pyproject、Go、CsProj、packages.config、Pipfile、Yarn Berry、project.assets.json、Pub、CocoaPods 等场景。
- `JavaScaUniversalExtractionTest`：覆盖 WAR/WEB-INF/lib、JAR manifest、Bazel、Maven lock、Syft JSON、Gradle、Ivy。
- 独立 parser 测试：`MavenPomParserTest`、`GradleBuildParserTest`、`GradleLockParserTest`、`NpmLockParserTest`、`PnpmLockParserTest`、`BunLockParserTest`、`PoetryLockParserTest`、`ComposerLockParserTest`、`PodfileLockParserTest`、`PubspecLockParserTest`、`PurlCoordinateParserTest` 等。

整体看，核心生态均有单元测试或集成式提取测试支撑。

## 当前短板

1. 动态版本与依赖求解能力有限

   SCA 当前主要是“解析已有清单/锁文件”，并不完整执行 npm/pip/maven/gradle/dotnet/cargo 等包管理器求解。没有 lock 文件时，manifest 中的版本范围、变量、条件依赖会降低准确性。

2. 二进制或专有锁文件支持不完整

   `bun.lockb` 明确提示暂不支持，需要 `bun.lock`；部分生态的专有格式如果没有文本清单或 SBOM，识别能力有限。

3. CycloneDX 无 PURL 时生态推断偏保守

   CycloneDX 解析优先使用 PURL；无 PURL 且无 group/name 时会倾向 npm 或 Maven 推断，复杂跨生态 SBOM 可能需要增强字段映射。

4. .NET MSBuild 条件求值不足

   `.csproj` 支持 PackageReference，但复杂 `PropertyGroup`、条件 target framework、Directory.Packages.props 集中版本管理尚未看到完整支持。

5. Python 生态复杂源支持有限

   requirements/pyproject/Pipfile 支持基础场景；extras、环境标记、约束文件组合、poetry group 的完整语义仍可能存在遗漏。

6. Go/Rust workspace 支持为启发式

   Go replace 与 Cargo workspace 已有基础处理，但复杂 monorepo、多模块、多 target 条件下仍需要更多样本验证。

## 建议优先级

P0：补齐验收基线

- 建立一组多语言样例仓库/制品，覆盖每种生态的 lock、manifest、workspace、无版本、动态版本、dev/test 依赖。
- 输出固定 golden 组件清单，作为回归测试基准。

P1：增强高价值生态

- .NET：支持 `Directory.Packages.props`、`PackageVersion`、条件 TargetFramework。
- Python：增强 `pyproject.toml` 的 Poetry/PEP 621 group、extras、markers 解析。
- Node：增强 `package.json` workspace 与 monorepo root/member 关系。

P1：提升 SBOM 互操作

- CycloneDX 无 PURL 时按 `bom-ref`、`externalReferences`、`properties` 做更准确生态推断。
- 支持 SPDX JSON 作为输入。

P2：运行时增强

- 在离线包内明确内置 Syft 或提供安装检查，让 `scan.component.syft.enabled` 可稳定开启。
- 增加 SCA 提取指标：按生态组件数、解析来源分布、未解析版本数、跳过原因分布。

## 验收建议

建议以“解析覆盖率”和“漏洞匹配闭环”两个维度验收：

- 每个生态至少 1 个 lock 文件样例，期望组件名、版本、生态、scope 均正确。
- 每个生态至少 1 个 manifest 文件样例，验证动态版本/无版本是否被合理标记或跳过。
- Java 需额外验收 WAR/EAR/JAR 运行时库解析。
- SBOM 需验收 Syft JSON 与 CycloneDX JSON。
- 对每个生态选取一个已知漏洞组件，确认可从组件提取进入漏洞匹配并落库。

