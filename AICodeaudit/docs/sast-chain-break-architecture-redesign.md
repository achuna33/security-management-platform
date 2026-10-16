# SAST 断链方案架构重构

> 状态：Phase 0-3 已完成，Phase 4 待实施（按既定顺序仍为最后，须待 Phase 0-3 实战检验后启动）
> 创建日期：2026-08-27
> 目标：从「每发现一个断链场景就补一个局部 patch」换成「统一模型 + 各层复用」的架构，从根上减少同类 bug 复发的概率。

## 背景

`docs/sast-chain-break-remediation-todo.md` 记录的 10 个断链修复项全部标记「已完成」，但在同一套代码上又独立发现并修复了两个新的断链 bug：

1. `MethodCallGraphGenerator.matchingDeclaredMethods` 的重载消歧过滤误杀唯一候选。
2. AI 审计补码链路的 JNI 装箱/原始类型不一致导致 `OrderUtil.<init>` 查找失败（`Ljava/lang/Boolean;` vs `Z`）。

这说明过去的修复方式治标不治本：真正的病灶是全链路里**没有一个统一的方法签名/描述符模型**，也**没有一个统一的 Neo4j 调用路径查询构建器**，导致同一类逻辑在多处被独立、不一致地重复实现，新 bug 会持续从这些"缝隙"里冒出来。

### 证据

- **方法签名/JVM 描述符解析逻辑独立实现 ≥3 处，且已经互相 drift：**
  - `utils/MethodCallGraphGenerator.java`：`toJvmType`/`inferArgJvmType`/`buildCalledMethodKey` 等（1778-2620 行），直接从 JavaParser AST 节点手搓描述符，含大量泛型/数组/builder 模式启发式推断。
  - `audit/ai/CallChainSignatureUtils.java`：`convertTypeToJni`/`resolveJavaType`/`generateFullJvmKey`/`parseParameterTypesFromSignature`（含正确处理泛型逗号的 `splitSourceParameters`），以及 `allLookupKeys`/`unboxJniDescriptors`。
  - `audit/cpg/CPGFlowService.java`：**自己私有的一套** `convertTypeToJNI`（802行）、`generateJNISignature`（791行）、`parseParameterTypesFromSignature`（758行，朴素 `split(",")`，遇到 `Map<String,Integer>` 这类带逗号泛型会直接切错）、`parseReturnTypeFromSignature`（846行）。这份实现明显劣于 `CallChainSignatureUtils` 且**没有拿到装箱/原始类型修复**，意味着污点引擎里大概率复现了同一类 `boolean`/`Boolean` 断链 bug，只是还没被发现。
  - `MethodCallGraphGenerator.globalDeclarationIndex` 是单个 `Map<String,String>`，靠 `` 前缀字符串（`IMPL_INDEX_PREFIX`/`METHOD_INDEX_PREFIX`等）和分隔符编码值来模拟多值索引/类型继承图（`addEncodedIndexValue` 438行，`registerMethodToGlobalIndex` 402行），是一个"stringly-typed"伪数据库。

- **Neo4j `CALLS*` 路径查询独立手写 ≥5 处**，每处各自维护 limit/depth/截断/可见性过滤逻辑：
  - `audit/SastCallChainQueryService.java`（真实扫描引擎路径）——目前实现最好的一份：sink-first 策略、`limit+1` 哨兵行截断检测、阶梯自动扩容。
  - `audit/SastChainDiagnosticsService.java`——5 处独立手写的近似 Cypher 模板，只复用了静态 limit 计算函数，**没有复用真正的查询逻辑**——诊断结果可能与真实扫描的过滤条件静默失配。
  - `scan/incremental/IncrementalImpactService.java`（79、89行）——caller/callee 方向影响面查询。
  - `scan/ArtifactFindingCallGraphResolver.java`（162行）——另一处独立的 `CALLS*` 查询，截断语义（`LIMIT 1`/按长度倒序）又不一样。
  - `scan/incremental/IncrementalSastFilter.java`——强耦合于 `SastCallChainQueryService.pathNodesToRow` 产出的非类型化 `relationship` 字符串行结构，且文件内部还有第二套独立的影响面判断逻辑 `vulnerabilityInImpactZone`，类名匹配规则与同文件的 `chainTouchesImpact` 不完全一致。

- **系统里唯一做对了的复用范例**：污点逐跳诊断 V2（`TaintTrackingCoordinator` → `StainTrackingEngineV2`）与生产扫描路径共用同一个 `cpgFlowService.buildAndSaveFlowGraphFull`。

- **AI 审计层（`audit/ai` 包）与污点/CPG 模型完全脱节**：`HitDefectAuditOrchestrator`/`CallChainAuditContext` 对 `CPGFlowService`/污点跟踪零引用——AI"要更多代码"的补码循环是纯代码查找机制，本身又是第 4 处独立的签名匹配实现。

## 总体策略

分阶段迁移，**风险从低到高排序**，每一阶段：新代码先以"与旧实现逐类对比"的方式验证行为一致（golden diff），旧实现验证通过后再删除，绝不做"一刀切换 + 事后再修"的 flag-day cutover。每一阶段结束都必须保证：

1. 现有测试套件（`utils/callgraph`、`audit` 相关测试）全绿。
2. 用 `Tmall_demo` 等真实项目跑一遍全量扫描，人工核对关键调用链（如 `OrderController` 的 7 条 service 调用、`OrderUtil` 构造函数补码）没有回归。

## Phase 0：建立统一方法签名/描述符模型（基础设施，风险最低）

- 状态：已完成（2026-08-27）；**2026-10-16 包整体迁移 backend → backend-common**——原位置在 backend 模块，而 Phase 1/2/4 的全部消费者（CPGFlowService、CallChainSignatureUtils、MethodCallGraphGenerator）在 backend-scan-orch，依赖方向 backend → backend-scan-orch 使迁移在原布局下不可行；backend-common 为两模块最低公共依赖，包名不变纯目录挪移。
- 目标：新建包 `com.codeaudit.code_audit_backend.callgraph.signature`（与现有 `utils/callgraph` 并列，供 `utils/`、`audit/cpg/`、`audit/ai/` 三层共同依赖）。

### 涉及代码

新建文件：

- `callgraph/signature/MethodDescriptor.java` — 不可变值类型，字段为 `ownerClassFqn`、`methodName`、`parameterJvmTypes: List<String>`（JNI 段）、`returnJvmType`、`isConstructor`。提供 `toLogicalId()`（`Class.method(params)return`）、`toLogicalIdWithoutReturn()`。
- `callgraph/signature/JvmTypeConverter.java` — 合并现有三份实现里正确的部分：
  - `CallChainSignatureUtils` 的泛型逗号安全切分（`splitSourceParameters`）、数组维度处理、`resolveJavaType` 简单名到 FQN 映射表。
  - `MethodCallGraphGenerator.toJvmType`/`inferArgJvmType` 里对 builder 链式调用、Stream 终端类型推断等 AST 专属启发式（保留为独立的 `AstTypeInferenceHints` 子模块待 Phase 4 实施，暂未从 `MethodCallGraphGenerator` 提取，但 `JvmTypeConverter` 已预留扩展点）。
  - 提供 `generateFullJvmKey`、`toMethodDescriptor`、`stripReturnDescriptor`、`parseParameterTypesFromSignature`、`parseReturnTypeFromSignature`、`convertTypeToJni`、`resolveJavaType`、`qualifyWithPackage`、`isPrimitive`、`splitSourceParameters` 等方法，直接从 `CallChainSignatureUtils.java` 迁移过来。
- `callgraph/signature/DescriptorMatcher.java` — 统一重载消歧和模糊匹配规则，把这次修的两个 bug 变成一等公民规则：
  - 「候选唯一时跳过描述符过滤」（对应 `matchingDeclaredMethods` 的修复）。
  - 「装箱/原始类型等价」（对应 `unboxJniDescriptors`）。
  - 「无包名简单类名匹配」（对应 `resolveFrameByMethodHint`/`buildFallbackSignatureCandidates` 的修复）。
  - 提供 `disambiguateByDescriptor`、`unboxJniDescriptors`、`simpleNameMatches`、`isSameOrEnclosingClassName`、`normalizeConstructorSignature`、`allLookupKeys` 等方法。
- 测试文件：
  - `callgraph/signature/JvmTypeConverterTest.java` — 覆盖从 `CallChainSignatureUtilsTest` 迁移的用例。
  - `callgraph/signature/DescriptorMatcherTest.java` — 覆盖三条模糊匹配规则的回归测试。

### 任务

- [x] 新建 `callgraph/signature` 包。
- [x] 实现 `MethodDescriptor`。
- [x] 实现 `JvmTypeConverter`，从 `CallChainSignatureUtils` 迁移核心转换逻辑。
- [x] 实现 `DescriptorMatcher`，统一三条模糊匹配规则。
- [x] 为新模块编写单元测试，复用 `CallChainSignatureUtilsTest` 已验证的用例。
- [x] 编译通过：`mvn -q compile`。
- [x] 单元测试通过：`JvmTypeConverterTest`、`DescriptorMatcherTest` 全绿。
- [x] 验证现有 `CallChainSignatureUtilsTest` 仍然全绿（此阶段未改动任何现有调用点）。

### 验收

- 新模块编译通过，单元测试全绿。
- `CallChainSignatureUtilsTest` 现有 11 个测试仍然全绿（未触碰旧代码）。
- 此阶段为纯新增，不存在行为回归风险。

## Phase 1：迁移 CPGFlowService 到统一模型（中风险，收益最高）

- 状态：已完成（2026-10-16）
- 目标：把 `CPGFlowService.convertTypeToJNI`/`generateJNISignature`/`parseParameterTypesFromSignature`/`parseReturnTypeFromSignature` 替换为对 `JvmTypeConverter`/`MethodDescriptor` 的调用，删除私有副本。
- 预期：这一步会直接把 `unboxJniDescriptors` 的修复带入污点引擎——预期会让此前"隐藏"的布尔装箱断点在污点逐跳分析里也被修复。

### 涉及代码

- `audit/cpg/CPGFlowService.java`（758-846行）

### 任务

- [x] 把 `CPGFlowService` 的私有方法 `convertTypeToJNI`/`generateJNISignature`/`parseParameterTypesFromSignature`/`parseReturnTypeFromSignature` 改为调用 `JvmTypeConverter` 对应方法。
- [x] 删除私有副本（连带删除无调用点的死方法 `extractClassNameFromFilePath`）。
- [x] 跑现有污点相关测试（`taintv2` 包下的测试、`SastChainDiagnosticsService` 里 `taint=true` 的诊断路径）。
- [x] 针对含泛型参数方法、装箱参数方法各构造一个新 golden 用例，对比迁移前后 `StainTrackingEngineV2.diagnoseChain` 每跳的 `PASS/TAINT_BREAK` 结果，只允许"从错误变正确"的差异。

### 实施记录（2026-10-16）

- 泛型切参错与字节码形空参键（`name+descriptor` 签名解析得空参数键、前缀恒过全重载涂抹）随迁移一并根治；`JvmTypeConverter` 补两处边界：JNI 判定改「完整消费式」（修 `(Long id)` 误判 JNI、`(II)` 误走源码分支）、源码形返回类型锚点 `)`→`(`（泛型参数含空格不再截出垃圾返回段）。
- **装箱等价按三档落地而非无条件等价**：严格档（精确前缀/逐位简单类型名）零命中时才启用装箱兜底（`DescriptorMatcher.unboxSimpleTypeName`）——TODO-141 的反涂抹口径（`f(Integer)`/`f(int)` 双重载并存保持严格）由既有 6 用例回归确认不破坏。
- 连带收敛同批发现的第 6/7 套副本：`CodeQlFindingMapper`（泛化委托统一实现，键仍为无返回段形态）与 `AIAuditController`（五个无调用点死副本删除）。
- 验证：backend-common 24 例 + 污点引擎侧新增 5 例 golden + cpg/codeql 包 70 例全绿；scan-orch 全量 798 例 4 失败经干净 worktree 对照 HEAD（791 例 5 失败）确认全为存量，零新增。

### 验收

- 污点引擎相关测试全绿。
- 手动验证含装箱参数的污点跨跳场景（如 `Boolean` 参数方法）不再断链。

### 风险点

`parseParameterTypesFromSignature` 从朴素 `split(",")` 换成正确的泛型感知切分后，对已有含泛型参数的方法，切分出的参数个数/顺序可能与旧实现不同，从而改变污点跨跳的实参下标映射。已通过 golden-diff 对比验证无非预期变化（现有套件零回归，新增用例仅「错误→正确」方向）。

## Phase 2：收敛 AI 审计层到统一模型（中低风险）

- 状态：已完成（2026-10-16）
- 目标：`CallChainSignatureUtils` 的核心转换逻辑委托给 Phase 0 的 `JvmTypeConverter`/`MethodDescriptor`，`allLookupKeys`/`unboxJniDescriptors` 的变体生成逻辑迁移进 `DescriptorMatcher`。`CallChainAuditContext.resolveFrameByMethodHint` 的四个匹配桶改为调用 `DescriptorMatcher` 提供的统一打分逻辑。

### 涉及代码

- `audit/ai/CallChainSignatureUtils.java`
- `audit/ai/CallChainAuditContext.java`
- `audit/ai/HitDefectAuditOrchestrator.java`

### 任务

- [x] `CallChainSignatureUtils` 的 `convertTypeToJni`/`resolveJavaType`/`generateFullJvmKey` 等直接委托给 `JvmTypeConverter`（整体门面化，全部私有副本删除，739 行 → 兼容门面）。
- [x] `allLookupKeys`/`unboxJniDescriptors` 委托给 `DescriptorMatcher`。
- [x] `CallChainAuditContext.resolveFrameByMethodHint` 的匹配桶（现居 `audit/ai/lang/JavaMethodHintResolver`）改为调用 `DescriptorMatcher` 提供的统一逻辑（包围类/简单类名两类原语统一委托；`classFqnFromSignature` 副本统一委托 `ProjectArchiveSession` 规范实现并升 public，`SupplementMethodService` 内第三份副本同批收敛）。
- [x] `HitDefectAuditOrchestrator.buildFallbackSignatureCandidates` 已是 `MethodHintResolvers.fallbackCandidates` 薄壳委托（多语言 SPI 重构时自然收敛），无需再动。
- [x] `audit/ai` 现有相关测试 + `OrderUtil` 构造函数场景补一个显式回归测试（AI 返回简单类名 + 装箱类型的组合）——以 `CallChainSignatureUtilsFacadeTest`（scan-orch 同包 11 例）+ backend 原版 `CallChainSignatureUtilsTest` 11 例双份回归覆盖。

### 验收

- AI 审计相关测试全绿（backend 原版 11 例 + 门面 11 例 + `MethodHintResolversTest` 14 例）。
- `OrderUtil` 构造函数补码场景不回归。

## Phase 3：统一 Neo4j `CALLS*` 路径查询构建器（中高风险）

- 状态：已完成（2026-10-16）
- 目标：新建 `audit/callchain/CallsPathQueryBuilder`，把方向（caller/callee/both）、深度范围、`limit`/`limit+1` 哨兵行截断检测、阶梯自动扩容参数、`pendingGraphBuildNew` 等可见性过滤谓词参数化。

### 涉及代码

- `audit/SastCallChainQueryService.java`
- `audit/SastChainDiagnosticsService.java`
- `scan/incremental/IncrementalImpactService.java`
- `scan/incremental/IncrementalSastFilter.java`
- `scan/ArtifactFindingCallGraphResolver.java`

### 任务

迁移顺序（风险从低到高）：

- [x] `ArtifactFindingCallGraphResolver`：无需迁移——其独立 CALLS* 查询已在先前重构中收敛为委托 `sastCallChainQueryService.queryMapperCallerGraphByMethodIds`（服务委托形态，自然达成同源）。
- [x] `IncrementalImpactService` 的 caller/callee 双向查询改用 builder 共享谓词（`pathVisibilityPredicate(pathNode,rel,path)`），同时把 `IncrementalSastFilter` 的 `chainTouchesImpact`/`classNameTouchesImpact` 两套类名匹配规则合并为唯一口径 `classNameTouchesImpact`（equals | `.` 子包 | `$` 嵌套类，并集防误杀），诊断服务同类规则一并委托。
- [x] `SastChainDiagnosticsService`：count/sample 查询全部改走 builder——rawPathCount/returnedPathSample 从正向展开（TODO-084 治理掉的易超时方向）切到与真实扫描同源的 sink 反锚定形态，exact/nearest 谓词片段同源化（start 锚定的方向语义保留）；诊断结论自此跟随真实查询演进，不再静默漂移。
- [x] `SastCallChainQueryService` 内部四处 CALLS 查询（sink key 分页/sink 计数/反锚定路径枚举/mapper 上游图）原样抽入 builder——以 golden 用例断言构建器输出与迁移前字面量逐字节一致（零漂移证明），backend `SastCallChainQueryServiceTest` 20 例回归全绿。兼容回退的迭代展开（`queryIterativeExpansion`/`extendQueryString`）保留原样（旧引擎行为兼容路径，不参与统一）。

### 验收

每迁移一个调用点，跑该服务现有测试 + 在测试 Neo4j 上对同一批固定项目数据，对比迁移前后返回的 `chainCount`/`sinkCount`/`truncated` 等字段完全一致，再删除旧代码。`SastChainDiagnosticsService` 迁移后需要专门验证：诊断 API 返回的 `likelyLimited`/`rawPathCount` 等和真实扫描日志一致——golden 字面量用例 + 服务测试已覆盖文本层；真机数值对拍随部署重扫窗口执行（见 TODO 台账残留项）。

## Phase 4：`MethodCallGraphGenerator` 内部数据结构现代化（最高风险，放最后）

- 状态：待实施
- 目标：把 `globalDeclarationIndex: Map<String,String>` 的 `` 前缀编码方案，替换为类型化结构。

### 涉及代码

- `utils/MethodCallGraphGenerator.java`（2647 行）

### 任务

- [ ] 在 `MethodCallGraphGenerator` 内部新增类型化字段（`Map<String, ClassDeclarationInfo>`、`Map<String, List<MethodDescriptor>>`），与旧的 `globalDeclarationIndex` **并行维护**（写入两份），保证行为零变化。
- [ ] 把 `findConcreteImplementations`/`findMethodInTypeHierarchy`/`matchingDeclaredMethods`/`declaredMethodCandidates` 等读取方法逐个改为读取新的类型化结构，每改一个就跑 `JavaParserInterfaceImplementationCallGraphTest` 等现有 callgraph 测试并对比 `analyzeJavaSource`/`analyzeFile` 在 `Tmall_demo` 等真实固件上的输出（节点数、边数、具体边列表）完全一致。
- [ ] 全部读取路径迁移完成、测试通过后，删除旧的 `` 编码写入路径和 `IMPL_INDEX_PREFIX` 等常量。

### 验收

- `utils/callgraph` 下所有测试全绿。
- 用 `Tmall_demo` 跑一次完整扫描，调用图节点数、边数、`OrderController` 的 7 条 service 接口调用边完全一致。

### 风险点

这是 2647 行文件里最核心、最容易踩雷的路径，因此放在最后，且必须在 Phase 0-3 都已经跑穿、统一模型已经过实战检验之后再启动。耗时最长、回归风险最大。

## 文档处理

- `docs/sast-chain-break-remediation-todo.md` 保留作为历史记录，不删除、不改写其内容。待 Phase 0 完成后追加一条变更记录说明该文档记录的修复方式已被架构重构取代。
- 本文档（`docs/sast-chain-break-architecture-redesign.md`）作为后续开发的权威参考；随着每个 Phase 落地在此文档中更新状态和变更记录。

## 验证清单（每个 Phase 通用）

1. `mvn -q compile` 编译通过。
2. `mvn -q test`（或至少相关模块的测试类）全绿，重点关注 `utils/callgraph`、`audit` 下的现有测试不被破坏。
3. 用 `/Users/ayahaoe/Downloads/临时文件/Tmall_demo` 这个已知会触发历史断链 bug 的项目跑一次完整扫描，人工核对：
   - `OrderController` 的 7 条 service 接口调用边仍然桥接到实现类。
   - AI 审计补码流程能正确解析 `OrderUtil` 的两个构造函数重载。
4. 每个 Phase 完成后在本文档里补一条变更记录，注明迁移了哪些调用点、删除了哪些旧代码、新增了哪些测试。

## 变更记录

- 2026-08-27：创建架构重构文档，拆分 Phase 0-4。
- 2026-08-27：完成 Phase 0，新建 `callgraph/signature` 包及 `MethodDescriptor`/`JvmTypeConverter`/`DescriptorMatcher` 三个核心类，单元测试 `JvmTypeConverterTest`/`DescriptorMatcherTest` 全绿，现有 `CallChainSignatureUtilsTest` 保持全绿（11 个测试），此阶段为纯新增，未触碰任何现有调用点。
- 2026-10-16：`callgraph/signature` 包从 backend 迁至 backend-common（解除模块依赖方向阻塞，见 Phase 0 说明）；完成 Phase 1（CPGFlowService 四个私有副本删除 + 统一委托 + 装箱三档兜底 + `JvmTypeConverter` 完整消费式 JNI 判定/返回类型锚点两处边界修复，连带收敛 `CodeQlFindingMapper` 第 6 套与 `AIAuditController` 第 7 套副本）；完成 Phase 2（`CallChainSignatureUtils` 门面化 739 行 → 委托门面，resolver/supplement 三处匹配原语副本统一委托）；完成 Phase 3（新建 `audit/callchain/CallsPathQueryBuilder`，主查询四处查询原样抽入并以 golden 字面量用例锁定零漂移，诊断 count/sample 切换同源反锚定，增量影响面谓词同源，`IncrementalSastFilter` 两套类名规则合并为唯一口径）。Phase 4 保持待实施（既定顺序最后；TODO-142/143 在途工作已开始触碰 `MethodCallGraphGenerator` 与各语言建边层，其数据结构现代化应在那些工作收口后统一评估）。
- 2026-10-16：实施补记——backend 模块 `FileUploadControllerAstTest` 构造器失配（51ad61ae 改构造器未跟测试的已提交破坏）顺带修复，backend 测试编译解锁；该测试 3 例运行时 NPE 属在途流 getJarFileContent 索引接线未完成，随其收口。
