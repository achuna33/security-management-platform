# Agent Python跨文件入口发现实施设计

日期：2026-11-19。状态：**本批发现接线已实施并完成工程验证；后续闭环设计见§6—§8，整体整改未完成。** 承接总方案§14已授权开发范围和持续开发目标；新增外部权威/API/权限/DDL/生产/live不在本批范围。§2保留改前行号，不冒充改后定位。

## 1. 要解决的根因

consumer11虽然已看到装配候选，但worker仍仅为同文件已有应用挂载的handler生成操作：`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:293`。因此跨文件router-only handler不会进入真实清单和FLOW任务，属于发现链漏检，不应继续用已有handler的补充观察替代修复。

本批新增worker-v5明确入口装配绑定；将跨文件可定位挂载候选加入实际清单，并为仍未解析曝光的声明保留**非HTTP声明发现项**。不伪造method/path或运行可达性，不把条件/工厂未知删除成无漏洞。修正同模块include复制时点：不相容候选不投影为HTTP曝光，声明仍可审计。

## 2. 改前分级影响

| 级别 | 证据位置 | 建议动作 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:230` | 保留router-only声明和操作，v5统一按有界装配候选生成routes；v4明确冻结模式保留 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/pipeline.py:117` | 将v5条件化挂载和未决声明输出到真实routes；增加CLI历史v4显式选择，不改变历史制品原字节 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/server.py:221` | HTTP能力声明默认v5，CLI与HTTP同默认；历史回放选择单列 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/PythonAuthorizationFacts.java:14` | 新SCHEMA/ADAPTER和route装配绑定，旧字段/版本不悄悄扩义 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/contracts/worker-v1/schema/analysis-result.schema.json:31` | 新严格v5 Schema分支，保留旧v1—v4；新结构的缺字段、未知字段和错误锚点不得靠放宽合同绕过 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/FactsRouteEntryNormalizer.java:81` | 挂载上下文进入清单身份；未决声明沿用CONFIG_DECLARED，不伪造HTTP绑定；保留来源 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:67` | 新consumer12独立校验v5装配绑定并规划真实新增入口；v4继续consumer11，旧恢复不升级 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:528` | 生产消费与脚本/规则指纹，恢复不得串用候选/声明或历史解释 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/analysis/python/PythonFactMapper.java:57` | 审核新facts原样保留；若无新字段处理不无谓改mapper |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/EntryVariant.java:45` | 已有mountChain/controlBindings参与entryKey可复用；验证跨应用/重复挂载不被去重，不随意改所有语言身份 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:500` | 新worker→清单→FLOW→两轮实际送码→恢复，不仅检查派生元数据 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/eval/generate-python-module-fixtures.py:66` | 历史生成显式固定v4；新discovery生成器固定v5，分别双次重建 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/EntryInventoryService.java:436` | 复用既有entry_kind和JSON列，不默认加DDL；若实际持久化约束需变更，先单独确认 |

八层扫描结论：调用方/动态引用覆盖route生成、HTTP/CLI与restore；共享契约覆盖DTO/Schema/mapper/entryKey；数据库不计划迁移或回填；UI沿用既有CONFIG_DECLARED和未知原因，无法准确展示时另列影响；测试包含真实worker/HTTP、严格合同、清单快照和双审/H2；文档记录分母及支持域；平行语言及legacy/非claim不借新资格。不得只改worker输出而漏改服务端sourceWire、sameFile约束和owner绑定。

## 3. 验收要求

1. 无同文件app的router-only handler经跨文件include真实形成任务、对象操作和独立来源义务。
2. 不同应用/重复mount身份可区分；工厂/条件未知保持显式债务。
3. 未挂载/不相容声明为CONFIG_DECLARED且无HTTP传输绑定，不以猜path填补可达性。
4. server从冻结源码独立重算装配、路由身份和来源；自洽伪造、删字段或改回旧版本拒绝。
5. v4及旧consumer11观察保持原义，原AST脚本字节不改；新v5与历史v4制品分开生成验证。
6. 标签/模型未接入则只汇报工程和受控行为，不宣称召回提升。完整初始化/实例/政策、多语言和P0—P5仍继续。

改前122份仓库材料已匹配SHA并保存于`/tmp/authz-python-discovery-previous-source-snapshot`；包含上一批manifest登记的仓库文件及本批扩展worker/合同/归一器基线。原manifest只读，不更新旧哈希。

## 4. 已落地的纵向链路

```mermaid
flowchart LR
    A["冻结源码集合"] --> B["worker-v5 装配候选或未决声明"]
    B --> C["routes 与业务操作事实"]
    C --> D["入口归一及装配绑定身份"]
    D --> E["consumer12 从冻结字节重算候选"]
    E --> F["FLOW 或 FLOW_DISCOVERY"]
    F --> G["Native 主审、独立会话复核、恢复"]
    G --> H["来源回执、结论与未决债务"]
```

- CLI/HTTP默认facts及adapter5；独立Schema分支不放宽v1—v4。显式`--authorization-facts-version 4`保留历史回放解释。直接构造历史`AuthorizationFacts()`仍默认4，不与pipeline默认5混淆。
- handler与router同文件、应用在另一文件明确include时，新增真实入口候选和操作，不再依赖同文件已有app挂载。不同应用及重复include通过绑定、来源和mountChain区分。
- 未挂载、工厂实例未解析或有限同模块登记晚于include时，保留CONFIG_DECLARED声明发现项，HTTP传输method/path为空。业务事实中的声明method/path仅描述源码，不是可访问URL。
- consumer12/`python-source-entry-discovery/1`从冻结字节重算候选，核对routeId、装配绑定及入口owner；来源完整模块进入主审、复核和恢复。worker-v4继续consumer11，恢复不因新版本存在而静默升格。
- 新旧观察、解析器与执行指纹隔离；原装配/覆盖/模块/控制/写入脚本和公共runner保持原字节。双端同源算法重算提供不信任worker结果的校验，但**不是算法独立或独立业务真值**。

当前源码定位：worker发现实现`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:465`；默认接线`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/pipeline.py:74`；声明归一`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/FactsRouteEntryNormalizer.java:86`；生产规划`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:59`；版本指纹`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:528`。

## 5. 本批验证结果与可复核材料

| 验证层 | 最终结果 | 不能替代的证据 |
| --- | --- | --- |
| Java8广泛回归 | 1246项：scan-orch253、backend993；失败/错误/跳过均0 | 不是全仓全部测试，也不是生产验收 |
| Python当前历史兼容追加 | 130项，失败/错误/跳过均0；与上一行重叠，不能相加 | 不代表跨语言语义或真实模型效果 |
| worker两解释器 | Python3.14与3.9分别88项：87通过、1跳过；跳过因本地probe目录不存在 | 不隐瞒跳过，不把两轮算作176个不同场景 |
| backend AST两解释器 | 各123项通过，包含本批8项专项 | 同算法核验不等于独立语义oracle |
| Native/H2新增纵切 | 跨文件router-only、未挂载声明、两应用、条件false四场，经过主审/新会话复核和恢复 | 使用脚本模型；来源送达和OPEN结论不证明真实召回 |
| 受控真实框架 | 21组、40应用、160请求、68次SQL | 30应用在固定初始化前提下配对，6条件/延后、4工厂应用仍不获得有效初始化/实例证明 |
| 冻结制品与合同 | 11类生成器共967个文件逐字节重建一致；392份原/重建worker结果、20份golden通过20份相关Schema；8类合同变异被拒绝 | 不把文件数、Schema数或变异数当召回率 |
| 历史解释隔离 | 235条历史观察所在scope逐JSON一致，含不同历史回放输入，非235个独立业务场景 | 不覆盖未经本批执行的历史组合 |
| 实际子JVM故障 | 8类当前/历史解析器各正常、缺Python、超时，24场通过；失败均UNRESOLVED、不附成功候选 | 不等于任意归档执行安全或生产隔离验收 |

最终材料：`/tmp/authz-python-discovery-final-result.json`、`/tmp/authz-python-discovery-fresh-final-result.json`、`/tmp/authz-python-discovery-final-artifact-verification.json`、`/tmp/authz-python-discovery-final-runtime-pairing.json`、`/tmp/authz-python-discovery-final-runtime-faults.json`。封存与二次核验分别为`/tmp/authz-python-discovery-validation-manifest.json`、`/tmp/authz-python-discovery-manifest-verification.json`；最终交付前核验，临时文件不冒充长期签名存证。

中间失败保留：初轮mountChain表示、r2测试DTO强转/来源目标计数问题，r3补强断言误把条件位当有效初始化位，fresh-r4旧v4测试误期待consumer12；最终修正而非忽略失败。第一次以3.9重建3.14原制品因真实parserVersion不同未通过字节比较，原输入未覆盖；随后同3.14独立重建全部967文件一致，不归一化抹除版本差异。

## 6. 仍需解决的高优先级缺口

| 编号/优先级 | 当前证据与漏检机制 | 设计动作与退出条件 |
| --- | --- | --- |
| D01 / P0 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:462`只核单条candidate membership；操作循环依赖worker已报告rows。删除整route、整operation或全部facts不会被这些单条校验证明为完整 | 服务端从冻结源码建立有界发现全集，与事实、清单、任务三向差集；删整项必须进入显式发现债务和续审，不允许0项推为clean。候选全集匹配仍只证明支持域内一致 |
| D02 / P0 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/EntryInventoryService.java:428`持久化旧列，`:280`读回不恢复transportBinding/mountChain/provenance；下游旧巡检与覆盖消费仍调用loadEntries | 优先读取READY冻结快照的EntryVariant；明确legacy降级不具备装配资格。若必须扩旧表/返回API，另行影响确认；不能把本批直接publish的H2测试称为旧清单往返已通过 |
| D03 / P0 | worker输入域32文件/单64KiB/总256KiB；服务端还受进程/归档目录预算。worker可退回声明，但服务端重算失败时该FLOW可能不规划 | 未核验候选保留ENTRY调查/发现缺口及原因；分别记未发现、未规划、未执行和未决，不能把预算裁剪缩小分母。需实测真实生产调度回退，而非仅断言有debt |
| D04 / P1 | 当前支持handler与router声明同文件；导入router上的装饰器、跨文件Table、其他ORM及动态注册未覆盖 | 按真实项目框架占比逐适配；每种支持域给出正例、修复负例、遮蔽/别名/条件及不支持回退。不得按语言名宣称全语言覆盖 |
| D05 / P1 | 工厂两次调用可有同一构造声明但不同应用实例；条件/延后bootstrap不保证执行 | B包记录启动假设、模块事件、调用上下文和实例候选；有限静态关系与实际运行配置分离，不从文件存在推导部署生效 |
| D06 / P1 | provider声明/参数来源尚不建立可信主体、连接/租户/对象实例、动作及字段政策 | 主体建立→传播→检查使用版本→真实操作闭环；外部政策经授权确认且版本化，不允许Agent从待审代码自签“应该允许” |
| D07 / P1 | 局部查询和控制不足以判断跨入口状态/金额/幂等/并发/事务与外部效果 | 基于共享资源实例建立业务不变量义务；每项保留可执行反例、修复负例、事务边界与未知环境条件 |
| D08 / 发布前必需 | Java/Go/Node/PHP/C#的适配、legacy/AI_MEM/非claim等路径及独立真实效果尚未全部退出 | 逐语言/框架和执行器记账；独立人工标签、盲测、真实Agent基线/整改对照和生产灰度单独门禁，不用本批测试数字代替 |

快照链与旧清单链必须区分：生产扫描把worker图交给collectAndPersist，先用完整EntryRecord发布不可变快照，再写legacy清单。发布端保留装配上下文，不能据此推断legacy读回也保留。证据为`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/ScanPipelineWorker.java:493`及`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/EvidenceSnapshotBuilder.java:142`。本批未增加完整collectAndPersist的Python-v5往返专项，该链仍需针对性验证。

## 7. 下一阶段详细实施顺序（设计，尚未实现）

1. **发现完整性**：冻结源码目录、支持域和预算作为服务端输入，从源码而非worker操作种子枚举handler/route/operation。形成expected、reported、inventoried、planned四集合，记录逐项差集、来源、排除原因和解析器指纹；不同集合单位不直接相减统计。全目录解析失败时完整性为UNKNOWN，不以空expected接受空reported。
2. **全路径身份**：快照EntryVariant为v2审计权威；legacy入口只保留位置调查资格，不伪造sourceDeclarationRouteId。新增快照感知读取接缝先复用现有JSON；旧库/API确需变更时另行确认。集成测试覆盖同URL不同app、重复include、无HTTP声明及project/snapshot隔离。
3. **有效初始化**：B包只实现有界启动假设下显式导入、直接调用与配置事件顺序，工厂每调用上下文单列候选；循环、动态加载、环境分支和生命周期未解析继续留债。实际部署根/环境证据需新的可信输入授权，不能暗中读取生产环境。
4. **授权语义**：将principal、resourceInstance、objectKey、tenant、action/fields、policy、controlEffect分别建义务，复用scope/claim/assessment，不另起调度器。每项同调用语境、同定义版本；同名、同表、Depends和“出现检查”均不是成立条件。
5. **逻辑漏洞与多语言**：先按项目构成选择下一框架纵切；Java/Spring、Go database/sql、Node Express/Prisma、Python FastAPI/SQLAlchemy、PHP Laravel/Eloquent、C# ASP.NET各自声明支持域，不互借证明。跨入口状态机、金额精度、批量部分越权、重放、竞态、事务/外部效果按独立不变量评估。
6. **真实检出验收**：标签与生产提示词隔离；相同漏洞根因的变体及修复版分组切分，记录分母、TP/FP/FN/未决/未执行、来源交付、模型版本、预算与成本。付费live或生产访问先确认；无独立真值的场景不计入召回率。

## 8. 下一修改前的分级影响清单

| 级别 | 绝对file:line | 联动与建议 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:87` | 发现全集不能只依赖operation循环；完整性状态与有用局部任务并存，保留旧consumer解释 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonEntryDiscovery.java:18` | 从目录/handler种子扩到有界发现须独立版本；失败与空集合严格区分，检查累计预算 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/EntryInventoryService.java:280` | 快照感知读取与legacy边界；不在分析阶段增DDL或改变旧接口意义 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/patrol/EntryPatrolOrchestrator.java:321` | 审计来源/身份与分母不能依赖丢上下文的旧读取结果；并核单条和批量路径 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/patrol/coverage/AuthzCoverageFactsService.java:106` | 覆盖辅助事实按snapshot/entryKey区分，不把logicalId聚合当应用级授权证据 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/test/java/com/codeaudit/code_audit_backend/scan/inventory/EntryInventorySnapshotIntegrationTest.java:24` | 加真实v5制品→collectAndPersist→READY读取→规划及legacy降级对照；当前专项为其他语言手工图，不能借用通过成绩 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:528` | 新集合/初始化语义、配置与政策版本进入指纹，旧快照不静默升格 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计能力整改设计方案-2026-11-17.md:658` | 新外部权威、平台API/权限、DDL及生产/付费live仍先确认；本文设计不替代授权 |

八层扫描继续覆盖调用/动态分发、共享契约、存储/恢复、UI/i18n、测试、文档/配置和各语言平行实现。上述是下一批只读设计，不意味着已修复D01—D08；P0—P5总体保持未完成。
