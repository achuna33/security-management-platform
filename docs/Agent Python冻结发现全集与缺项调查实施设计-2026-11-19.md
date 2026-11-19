# Agent Python冻结发现全集与缺项调查实施设计

日期：2026-11-19。状态：**有界发现核对及来源调查已接入，工程验证见§5；不是全语言或P0—P5验收报告。** 承接原总方案§14已授权范围与入口发现专项§6—§8，不增加API、DDL、权限、外部配置/政策权威或生产/live调用。§2和§3.1保留改前影响分析，原P0—P5目标不缩减。

## 1. 根因和本批目标

consumer12只验证worker已有route的membership，operation循环也由worker种子驱动。整route/operation/facts删除后，单条校验无从运行。新增服务端冻结目录独立枚举：路由声明/装配候选、执行方法名候选和未支持位置，分别与业务事实、快照入口和实际Python FLOW绑定核对，不用数量相等替代集合相等。

执行方法名候选不是SQL语义证明；未知接收者/域外结构不自动算漏洞。支持域内集合匹配只证明所枚举候选对齐，不证明实际部署、全语言发现、可信主体、实例、政策或无漏洞。

## 2. 分级影响清单（改前定位）

| 级别 | 绝对file:line | 动作 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowScopePlanner.java:237` | 在既有Python规划之后加入版本化发现核对单元；整facts缺失也从冻结目录发现，不依赖accepts |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowScopePlanner.java:14` | 显式识别新来源调查契约；不把任意零入口FLOW_DISCOVERY升级为可执行 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditClaimSourceRequirements.java:18` | 新契约零入口调查绑定冻结完整模块来源，缺口不得被ENTRY_SOURCE_BINDING_MISSING或伪造owner掩盖；旧路径不改义 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:332` | 从权威snapshot facts重算报告并绑定来源，主审/复核相同校验；新版本进入policyDigest |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:59` | 复用真实Python规划结果核对计划绑定；不改变consumer12或旧consumer11观察、目标身份 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/test/java/com/codeaudit/code_audit_backend/scan/inventory/EntryInventorySnapshotIntegrationTest.java:24` | 增加实际worker-v5→collectAndPersist→READY的Python专项，区分快照与legacy列回写 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:547` | 缺整项/整facts时仍形成有来源的调查任务，经Native双审、结论守门及恢复 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/patrol/EntryPatrolV2Coordinator.java:85` | 核对新单元计入总数/预算/取消/summary，不重建调度器 |
| 仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditScopeDefinition.java:15` | 复用现有FLOW_DISCOVERY、observations和debts；新独立子契约辨认资格，不扩共享wire或修改历史scope身份 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/EntryInventoryService.java:280` | legacy读回丢装配上下文仍为下一接缝；本批验证暴露该边界，不借快照通过声称已修复 |

八层扫描：调用/动态分发覆盖planner和executableDiscovery；契约复用内部Map并独立版本；数据复用scope/assessment JSON和既有READY快照；UI/i18n沿现有债务/任务数，不新增状态标签；测试覆盖独立枚举、删整项、真实收集/双审/恢复及旧解释；文档/配置同步能力边界；其他语言及旧v1—v4不借用新证明。若实施发现必须扩平台契约/DDL，先暂停该扩展另确认。

## 3. 设计不变量和验收

1. 冻结源码为expected输入；不以worker的handler/operation列表定义发现全集。解析/目录/预算失败为UNKNOWN，不能用空集合取得匹配。
2. 路由、操作候选、库存入口、计划操作绑定分单位记录明细差集和计数；重复/自洽改ID/同URL不同app不能靠集合大小相等绕过。
3. 新发现核对契约暂定`python-frozen-discovery-coverage/1`，独立AST脚本另立版本。旧脚本/consumer及原观察保持字节/语义隔离，不静默升级历史结果。
4. 来源调查使用零入口FLOW_DISCOVERY及明确新子契约，不制造快照中不存在的HTTP入口；有实际缺项或可读源码的未决情况才获得调查资格，来源完整也不关闭发现/政策债务。
5. 主审/新会话复核必须收到完整冻结源码，恢复时从权威snapshot facts/entries重算报告，模型不得自签expected、差集或资格。
6. 实际worker→引擎/图→collectAndPersist→READY→规划链单测，不用只测归一器和手工publish替代。删route/operation/整facts、同URL两app、额外伪造项、未知/错误编码/语法/超限和历史回放均需覆盖。
7. 同源AST算法重算不是独立业务真值；脚本模型/H2不当live召回。有效初始化、实例/主体/政策、跨入口不变量、各语言/全执行器和生产门禁仍属原目标。

### 3.1 版本降级防护补充影响分析

| 级别 | 绝对file:line（改前） | 联动与设计决定 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDiscoveryCoverage.java:18` | 新规划不得信任worker自报v1—v4而跳过冻结源码发现；否则删除v5字段并降级即可逃避发现核对 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDiscoveryCoverage.java:43` | 来源资格重算亦不得按worker版本跳过；旧wire为UNKNOWN，不补造v5装配证明 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDiscoveryCoverageTest.java:122` | 将“v4无核对”断言替换为新计划仍有零入口调查；原consumer观察和已冻结历史计划不升级 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:547` | 新规划含旧wire时也增加来源调查；脚本模型须支持零入口来源任务，不可关闭生产检查以维持旧测试 |

本补充仍在已授权的发现核对/来源义务范围，不扩API、DDL或外部权威。历史隔离指旧consumer观察与已冻结manifest身份不变，不等于允许新规划按不可信版本逃避检查。实际扫描测试制品只输出稳定快照字段与解析后的entries/facts，避免为测试改全局时间序列化配置。

## 4. 已落地设计

```mermaid
flowchart LR
    A["冻结源码目录与严格原字节读取"] --> B["有界AST候选全集，不使用worker种子"]
    B --> C["reported / inventory / planned 分单位多重集差分"]
    C --> D["版本化发现报告及固定OPEN债务"]
    D --> E["零入口来源调查，不伪造HTTP"]
    E --> F["冻结报告与来源重新计算"]
    F --> G["Native主审和独立新会话复核"]
    G --> H["不可变assessment、分母、恢复与PARTIAL汇总"]
```

### 4.1 数据来源与能力边界

- 新内部契约`python-frozen-discovery-index/1`只解析服务端内置脚本，不导入或执行被审项目。输入为冻结目录完整可读Python文件；路由/操作列表不能充当expected种子。旧单条发现脚本和consumer12/11保持原字节/原义。
- 固定域：最多32个Python文件，单文件64KiB、总256KiB、20k AST节点、16k关系；64个路由handler、128个route候选、128个execute/scalar/scalars方法名候选、128个未决位置。类内/嵌套路由及lambda等域外结构明确未决。执行方法名不是SQL、实际调用、可信主体或政策证明。
- 冻结目录超过4096项、坏UTF-8、摘要不符、语法失败、缺解释器、超时或限额，返回UNKNOWN/原因，不以空expected或0分母冒充发现完整。已完整读取的非空模块仍可成为调查来源；没有可读来源则记录阻断，不虚构成功补证。
- 新内部契约`python-frozen-discovery-coverage/1`分开记录路由、操作候选、库存绑定和计划操作绑定。多重集差分识别重复/等数量替换；未知expected或无法解码reported的计数及相应差分为null。计划绑定明细最多512项，仍保留实际计数；报告超过1MiB时省略比较明细并降为UNKNOWN，保留来源域。
- 新规划不会按worker自报旧版本跳过发现；删v5字段并自洽降为v4仍得到UNKNOWN调查，**不授予旧事实v5装配/授权资格**。历史已冻结计划不新增单元；恢复指纹不兼容时沿原机制要求新任务，不能悄悄换政策。

### 4.2 调查资格、送码与结论守门

仅明确新子契约、当前scope版本、零entryKeys、GAPS/UNKNOWN且有可读模块的任务可执行。来源资格从权威snapshot facts、entries及冻结源码完整重算，不能使用scope自报摘要/差分或模型自签expected；恢复时JSON数字标准化不放宽布尔/小数类型。

完整模块DECLARATION义务绑定全部六维claim，主审和新会话复核实际使用`read_source_file`获取相同冻结内容及摘要。允许脚本proposal为SATISFIED，但发现全集/部署/主体/实例/政策债务由服务端固定OPEN，不能借模型提议消除。正常调度、预算、总单元数、取消与恢复沿既有实现，不新增调度器。

支持域集合MATCHED只表示枚举对齐，当前作为不可执行发现记录按既有BLOCKED处置并保留债务；**不等于CLOSED、safe或全项目完整**。不为这类确定性报告消耗模型预算。后续若需专门确定性完成状态，须独立评审其汇总/兼容语义。

### 4.3 关键实现证据

| 接缝 | 绝对file:line |
| --- | --- |
| 冻结目录和严格源码读取 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDiscoveryIndex.java:14` |
| 不依赖worker种子的全集枚举 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_discovery_index_ast.py:366` |
| 新规划入口与资格 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDiscoveryCoverage.java:16` |
| 权威来源重算与差分报告 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDiscoveryCoverage.java:40` |
| 通用规划接线 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowScopePlanner.java:254` |
| 主审/复核共享来源绑定 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditClaimSourceRequirements.java:26` |
| 真正引擎→收集→READY专项 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/test/java/com/codeaudit/code_audit_backend/scan/inventory/EntryInventorySnapshotIntegrationTest.java:27` |
| 缺项调查/降级/恢复数据库专项 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDiscoveryDatabaseTest.java:47` |

## 5. 本批工程验证

- Java8广泛选择集**1270=254 scan-orch+1016 backend**，0失败/错误/跳过；包含旧82场FLOW数据库用例及本批五场来源调查。重叠追加和最终故障证据另列，不与广泛集相加。
- 本批覆盖测试12项、reader6项、数据库5项；删除整route、全部operations、整个facts与entries、同URL两应用漏一个route及自洽降为v4，均保留实际来源调查。主审和新会话复核收到完整模块，0 findings、发现债务OPEN、汇总PARTIAL；恢复不重复调用、不改报告/来源义务/assessment及单元身份。
- 21组真实worker-v5 JSON经实际Python引擎submit/collect、图服务、H2 JDBC清单写读及`collectAndPersist`到READY；snapshot repository为保存实体的mock，不冒称此用例使用JPA快照库。不可变快照保留完整装配绑定，旧表`loadEntries`确实丢transportBinding/mountChain，**N2未被修复**。
- Python3.14及3.9各133项backend AST全通过；各88项worker（87通过，1因缺本地probe跳过）。不是两个版本的独立语义样本，不掩盖跳过。
- 11类生成器共967文件同解释器重建逐字节一致；392份原/重建worker结果及20份golden通过20份相关Schema；291个历史scope观察所在scope逐JSON等价，旧AST脚本/runner及Schema不改字节。
- 日志/结构化结果：`/tmp/authz-python-completeness-full-final-result.json`、`/tmp/authz-python-completeness-final-artifact-verification.json`、`/tmp/authz-python-completeness-rebuild-final.json`；双Python日志均以`/tmp/authz-python-completeness-`开头。最终追加、故障及封存结论见§5.1。

上述mock/scripted/H2和同源算法重算不是独立业务oracle、真实Agent召回或生产批准。没有重跑付费/生产live，也不沿用上一批受控HTTP/SQL数量伪装本批新增效果。

### 5.1 最终追加、故障与封存

- 重叠兼容追加**153 backend**，0失败/错误/跳过，和1270广泛集不相加。两轮分别保护2964/2833份原输入，执行源码摘要与原输入均无变更。
- 所有Maven结束后，9种新旧解析器各跑正常/缺解释器/超时三种实际子JVM，共**27场**；新index失败保留已读取完整模块来源但不返回成功候选/脚本摘要，旧8种保持原故障边界。结果`/tmp/authz-python-completeness-final-runtime-faults.json`。
- 改前137份仓库材料先核旧SHA保存于`/tmp/authz-python-completeness-previous-source-snapshot`；上一`/tmp/authz-python-discovery-validation-manifest.json`的8804记录按原字节或已保全的改前文件核对，不重写旧manifest以抹去合法差异。
- 本批最终清单`/tmp/authz-python-completeness-validation-manifest.json`，独立二次字节核验`/tmp/authz-python-completeness-manifest-verification.json`，同时核执行前源码账本、历史输入账本和上批保全材料。临时本地SHA材料不是持久签名供应链证明；查看结果时须确认allMatch，而不是只凭文件名判断通过。
- 早期失败包括新增快照制品LocalDateTime输出、数据库测试制品路径/checked IOException，以及预算用例同时触发两种限额；已分别修正测试接缝并在最终选择集复验。没有通过关掉发现检查、放宽旧合同、修改生产时间序列化或覆盖旧证据来取得绿灯。

## 6. 下一接缝和未退出门禁

1. N2：READY快照感知读取，逐执行器区分完整EntryVariant与legacy位置投影；任何新增API/权限/DDL另确认，不直接改旧表解释。
2. N1残余：更大目录/预算和域外框架、导入router装饰器的生产提取、动态注册/有效部署全集、非claim调查回退及其他语言各自纵切；UNKNOWN不得删分母。
3. N3—N6：真实初始化/每工厂调用、provider/可信主体、连接/租户/对象实例、动作字段政策和跨入口状态/金额/幂等/并发/事务关系。
4. N7及P0/P5：各语言/全部执行器、独立人员语义标签、固定预算live配对效果、真实部署迁移/多节点恢复、灰度/回滚/成本门禁。

本批只收敛有界Python发现完整性和实际来源调查，原A/B包及P0—P5继续开放。
