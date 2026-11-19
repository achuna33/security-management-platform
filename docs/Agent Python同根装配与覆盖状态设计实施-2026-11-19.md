# Agent Python 同根装配与覆盖状态设计实施

日期：2026-11-19。沿原总方案§14持续实施授权，承接初始化事件之后的N3状态接缝。目标是让Agent区分同根中的多个app/工厂调用、include时点及override最后观察写入，不把不同假设或receiver混为一个有效配置。

## 1. 改前八层只读影响清单

| 层/级别 | 位置（改前行号） | 联动与动作 |
| --- | --- | --- |
| 调用/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:119` | 新规划派生同根状态；来源要求和恢复同算法全量重算，不只增加DTO |
| 动态/仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_initialization_ast.py:374` | 复用已有只读事件；不修改v1脚本或执行上传代码，不借函数名/文件名推断部署 |
| 契约/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:12` | 新consumer14，consumer13保留仅事件语义；worker facts5/adapter及公共API不变 |
| 数据/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:544` | 状态版本进policyDigest；来源摘要、根/激活/事件和路由绑定共同派生，不改数据库或旧历史 |
| UI/仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/frontend/src/components/entryPatrol/AuditPlanV2Panel.tsx:271` | 沿用候选关系和债务，不扩TS/API/i18n |
| 测试/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:1112` | 补多应用/工厂/顺序/清空/未知变化、派生状态篡改、真实旧consumer13恢复/拒绝强升 |
| 文档配置/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python有界初始化事件关系设计与实施-2026-11-19.md:73` | 同步下一接缝及残余，配置默认值/政策权威不擅自改变，无漏洞倾向提示 |
| 平行/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:740` | 最终主审/独立会话复核收到状态，模块来源实际送达，恢复沿原版本守门 |

保全4198份材料：`/tmp/authz-python-control-state-previous-source-snapshot/index.json`，包括上一42006记录manifest的仓库内原字节及原manifest副本。内部N3行为沿原授权实施；API/权限/DDL、历史结果迁移、外部启动/政策、生产/计费live仍另确认。

## 2. 状态语义与不变量

1. 每个导入假设独立投影。候选构造调用按root、activation、来源位置区分；别名/函数形参可引用同一候选，不把两个工厂调用或同源码不同根合并。
2. 只识别有明确导入绑定的FastAPI/APIRouter构造候选；不是执行框架构造或证明实例身份。route.applicationSource只能对应同根已观察绑定，不跨根借用同名变量或相同URL。
3. `dependency_overrides`显式下标写入保留最后观察值及来源，受支持clear/pop作有条件变换；未解析update等使摘要保留未知变更标记，不将剩余已知键当全集。
4. include_router仅记录同根同候选的调用时点及当时已观察控制状态、后续变化；**不假定FastAPI在include时复制override字典，也不把调用时快照当最终请求的provider选择**。缺路由注册事件/装饰器效果等继续显式未决。
5. 前缀、外部副作用、未知初始字典/框架默认值和有效启动仍未决。空观察状态不是无控制，键名相同不是相同函数或对象，历史安全结论不授予状态资格。
6. 新派生结构、原事件与路由绑定、来源义务及恢复重算保持一致；旧consumer13原脚本/资格不升级。实际LLM输入与工具回执核验不能替代独立业务真值或原P0/P5验收。

## 3. 实施与验证

追加只读影响（首轮实际集成后）：`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:578`按实际消息字节预留预算，状态逐入口重复完整Module/源码锚点与初始化原因导致多入口复核预留不足；实际失败样本是`router-only-two-applications`的双应用入口，不是另一个同名后缀的三入口样本。必改是新状态结构引用同一输入内未裁切的`pythonInitializationRecheck`事件序号/根及摘要，不扩大预算、不删除原源码义务；状态派生和反篡改重算保持一致，实际Native回执继续严格断言。

首轮广泛另在未修改的`AuthzCoverageFactsServiceTest`归档替换测试触发Java8 libzip原生SIGSEGV（exit134），与状态预算失败分开保留。先查明JDK配置开关及相关源字节未变；测试环境限定缓解不冒充生产源码修复。

后续只读确认：仅压缩新状态仍不足以让固定复核预留容纳多入口的重复初始化上下文。必改接缝`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:366`的**最终输入呈现**：仅对consumer14中完全相同的初始化事实建立同一flow内的完整事实表/摘要引用。冻结scope、来源要求和恢复仍使用完整原结构，旧consumer13不改语义；呈现版本进入policyDigest，Native工具回执和模型输入测试显式解引用核对同一完整内容。不增加预算、不省略事实或隐藏未决，不改公共API/DB；新增格式器及单元测试纳入本批既有内部范围。

### 3.1 已实现的生产接缝

| 接缝 | 实现与边界 | 代码证据 |
| --- | --- | --- |
| 同根状态 | 新增`python-initialization-control-state/1`，复用未改动的初始化事件/1；候选按根和事件区分，调用activation及来源通过原事件引用，不执行上传代码 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonInitializationControlState.java:11` |
| 应用和变换 | 明确导入的FastAPI/APIRouter构造候选、局部别名/形参/返回引用、override下标最后观察写入、受支持clear/pop/显式setitem；未解析update等使旧最后写入失去当前资格，并保留未知变化历史 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonInitializationControlState.java:37` |
| 版本与恢复 | consumer14携带状态，冻结来源义务和恢复先重算初始化再全量比较状态；根、候选、include、route绑定及顶层假设篡改拒绝。consumer13保留原语义，不允许强升 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:268` |
| 同输入呈现 | `python-same-input-fact-references/1`仅共享consumer14中完全相同且PARTIAL的初始化事实；一份完整事实仍在同一flow的`sourceFactTable`内，观察通过摘要引用。不同事实、旧consumer、非Python或无需共享时不改旧呈现 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonFactPresentation.java:7` |
| 实际交付与指纹 | 仅最终模型输入做共享，不改冻结scope、持久化或来源义务；状态及呈现版本进入policyDigest，旧冻结任务不自动获新资格 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:364`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:544` |

有界限制：最多32根场景、每根512/总4096事件，每根128候选/256变更/128 include、1024快照引用，呈现上限131072字节并逐场景检查。超界或信息不足显式未决；候选ID只在对应`initializationDigest`内有效。状态始终PARTIAL或UNRESOLVED，空观察不代表无控制，函数候选键不是运行时函数对象相等证明。

### 3.2 最终工程与受控行为核验

| 核验 | 实际结果 | 证据及限制 |
| --- | --- | --- |
| Java8广泛选择器 | **1384=273+1111，0失败/错误/跳过** | `/tmp/authz-python-control-state-full-verified-result.json`；3922份源摘要、3489份历史输入运行前后不变，39组输入目录。是本批广泛选择器，不是仓库全测试或召回指标 |
| Java8兼容选择器 | **150=7+143，0失败/错误/跳过** | `/tmp/authz-python-control-state-compat-final-result.json`；与广泛重叠，不相加；源码/历史输入运行前后未变 |
| 新状态/呈现单测 | 状态11、同输入共享4、规划/恢复46、FLOW数据库82项通过 | 这些项已包含在广泛回归中；覆盖多app、两工厂、别名/形参、include前后、最后写入/清空/未知变更、限额、反篡改和旧consumer13恢复；不是新增独立漏洞样本量 |
| Python AST | Python3.9、3.14各150项通过 | `/tmp/authz-python-control-state-python39-final.log`、`/tmp/authz-python-control-state-python314-final.log`；旧初始化AST未修改 |
| 受控FastAPI行为 | **9组、11次TestClient请求通过** | `/tmp/authz-python-control-state-runtime-verified.json`；FastAPI0.121.1、Starlette0.49.3、httpx0.28.1；先逐字节匹配Java导出的受控源码，runner及框架实现SHA已记录；无SQL、真实LLM或计费live |
| 历史与契约 | 392份既有worker结果、20份golden对20份Schema校验，967份既有重建文件字节一致，126份旧相关源码核对 | `/tmp/authz-python-control-state-artifact-verification.json`；330条历史观察中21份新scope只在明确剥离新状态/债务并投影consumer14→13后等价，不宣称新旧scope逐字相同 |
| 最终实际输入 | 16份相同scope的Native输入解引用后逐项等于冻结scope；其中4份采用共享、共8个引用；20份其他scope输入明确跳过该比较 | 同一artifact-verification记录路径和逐份字节；不把跳过项计为已验证。双入口flow由233619降至179219 UTF-8 JSON字节，这是flow呈现字节，不是token、账单或模型理解保证 |

330条历史观察包含额外旧版本fixture副本；不是上一批291条之外新增的39个独立业务样本，不能按观察数计算召回收益。受控框架runner为`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/eval/run-python-initialization-control-state-probe.py:1`，只执行内置固定样本，不接受任意被审归档。

关键反例：include前写入与include后写入在include时观察到的写入数分别为1和0，但两者请求均选择replacement。故本批**不能**把include时快照当作provider字典复制或请求时最终绑定。unknown-update仍未知，不能沿用之前的最后写入作为确定状态。

### 3.3 失败过程、环境限定与封存

1. `focused-r1`61项通过仅对应早期源码，不能替代最终结果。`full-r1`包含双入口复核失败，同时另遇Java8 ZIP原生崩溃，后续部分测试未执行，不能记作一次完整广泛通过。
2. `flow-probe`独立复核assessment明确`BUDGET_RESERVATION_DENIED`、tokens0、空工具回执；`flow-compact`和`flow-compact2`仅压缩新状态仍失败。共享同输入完整初始化事实后，`flow-shared`16项通过；未增加预算或放宽非空回执断言。
3. `full-final`完成1384项但有1项状态篡改测试失败：测试清空的是已为空的每根reasonCodes，没有改变实际顶层假设。随后改为清空真正的顶层`state.reasonCodes`，生产守门不变；最终`full-verified`通过。所有失败执行、日志与诊断均纳入本批材料，不用最终通过覆盖失败。
4. Java8 ZIP崩溃位于未修改的归档替换测试，SIGSEGV/libzip `ZIP_GetNextEntry`，exit134。5份相关生产/测试源码与改前及上一批SHA相同；本机JDK8源码记录ZIP内存映射开关。最终广泛/兼容仅在测试环境设置`JAVA_TOOL_OPTIONS=-Dfile.encoding=UTF-8 -Dsun.zip.disableMemoryMapping=true`，不作为生产缺陷已修复的证据。原`hs_err`、JDK源摘取和诊断分别保留于`/tmp/authz-python-control-state-full-r1-hs-err.log`、`/tmp/authz-python-control-state-jdk8-ZipFile.java`、`/tmp/authz-python-control-state-diagnostics.json`。
5. 4198份改前副本及上一42006记录manifest均保留；旧路径已变材料通过改前副本解析，不覆盖旧证据。本批清单`/tmp/authz-python-control-state-validation-manifest.json`与独立二次核验`/tmp/authz-python-control-state-manifest-verification.json`记录最终摘要及实际条目数；回归invocation保留选择器、环境、全部运行前源摘要和历史输入。证据位于本机`/tmp`，不是长期归档或可移植交付保证，应另按项目留存规范归档。

## 4. 下一实施接缝与完成判据

| 顺序 | 尚待解决的问题 | 必须具备的证据/守门 |
| --- | --- | --- |
| N3后续 | 从同根候选到路由注册/装饰器及请求provider关联；动态reset/delete/update、外部副作用和有效启动根 | 逐调用来源、未决分支、实例/函数键身份及受控请求配对；缺外部启动材料不得推断唯一生效应用，不能凭同名键闭合 |
| N4/N5 | 可信主体—连接—租户/对象键—动作/字段政策及控制必经性 | 明确可信来源、作用域/实例和路径条件；代码/配置/测试或经授权规范支持政策，缺项保留UNKNOWN；跨项目/跨主体负例 |
| N2-L平行 | legacy持久化/结果logicalId投影、floor/cap/skip、FLOW/INTEL及所有执行器来源 | 不更改旧身份含义；需要API/权限/DDL或历史迁移时另确认，不用内部辅助键冒充迁移已完成 |
| N6/N7 | 跨入口状态/金额/事务/幂等/竞态，各语言和执行路径真实纵切 | 按语言×框架×场景×执行器列能力与未覆盖分母；有状态安全/不安全配对、源码与运行结果、恢复和预算失败场景 |
| P0/P5 | 独立业务真值、真实模型效果、成本与生产发布门禁 | 既有FPR分母断言仍未修且未选入本批；独立正负裁决、未知/未执行分桶、真实模型引用理解与召回、部署/生产演练分别验收，需外部材料或计费live授权的先确认 |

本批完成的是N3的**源码内候选状态与实际输入交付**增量，不是有效部署、provider/主体身份、控制必经或漏洞检出效果证明。完整N3—N7及原P0—P5整改继续保持开放，不能用局部工程回归或同源AST对拍替代整体验收。
