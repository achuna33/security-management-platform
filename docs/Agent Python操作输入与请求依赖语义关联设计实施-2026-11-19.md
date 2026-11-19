# Agent Python操作输入与请求依赖语义关联设计实施

日期：2026-11-19。承接consumer16，开始N4操作使用点的主体/连接来源关系：独立AST逐路径操作输入与声明/当前应用条件依赖关联，并核对worker声称的参数路径；不按user/tenant/id名字授予可信身份，不把本批关系当完整授权闭环。

## 1. 改前八层只读影响清单

| 层级/分级 | 绝对file:line证据 | 动作与边界 |
| --- | --- | --- |
| 直接/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:127` | 新consumer17关联实际control输入、声明/条件图、operation；同根/应用和每路径分别输出，非merged路径 |
| 动态/仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_operation_control_async_ast.py:79`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_operation_control_async_ast.py:507` | 复用独立AST在查询构造时保存的origin与执行时receiver，不改变原control/3或新增词法解释器；worker来源只作被比较候选 |
| 契约/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonRequestDependencies.java:7`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDependencyDeclarations.java:10` | 新派生语义关系/1，旧consumer16/请求2/声明1不改义；不改worker facts5/Schema/API |
| 数据/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:306`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:544` | 来源与恢复完整重算新关系，规则入policyDigest；不改DDL/历史scope身份/逻辑ID |
| UI/仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/frontend/src/components/entryPatrol/AuditPlanV2Panel.tsx:271` | 继续OPEN/PARTIAL，关系支持/反驳不转成漏洞/安全分数，无新外部字段/i18n |
| 测试/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:563`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:1306` | 对覆盖后参数、构造后重赋值、分支、worker声称错绑、默认/Annotated、应用隔离、篡改与真实旧16恢复分别验证；Native主审/新会话复核/H2，不只DTO |
| 文档配置/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计下一阶段实施设计-2026-11-19.md:27` | 累进记录N4语义关系和未决项；不增预算，不改模型提示词，不接生产或计费live |
| 平行/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonFactPresentation.java:91` | 共享格式/2扩展到新17，旧16完整规则保留；新语义关系独立保留operation/路径/应用绑定，不按相同名字共享不同关系 |

原持续开发授权下实施这些内部接缝；权限/API/DDL、政策批准方、外部启动和生产/计费调用另确认。改前保全上一124080条清单及仓库材料的原字节，不覆写历史清单。实现前对照共用语义接口：来源状态、关系支持/反驳/未决和审计结论分离。

## 2. 关系规格与不变量

1. 输入来自已独立AST重算的control/3，按每个executionPath分别取查询构造时operationInputs与执行时receiver；不借merged总表证明分支值相同，不以源码顺序代替值捕获时机。循环/超限/动态输入保持未决。
2. 每个输入按来源文件/hash/字节位置及origin.parameterName/path核对handler的实际参数声明；声明必须在同初始化根/同handler定义内。局部alias通过origin definitions保留定义版本，不按当前同名变量或后续重新赋值重绑。
3. 默认依赖用参数defaultSource与初始化CALL事件范围精确对应，Annotated依赖用该参数声明ID关联；只取图中无parent的handler根边，不能拿子依赖误充handler参数，不能跨root/app借边。保留选边条件和整个依赖路径引用，不授予provider返回值真实性。
4. worker参数路径只在相同operand来源处比较：独立origin相同为SUPPORTED；独立origin给出不同parameter/path为REFUTED；无worker声称/无可解析独立origin为UNRESOLVED或明确“未声称”。反驳只否定那条候选关系，不能自动报越权或从缺少依赖报漏洞。
5. 新consumer17携带完整派生关系/1、绑定operation/route/control/声明/初始化/请求图摘要，并加入未决主体/连接/对象/政策/必经债务。旧consumer16完整恢复/执行与格式/2保留；来源恢复全量重算并拒绝缺字段、假关系/摘要/路径篡改。
6. 状态始终PARTIAL/UNRESOLVED；关系支持只意味着有界Python AST参数来源及条件声明绑定，绝不等于trusted principal、相同对象/连接、适用政策、控制有效或SQL已生效。原P0—P5继续，N4完整凭证建立/传播/退出、N5—N7与独立效果门禁未完成。

## 3. 实施与验证

本批内部接缝已实施并完成下列工程验证；**不代表授权语义闭环、真实模型检出率提升或P0—P5整体验收**。

### 3.1 实现与消费

- 新增`AuditPythonOperationDependencyUses`，版本`python-operation-dependency-use-relations/1`。按独立control/3的每个执行路径，分别记录操作输入与执行receiver的源码范围、定义引用、参数及属性路径；将worker声称与相同operand范围的独立来源作SUPPORTED/REFUTED/UNRESOLVED比较。REFUTED只反驳候选来源关系，不自动构成漏洞。
- 查询构造前重新赋值使用新参数；查询构造后重新赋值不重绑此前捕获的输入；alias保留定义版本；分支不借merged总表消除差异。默认依赖用参数默认表达式与同activation初始化CALL事件精确关联，Annotated用实际参数声明ID；只连接同root/handler/application无parent的根边，不借子依赖或其他应用的provider。
- consumer17新增`pythonOperationDependencyUses`；来源/恢复全量重算，摘要绑定operation、route、control、初始化、声明和请求图；新版本进入执行policyDigest。删除字段、伪造关系、选边/参数路径或摘要篡改拒绝。consumer16按原声明/请求/呈现规则恢复，不强升17。
- 新16/17均保留同输入完整重查事实共享/2，旧14/15共享/1不改。新操作关系保持独立operation/path/app绑定，不当可跨观察共享的Recheck，不增加模型预算或削减来源回执。
- 关系始终PARTIAL或UNRESOLVED：32初始化根、64路径、每路径64输入、512个输入使用、每使用64依赖绑定、32768工作量与65536输出字节为有界预算；超限显式未决。无观察路径不是不可达或安全证明。

主要落点：

| 位置 | 职责 |
| --- | --- |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonOperationDependencyUses.java:6` | 路径输入、同域声明/provider与候选来源比较 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:131` | consumer17创建、债务和来源恢复重算 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonFactPresentation.java:57` | 原16/新17共享/2，旧格式不改义 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:544` | 关系版本纳入冻结policyDigest |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:1400` | 21组真实旧16恢复/执行资格与强升拒绝 |
| `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:585` | 实际worker、Native主审/新会话复核、H2持久化和恢复 |

### 3.2 已执行验证

| 验证 | 实际结果与边界 |
| --- | --- |
| Java8广泛 | **1479=273+1206**，失败/错误/跳过均0；新增12关系单测、2planner用例、5真实Native路径，相对上批1460增加19 |
| 重叠定向 | **108**，失败/错误/跳过均0；与广泛不相加；两轮最终执行各记录3932源码与45组fixture属性，运行前后源码/历史输入无变化 |
| Native/H2 | 整类93项；新5组direct、构造前重赋值、构造后重赋值、分支、局部alias均严格要求主审与新会话复核至少两次见到关联事实，不放宽完整源码/目标回执 |
| Python3.9与3.14 | 各161 AST、88worker（1项缺本地probe跳过）、46离线评测；记录源码未变化；这是工程回归，不是召回评测 |
| 新固定框架 | 5组12次真实FastAPI/SQLAlchemy/SQLite请求：direct/alias/构造后重赋值配对user-b，构造前重赋值配对user-c，分支分别配对；核验真实SQL结果，不只检查输出图 |
| 旧框架重跑 | 声明8组7请求、2次预期初始化失败；默认请求11组11请求、1次预期初始化失败；均使用本轮新导出，不覆盖历史结果 |
| 历史语义 | 354份scope、461条观察（含fixture副本）；21个新scope剥离新关系/债务并将17投影16后与旧scope完全一致，包含原声明、请求图、control事实；另有生产恢复重算证明，不以投影冒充真实旧scope恢复 |
| 实际模型输入 | 60份同scope输入解引用后与完整冻结scope完全相等；其中20份新操作输入逐operand/path/root/app核对实际provider，72份不同scope输入单列，不混入完整性分母 |
| worker与契约 | 392旧结果、20golden、5新结果通过20份Schema；原967文件加新40文件共**1007文件同运行时逐字节一致**；154份既有worker/Python/Schema材料不变 |

框架测试明确将内置样本导入后的engine替换成受控内存SQLite StaticPool，并seed两条记录；源代码先与生成器逐字节匹配。**这不是生产连接身份、真实凭证、授权政策或数据库部署证明**。不执行上传的任意审计归档，不接生产或计费live，不引入生产测试依赖。

### 3.3 失败过程与纠偏

1. focused-r1执行107项，7失败：2项新Annotated fixture把非默认参数置于默认参数后产生SyntaxError；5项新Native fixture实际新增other依赖，测试仍要求原2个binding，断言被运行时转换为EXECUTION_START_FAILED。修fixture签名和测试分型，不修改生产失败处理、不放宽审计次数/源码回执。
2. focused-r2执行107项，5失败：新增诊断scope/assessment sidecar确认上述严格binding预言仍未同步；实际worker新5组均3个binding，旧样本仍按原2/3要求。修正仅针对新增样本；最终新增属性路径反驳测试后108项全部通过。
3. 首次再生误用系统Python3.9，而原fixture由3.14生成；逐字节断言在parserVersion处失败。原目录与失败日志保留，另在全新3.14目录重建通过，不覆盖失败材料。独立诊断确认40文件中30逐字节相等，另10个facts/result文件仅python/ast的parserVersion不同；**不同运行时事实不称逐字节相等**。
4. Java8 ZIP开关仅沿用测试环境原生崩溃缓解，不能视作生产修复；全部临时材料仅本机`/tmp`，不承诺长期归档。

### 3.4 证据入口与封存条件

- `/tmp/authz-python-operation-uses-full-verified-invocation.json`、`/tmp/authz-python-operation-uses-full-verified-result.json`：完整命令、环境、45组fixture、源码副本及运行前后摘要。
- `/tmp/authz-python-operation-uses-focused-final-result.json`、`/tmp/authz-python-operation-uses-python-results.json`：重叠定向与两Python结果。
- `/tmp/authz-python-operation-uses-runtime-verified.json`、`/tmp/authz-python-operation-uses-declaration-runtime-verified.json`、`/tmp/authz-python-operation-uses-legacy-runtime-verified.json`：实际请求、版本/框架源码摘要与受控配置替换边界。
- `/tmp/authz-python-operation-uses-artifact-verification.json`、`/tmp/authz-python-operation-uses-cross-python-verification.json`：历史投影、同scope无损输入、实际provider与重建核对；首轮失败见`/tmp/authz-python-operation-uses-artifacts.log`。
- `/tmp/authz-python-operation-uses-previous-source-snapshot/index.json`：保全上批124080条清单内4549份仓库材料原字节，含重编译class；不以当前新class冒充旧验证源码。
- 本批封存以`/tmp/authz-python-operation-uses-validation-manifest.json`及独立二次读取的`/tmp/authz-python-operation-uses-manifest-verification.json`为准，只有所有实际字节核对`allMatch=true`才通过；包含失败轮次、诊断sidecar、原材料、源码副本、框架和文档。

## 4. 未闭合问题与下一实施顺序

本批解决“操作输入关联错参数/错provider”的一类信息缺口，**没有证明参数值是可信主体**。不由函数名、返回类型、Depends/Security、声明scope、同名tenant或某条where语法自动授予有效控制。

| 顺序 | 设计交付 | 必需证据与反例 | 不得提前授予 |
| --- | --- | --- | --- |
| N3续 | 实际注册/启动及annotation求值上下文 | 目标Python求值模式、注册点、globals/locals、装饰后函数与app选择；延后/重定义/动态metadata失败保留缺口 | 语法注册不是运行时有效绑定 |
| N4续 | 凭证→验证→主体→实际使用的关系 | 输入凭证、验证调用及成功条件、claim到主体/租户字段的值流、失败是否必然退出；对照常量/替换主体、吞异常、缺验证、构造前后重赋值 | provider返回不是可信principal；候选路径支持不等于属性不可变或类型化值相等 |
| N5 | 实例身份及适用政策义务 | 连接/库schema/租户/对象复合键、动作、字段；验证对象与读写目标关系、AND/OR/NOT各分支、检查A写B、多租户/双连接反例 | 单ID/单字段相等、SQL可执行都不是完整同实例/政策证明 |
| N6 | 跨入口业务状态与数值不变量 | 状态迁移、金额/数量、幂等键、事务与并发时序；给出可执行见证及修复后反例消失，不预设业务政策 | 单函数路径或测试预言不是业务真值 |
| N7 | 多语言真实纵切与统一未决语义 | Java、Go、Node/TS、Python、PHP、C#逐语言把原生值流/路由/框架控制接到同类义务；有界支持表、正反/未知样本、实际主审/复核/恢复 | Python能力不能外推其他语言；不支持必须显式UNKNOWN |
| P0/P5 | 独立效果与发布门禁 | 独立人员裁决、冻结源码/政策、修复配对、实际LLM输出、未知/失败/未执行分母及逐根因指标、完整执行器与灰度回滚 | scripted模型、同源AST/生成器或固定框架行为不是TP/TN和真实召回 |

内部关系继续沿自建NativeAgentRuntime与HitDefectAuditOrchestrator接线，不改提示词为预置结论。新增权威政策/可信验证器来源必须先明确批准方、版本和适用范围；批准前记缺口，不能由模型补出政策。新增权限/API/DDL、历史身份迁移、外部启动与生产/计费live调用仍须另确认。

## 5. 下一纵切的设计验收约束

1. 将“源码可信度”“关系可证性”“政策适用性”“最终漏洞结论”分开；每条关系携带source/hash、定义版本、root/app、执行路径与条件，不能只存可读解释。
2. 同一主体证据必须贯通provider返回、handler绑定及操作实际输入，精确暴露替换与局部重新赋值；验证失败路径必须与操作执行路径比较，不能仅凭存在raise/guard认定必经。有限路径与动态/循环未决分开。
3. 实例证明最小粒度为连接域、租户、资源键、动作和字段的组合；缺任何必要维度保持OPEN，不把source交付完成转为安全覆盖。
4. 政策来自经确认的项目权威及版本；测试声明政策与生产政策隔离。模型只可提出待确认假设，不可生成可信批准记录或用名称填补验证器语义。
5. 每个适配器至少包含可支持、可反驳、必须未决三类配对；实际worker→冻结scope→主审→新会话复核→恢复使用相同证据，变更政策/模型/配置/源码须使原冻结资格失效，而非静默复用旧结论。
6. 保留旧consumer语义与真实旧scope恢复，不将新派生事实反向灌入旧任务；旧轨logicalId/持久化/floor/cap/skip、FLOW/INTEL/非claim/全执行器仍单列欠账。realworld10项缺源码仍FAILED；旧FPR预言此前已修，不再列为未修。
