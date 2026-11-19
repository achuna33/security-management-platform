# Agent Python签名依赖声明与条件绑定设计实施

日期：2026-11-19。承接consumer15，目标是让Annotated及签名/注册声明的真实源码证据进入审计，而不是按参数名推导身份或把DEFAULT子图冒充完整依赖图。原P0—P5目标不缩减。

## 1. 改前只读影响清单

| 层级/分级 | 改前证据（绝对路径） | 动作与边界 |
| --- | --- | --- |
| 直接/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_initialization_ast.py:297` | 原初始化只观察默认值，annotation仅留未决；不改旧AST/1，新增可信解析扩展观察声明来源并核对原事件不变 |
| 动态/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAstRunner.java:13` | 新增固定classpath基脚本组合入口；既有调用方的原parse路径/版本/限额不变，不执行审计源码或从模型加载脚本 |
| 契约/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:12`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonRequestDependencies.java:11` | 新consumer16独立声明重查与条件图/2；原consumer15仍用请求图/1，14及更旧资格不变；不改worker facts5/adapter5/Schema |
| 数据/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:276`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:544` | 来源/恢复重算声明及新条件图，新版本进政策摘要；历史scope不补字段/不强升，不改DDL或结果logicalId |
| UI/仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/frontend/src/components/entryPatrol/AuditPlanV2Panel.tsx:271` | 保持PARTIAL/未决债务；无新外部展示契约/i18n或权限 |
| 测试/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:1219`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:545` | 声明来源/求值模式/选择字段篡改、旧15恢复及强升拒绝；实际worker/Native双审/H2验证，不只DTO |
| 文档配置/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python请求依赖条件选择与覆盖子图设计实施-2026-11-19.md:1` | 记录新旧声明域、失败和独立门禁；不改模型提示词，不增加生产预算或计费/生产调用 |
| 平行/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonFactPresentation.java:43`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/python/test_python_initialization_ast.py:13` | 旧14/15共享格式/1原义保留；16新增格式/2无损共享同输入完全相等的声明及其他python*Recheck事实，不裁剪冻结scope/来源义务；两Python核验扩展输出未改原初始化事件 |

沿原持续开发授权处理这些内部接缝。API/权限/DDL、历史身份迁移、外部启动/政策权威及生产/计费live继续另确认。基线保全上一96536条清单中本仓库所有材料，包含将被重编译的class，不覆写旧清单或其旧路径字节。

## 2. 语义规格与不变量

1. 新声明解析只解析冻结源码AST。复用固定classpath旧初始化实现作为可信解析器，观察函数定义完成后的默认值环境，恢复被新函数绑定覆盖的旧名字；**不调用被审函数来求annotation值，不eval任何被审字符串**。观察扩展不得改旧初始化事件/模块/原因，逐字段对拍失败则整体未决。
2. 签名记录覆盖参数位置、默认值/annotation/返回值源码，以及有`dependencies`关键字的注册语法；后者只是声明位置，不自动确立FastAPI receiver、注册执行或检查必经。
3. 可识别的typing/typing_extensions Annotated别名及标准FastAPI Depends/Security元数据，在显式“无future且定义时eager求值”的假设下捕获原始FUNCTION引用；按文件/byteStart/activation链接原初始化定义事件，不按最终同名声明重绑。其他metadata、未知表达式或隐式callable不能获得确定身份。
4. 有future annotations时不授予定时捕获资格；未确认目标Python运行时/框架求值时机时，eager关系也只是条件分支，延后解析仍是显式未决替代。解析器运行版本不是被审部署版本，不把Python3.14延后求值等同于定义时捕获。
5. 新条件图/2在原DEFAULT图上加入有来源的Annotated声明边，保留每边声明引用。替代函数的Annotated子依赖同样按其自身签名遍历，不能借原函数的子图；应用/同根隔离和同节点不重复override保持。冲突或未知声明不能因旧DEFAULT选边而被清账。
6. 旧consumer15恢复仍重算请求图/1，不带新声明；consumer16恢复完整重算声明、假设和请求图/2。删字段/伪造源码/声明/模式/选边必须拒绝；超限显式未决，不能静默裁剪后宣称完整。
7. 本批不授予有效部署、真实函数对象、可信主体/租户/对象/政策、返回/退出/cache或独立检出证明。完整路由/构造器依赖的条件执行和延后annotation求值、N4—N7/全执行器/P0/P5继续开放。

框架语义以本机FastAPI0.121.1的`analyze_param`、`get_dependant`与`solve_dependencies`源及固定受控运行配对，不外推其他版本；在线官方页面工具未返回可读结果，不作为本批验证依据。

## 3. 实施与验证

### 3.1 已落地接缝

- `AuditPythonDependencyDeclarations`与固定classpath扩展`python_dependency_declarations_ast.py`新增声明重查/1；可信解析器组合不开放模型脚本入口。观察函数参数、默认/annotation/返回值位置，以及注册`dependencies`语法；扩展结果必须与原初始化事件、模块、前缀及原因逐字段相等。
- 原初始化AST/1、control-state/1与worker facts5/adapter5/Schema不改。新consumer16携带`pythonDependencyDeclarationRecheck`和请求条件图/2；旧consumer15继续请求图/1，不补新字段或升级身份。
- 请求图/2按声明ID连接有界eager Annotated条件边，原始函数引用按定义事件与activation查找；替代子依赖、同节点不重复查override和应用隔离保持。future/未知metadata/冲突留下未决边，显式源码默认冲突不能沿旧默认边取得选择。
- 来源与恢复先重算既有事实，再重算声明及新图，字段/模式/摘要/选边篡改拒绝；新派生版本进入政策摘要，不扩大现有生产模型预算、权限或API。
- 最终输入格式/2只在consumer16内共享完全相等且自带版本/状态的python*Recheck事实，并在同输入`sourceFactTable`保存完整事实。每个引用带事实摘要；UNRESOLVED仍保持未决，冻结scope、来源义务与回执不裁剪。旧14/15格式/1及原呈现规则保留。

### 3.2 已观察的验证与失败过程

89项定向在focused-r3和focused-final均通过：声明投影8、原请求17、planner50、共享呈现8和真实Native/H2路径6。planner包括21组实际旧consumer15冻结scope的原请求图/1重算恢复及强升16拒绝，不只人工拼旧DTO。focused-final之后仅调整该测试方法缩进；其源码副本与invocation保留，完整回归再验证当前格式化后的源码。

保留失败，不以最后通过掩盖：focused-r1编译因新增测试漏写condition注解全限定名失败，0测试；focused-r2的88项中2项双应用复核失败，新增声明使输入重复事实挤占复核预算，实际返回BUDGET_RESERVATION_DENIED。只共享初始化/声明不足以解决，后以新16格式/2无损共享其他完全相等重查事实，未增加预算、少读源码或放宽断言；focused-r3的89项通过。实际双应用新声明输入从272158降为234392 UTF-8 JSON字节，同输入完整事实保留，最终复核仍须完整回执。

首轮固定框架配对8组：6组正常初始化并7请求，另2组预期NameError/AssertionError。future样本实际可由受控框架解析，静态仍明确不授予eager选择；不能把未决边等同不可达或安全。真实worker新3组各5模块/7符号/1操作，HTTP入口分别1/1/2，0解析失败。

制品核对首轮还发现脚本预言过严：把新声明样本所有子边都要求为Annotated，而另一个应用的原provider仍合法具有DEFAULT子依赖。原脚本和失败日志保留`/tmp/authz-python-declarations-artifacts-r1.py`及同名log；修正为核对混合声明来源、全部引用存在，并严格要求replacement/replacement_token两边来自Annotated，不修改生产代码、原应用分支或替代子图断言。

### 3.3 最终验证与证据

| 层次 | 实际结果 | 不可外推的边界 |
| --- | --- | --- |
| Java8广泛回归 | **1460=273+1187**，0失败/错误/跳过；Native/H2整类88项含本批新增3项 | 选定回归集，不是全仓库或真实召回；与定向89项有重叠，不相加 |
| 冻结运行材料 | 两轮各3930份被记录源码、43组fixture属性，运行期间源码与历史输入摘要无变化 | focused-final后的测试缩进调整由full-verified再次覆盖；各轮不同源码字节以对应副本为准 |
| Python3.9/3.14 | 每版AST161、worker88（87通过、1缺本地probe跳过）、离线评测46；记录源码前后不变 | 11个新增AST测试和已有回归不是业务独立真值；跳过不计通过 |
| 固定框架配对 | 新8组：6组正常初始化、7请求、2预期初始化失败；旧11组：10正常初始化、11请求、1预期失败 | FastAPI0.121.1/Starlette0.49.3/HTTPX0.28.1及固定源码；不执行任意审计归档，不外推其他版本 |
| worker/Schema | 新3组实际worker结果、392份旧实际结果、20golden通过20Schema；旧967+新24共991文件重建相等 | 词法/工程一致性，不是已证明政策、主体或漏洞 |
| 历史scope | 333文件/422观察核对；21个consumer16 scope的非请求字段显式投影15后等价，旧请求图/1另由21组生产恢复重算验证 | 不把图/2等同图/1；为结构比较回填另行核验的旧图，新增Annotated边保留。比前批多21文件/39观察是旧14 fixture副本，不是新增独立样本 |
| 模型输入 | 40份同scope输入全部解引用后与数据库冻结scope完整相等；其中12份有18个事实引用，表内9份完整事实 | 本批/前批请求样本共24份输入核替代子图与双app隔离；另52份不同scope输入单列，不计同scope相等。scripted Native不是真实LLM理解 |
| 改前材料 | 上一96536条清单及4501份仓库改前副本可解析，包含将重编译的class；150份旧Python/AST/Schema材料不变 | 只统计改前索引覆盖域，不否认其他既有工作区改动；`/tmp`不是长期归档 |

改前索引覆盖Java生产源中5个既有文件改变（runner、planner、条件图、事实呈现及执行政策摘要），1665份保持原摘要；另新增声明服务。未改API/权限/DDL、worker wire、原初始化脚本或模型提示词，不调用真实/计费模型。

主要材料：

- 定向：`/tmp/authz-python-declarations-focused-final-{invocation,result,historical-baseline}.json`、同前缀java8.log与reports；完整回归对应`full-verified`。每轮changed-source-snapshot保留相对上一冻结源码的变化字节，失败/中间成功轮也不覆写。
- Python：`/tmp/authz-python-declarations-python-results.json`和六份独立日志；新框架：`/tmp/authz-python-declarations-runtime-verified.json`及log；旧框架：`/tmp/authz-python-declarations-legacy-runtime-verified.json`及log，保留固定源码/事实/投影与框架实现SHA。
- 制品核对：`/tmp/authz-python-declarations-artifact-verification.json`及`/tmp/authz-python-declarations-artifacts.py`，明确旧图单独重算、混合DEFAULT/Annotated来源和输入无损还原口径。
- 新封存：`/tmp/authz-python-declarations-validation-manifest.json`；独立二次核验：`/tmp/authz-python-declarations-manifest-verification.json`。条目数、清单SHA及allMatch以二次核验JSON为准；不原地重算覆盖历史清单。

Java8仍仅在测试环境继承UTF-8 locale、`-Dfile.encoding=UTF-8 -Dsun.zip.disableMemoryMapping=true`；ZIP开关不是生产修复，非致命Surefire stdout警告及dump保留。

## 4. 未决项与接续

1. **声明不等于实际求值**：本批没有确认目标部署Python版本，未实现future字符串/延后annotation在具体注册点和globals快照的重求值。联合/别名类型、隐式callable、任意metadata、装饰器、构造器/路由dependencies、variadic绑定和动态签名均不能由eager条件边冒充完整运行依赖。
2. **注册和有效启动**：`dependencies`只是语法位置，尚未逐构造/装饰/挂载事件证明注册必经和实际应用；工厂调用、外部启动与后续mutation继续未决，不能由冻结源图授予部署身份。
3. **权限与业务闭环**：N4/N5仍须凭证校验/失败出口→可信主体传播→连接/租户/对象键→动作/字段政策→副作用必经；返回/退出/cache、跨入口状态/金额/原子/幂等/竞态与N6/N7各语言纵切继续。不得把“多出Annotated边”当越权已检出或安全已成立。
4. **完整执行器及独立门禁**：legacy持久化/结果logicalId、floor/cap/skip、FLOW/INTEL/非claim/全部出口、独立人员裁决、真实模型召回、UI未知分层与灰度仍开放。authz/framework旧FPR已在之前批次修正，realworld10份源码缺失仍未修；P0—P5持续实施，不整体验收。
