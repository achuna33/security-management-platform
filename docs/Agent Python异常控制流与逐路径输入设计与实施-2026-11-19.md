# Agent Python异常控制流与逐路径输入设计与实施

日期：2026-11-19。承接原P0—P5及Python控制1，不重新定义总体退出条件。**本批为已实施的有界异常感知多路径分析，不是完整Python CFG、独立检出率或整体整改完成。**

## 1. 核心问题与设计选择

上一批能够辨认有限顺序/if/return/raise，但遇到try/finally、吞异常等复杂路径只能保留未决；分支合流也只能给出合并后的未知输入。单纯继续增加“出现检查/异常”的候选不能回答控制是否约束了操作。

本批改为从冻结AST独立传播多条可能路径：分别保存正常、return、raise和选定调用已到达的完成类型；处理try主体、候选捕获、else和finally的控制转移。选定调用的共同必要条件是**所有可达候选路径条件的交集**，不是选一个有利分支；逐路径输入另外保留，不因整体无共同条件而丢掉“该分支操作了哪个语法来源”的信息。

异常语义依据固定版本Python语言参考：typed except匹配失败可能继续传播；else只接收try的正常完成；finally在待决返回/异常时也执行，且自身的退出可能替换待决退出。实现对异常类型只做保守候选匹配，不声称静态解析了运行时异常类型、继承或框架异常处理。

参考原始文档（用于语言语义，不用于宣称框架/模型检出效果）：`https://docs.python.org/3.9/reference/compound_stmts.html#the-try-statement`；另核对`https://docs.python.org/3.14/reference/compound_stmts.html#the-try-statement`。本地实测版本和结果在第6节单列，不称最新版本。

## 2. 改前八层影响与授权

实施前已按总设计§14范围输出只读分级影响；本批不新增政策权威、权限/API、DDL、生产部署或live费用。最终接缝如下。

| 级别 | 绝对路径证据 | 联动要求 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonOperationControl.java:8` | 控制2与旧控制1分别调用脚本；缓存键包含版本，不能用新版解释历史数据 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:93` | consumer7实际消费、来源义务恢复重算；consumer6按旧控制1原义恢复 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_operation_control_exceptions_ast.py:180` | 新独立表达式/异常路径分析，不能把调用表达式的可能异常边当作绝不会发生 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_operation_control_exceptions_ast.py:262` | 有界try/except/else/finally、待决退出、捕获变量清理与控制汇合 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | 既有指纹引用新consumer/控制版本常量；接线不另建执行器 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:611` | 实际worker/mapper/冻结/来源/恢复，篡改及真实旧consumer6兼容 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:237` | 五场主审/新会话复核/H2/恢复实际接收异常和逐路径记录 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/eval/verify-python-control-framework.py:9` | 复用框架执行器的可选受控生成器/期望回调；默认18场保持原行为 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计下一阶段实施设计-2026-11-19.md:109` | 主体/资源实例/业务政策、独立标签、生产配置和live预算不由本批自行决定 |

八层结论：直接调用、按consumer字符串恢复的动态分发、scope共享JSON、冻结数据/缓存身份、测试、文档/执行指纹和平行解释器均已联动。对外API、DDL、UI/i18n不变；原worker-v4、Schema/golden、提示词、公共runner及写入AST脚本不变。其他语言与legacy/非claim/分片路径不借用Python控制资格。

变更前将上一批manifest登记的22份仓库源码/文档复制到`/tmp/authz-python-exception-prechange-snapshot`并校验旧摘要；没有改写上一批manifest来匹配本批新源码。

## 3. 数据与版本

| 层 | 当前版本/处理 |
| --- | --- |
| worker facts/adapter | 仍v4；不加同源候选Schema |
| 新来源消费者 | `python-fastapi-sqlalchemy-source-consumer/7` |
| 独立控制 | `python-operation-control-ast/2`，资源`python_operation_control_exceptions_ast.py` |
| 旧来源消费者 | consumer6作为`CONTROL_VERSION`，继续运行原`python_operation_control_ast.py`/控制1；consumer5/4/1—3原义不变 |
| 共用进程 | `python-isolated-ast-subprocess/1`不变；仍只解析冻结文本，不执行/导入被审项目 |
| 新观察 | 仍放在`pythonOperationControlRecheck`，其version、脚本摘要、解析器版本及完整派生结构均核验 |

恢复重新从冻结源码计算，不信任保存的逐路径JSON。新版记录携入旧consumer6，或旧控制1记录仅改consumer为7，均不能取得来源资格。来源反证/域外不删除操作、不直接标漏洞或安全。当前运行指纹引用consumer7/控制2，旧冻结任务不静默升格。

## 4. 控制传播与逐路径信息

1. **正常与异常分开**：表达式按受限AST顺序求值；调用、属性、运算和布尔转换等保留可能异常边。它们是MAY路径，不是异常实际发生的witness。局部变量缺定义与已清理的except目标有独立处置。
2. **捕获为候选而非类型证明**：typed handler按可能匹配进入，也保留未捕获/匹配表达式失败路径；裸except覆盖其适用待决异常。handler内新异常不再交给同一try的其他handler处理。
3. **else只接正常完成**：try主体的返回/异常不进入else；else自身的异常不被这个try的handler重新捕获。
4. **finally保留待决退出**：记录进入时NORMAL/RETURN/RAISE。finally正常结束恢复待决退出；finally的return/raise替换它；若选定调用已到达则停止此路径的后续分析，不用操作后的代码污染此前关系。
5. **汇合不挑有利输入**：共同必要条件遍历全部候选执行路径求交；定义版本或来源不一致时合并为未知。每个`executionPaths`项同时保留该路径的条件、构造条件、操作输入、执行接收者及`finallyContext`。
6. **构造和使用分开**：查询输入绑定构造时定义；finally中改别名后新建查询与先建查询后改别名得到不同语法来源。except目标退出后的删除不保留为原参数/别名。

新增`executionPathAlternatives`、`constructionPathAlternatives`、`executionPathsTruncated`和`exceptionalEdges`用于解释证据范围。`exceptionFlowBoundary`明确这是有界可能异常路径，不是类型匹配、运行效果或政策证明。没有共同必要条件不等于“没有任何检查”，逐路径条件仍可用于后续调查。

`inputBoundary`继续限制输入为叶读取候选；整个表达式另有`expressionSource`。同参数/同定义不证明稳定属性、堆值、完整selector/write值相等或同资源实例。选定调用到达也不等于SQL生效、await完成、事务提交或授权正确。

## 5. 支持域、限额与降级

支持有限顺序、if、简单赋值、return/raise以及try/except/else/finally。循环内的选定操作、await/yield中的选定操作、except*、global/nonlocal及其他不支持语法不伪造完整异常CFG。未知声明/复杂赋值保留债务，防止将未建模声明误当成局部未定义的不可达证明；comprehension自身的迭代变量不当成handler局部绑定，lambda默认值与延迟body分开处理。

有限不可达只针对支持域内选定调用，不是整个入口安全；不支持控制/不透明求值妨碍判定时为UNRESOLVED。可能路径包含不可同时成立的条件组合时也不当作真实可执行witness；本批没有通用约束求解、Python运行时类型或反射/frame局部修改模型。

单源64KiB/AST12000节点、控制深度12、累计路径/表达式工作8192、并存路径128、可能异常边128、条件64、操作输入64、关系2048、路径调用64。逐路径详情最多16项/128KiB；详情超限单列债务，共同必要条件仍基于全部已分析路径求交，不能只对展示部分求交。路径/工作超限整体未决，不挑选剩余路径证明安全。

共用runner继续限制脚本32KiB、交换输入512KiB/输出256KiB、交换3秒/退出最多1秒；每reader32进程/1MiB源预算，POSIX CPU2秒/地址空间512MiB为可用平台附加约束。控制2资源约30KiB，没有扩大旧runner上限。新解析器局部屏蔽解析阶段SyntaxWarning，避免Python3.14对finally中return的告警混入runner合并输出而破坏JSON；不运行被审程序，也不吞掉结构/预算/运行时失败。

## 6. 最终源码实测

| 层 | 最终结果 | 验证边界 |
| --- | --- | --- |
| Java8定向 | **1170=251扫描编排+919后端**，0失败/错误/跳过；含planner27、写入AST Java9、H2选择56 | 选择集，不是全仓全量测试；1903份原输入及执行源摘要未变 |
| 当前v4追加 | **56=27planner+9写入AST+20H2**，0失败/错误/跳过；1772份原输入未变 | 与1170重叠，不相加 |
| Python解释器 | Python3.14.0/3.9.6各43项通过：控制2新增20、控制1原14、写入9 | 保留旧解析器真实测试，不是重复导入同一TestCase计数 |
| 新实物消费 | 12组实际worker-v4→mapper→冻结→scope→来源/恢复；5有限/7PARTIAL，8条件路径/4有限不可达 | 异常类型匹配仍MAY，不当真实类型证明 |
| 旧18组新消费 | 13有限/4PARTIAL/1UNRESOLVED；15条件/2有限不可达/1未决 | loop-selected明确整体未决，不冒充全循环支持；旧consumer6仍按控制1恢复 |
| 篡改/历史 | 新增5种异常边/待决退出/路径计数/路径输入/降级篡改拒绝；实际上一批consumer6观察恢复成功，强升7拒绝；原8种篡改继续通过 | 来源义务实际存在聚合，原消费者target ID直接核对，不把聚合ID误当原始ID |
| Native/H2 | 重抛、带待决异常的finally效果、捕获调用绕过后续检查、构造后finally改值、finally返回使后续操作不可达五场，各12claims/12来源；主审/新会话复核接收新字段，恢复无额外调用 | scripted模型；COMPLETED但OPEN/EVIDENCE_GAP、0 findings；不可达操作也未从审计计划丢掉 |
| 新真实框架 | 固定FastAPI0.121.1、SQLAlchemy2.0.44、httpx0.28.1、Starlette0.49.3，12场60请求，22次SQL效果 | 两身份及无效凭证；Session观察后rollback，不是提交或独立政策标签 |
| 新生产配对 | 10条必要条件、22个逐路径selector/字段值配对；16个有限不可达请求无SQL；2次SQL已发生但响应418，存在待决RAISE的兼容MAY路径 | 只匹配受控直接参数/简单谓词，不声称所有MAY路径都发生 |
| 原框架回归 | 18场90请求/48次SQL；16条共同必要条件、44个逐路径selector/字段配对；循环4次效果保留控制未知，8次不可达请求无SQL | 分支合流的输入现在可按路径配对，但不当独立检出率提升 |
| 契约/重建 | 新48文件双次字节一致，原72文件保持一致；60份实际worker输出及20golden通过19相关Schema；旧写入脚本未变，旧consumer5观察投影等价 | Schema/哈希数不是效果样本量 |

control2/control1/write1分别以正常PATH、缺Python和受控sleep超时运行真实子JVM，合计9例；结果与版本/脚本摘要逐项核对，故障无必要条件/有效写入/成功脚本摘要资格。最终报告路径见第7节，不以mock替代进程故障。

过程失败也保留：首轮受控生成器有一组嵌套缩进错误，未接受为有效12组，修正后另建r2目录并双次重建；首轮Java56项中1项测试错把来源聚合ID当原消费者ID，改为直接核原requirements身份后最终两组通过。没有改生产逻辑迎合错误断言，没有覆盖失败日志或旧输入。

## 7. 证据与封存

- 最终命令/环境/源摘要：`/tmp/authz-python-exception-final-invocation.json`、`/tmp/authz-python-exception-fresh-final-invocation.json`及各自result、java8.log、reports。
- 两Python日志：`/tmp/authz-python-exception-final-python314.log`、`/tmp/authz-python-exception-final-python39.log`。
- 框架：`/tmp/authz-python-exception-final-framework.json`和`/tmp/authz-python-exception-final-control-framework.json`；最终生产配对：`/tmp/authz-python-exception-final-runtime-pairing.json`。
- 故障：`/tmp/authz-python-exception-final-runtime-faults.json`；Schema/重建/旧观察等价：`/tmp/authz-python-exception-final-artifact-verification.json`。
- 原始有效实物：`/tmp/authz-python-exception-fixtures-r2`；独立重建`/tmp/authz-python-exception-fixtures-rebuilt`。Java测试只在final/fresh-final新副本写派生物；consumer6真实历史材料另复制为previous-control目录，原历史输入未改。
- 最终manifest：`/tmp/authz-python-exception-validation-manifest.json`；二次核验：`/tmp/authz-python-exception-manifest-verification.json`。登记最终源/文档、重现脚本、日志/XML、输入/派生、框架/配对、故障及改前22文件快照；执行源ledger含eval大语料，不能当生产源码数或成绩。

本机/tmp制品尚未受控长期归档，哈希核验不是签名供应链证明。后续批次保留本批摘要和源码快照，不回写历史清单伪造一致性。

## 8. 剩余项与下一优先级

这一步实质减少了“吞异常/else/finally路径不可分析”和“合流输入无法分支解释”的缺口，但不是完整异常/CFG或真实检出闭环。优先推进实际框架配置与跨文件/异步来源，主体真实性、连接/租户/对象实例与政策边界；再把跨入口状态、金额、事务、幂等、竞态及外部效果绑定到同一资源语境。

其他语言仍需独立生产纵切和漏洞/修复配对，不借Python测试证明。非claim、legacy、分片及跨执行器全路径、独立人工标签/live根因效果、生产权限/迁移、多节点隔离/GC/回滚和受控制品归档仍未达原P0—P5退出条件。新的政策权威/API/DDL、生产环境及计费live继续先确认；不能用UNKNOWN保留、测试数或本批有限不可达替代总体完成。
