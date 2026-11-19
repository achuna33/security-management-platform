# Agent Python异步调用与直接Await关系设计与实施

日期：2026-11-19。承接原P0—P5及Python异常控制2。**本批已实施有界await语法与异常路径接线；不代表完整异步执行、主体/资源政策或总体检出能力完成。**

## 1. 问题与实现决策

实际worker已经能从显式导入的AsyncSession形参抽取execute/scalar/scalars候选，但控制2把Await与其他不透明表达式一起拒绝。因此真实`await db.execute(query)`虽有来源事实，却不能取得独立的handler条件、构造时输入和异常路径关系。

本批不是继续增加同源worker字段，而是新增控制3，分别输出“选定调用的语法到达”“是否被直接Await包裹”“handler种类”。直接await不是完成、提交或真实身份/资源实例证明；没有直接await也不等于此调用永远不被调度，可能存在别名/任务/稍后await等尚未建模行为。

控制3不能原地替换控制2：旧consumer7使用原控制2脚本恢复，旧6使用控制1；新任务为consumer8，版本和内置脚本摘要参与当前指纹及恢复。一次早期实现尝试直接扩控制2，随后在最终验证前撤销，旧控制2资源及其原20项测试均逐字节恢复到上一批封存SHA，另建控制3和10项独立异步测试；没有把变更后的脚本冒充旧版本。

## 2. 影响清单与授权边界

本批沿用原总设计§14已授权的Python控制/来源/真实消费范围。只读检索确认worker已有AsyncSession候选，缺口在独立消费者；不改政策权威、权限/API、DDL、生产环境或计费live。

| 级别 | 绝对路径证据 | 联动要求 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_operation_control_async_ast.py:57` | 独立定位直接Await与handler语法，不由worker或模型自报执行资格 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_operation_control_async_ast.py:218` | Await进入表达式分析、保留中断/取消债务和可能异常边，不能将await当作无副作用同步包装 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonOperationControl.java:8` | 控制3/2/1分别加载资源，缓存键包含解释版本；旧语义不可升级 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:99` | consumer8消费，旧7/6按控制2/1恢复；完整派生结构重新计算 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:693` | 实际worker/mapper/冻结/来源义务，直接await伪造和真实旧7记录恢复 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:267` | 六场主审/新会话复核/H2/恢复真正收到异步记录，不只测解析器 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | 原指纹已引用consumer/控制版本常量，本批自动变化，不另建运行时 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计下一阶段实施设计-2026-11-19.md:109` | 实际生产配置/override、跨文件绑定、可信主体和业务政策、live费用仍需有效输入/授权 |

八层检查：直接调用和按版本字符串的动态分发已联动；共享契约/数据继续复用scope观察与冻结JSON，缓存身份区分版本。API、DDL、UI/i18n不变；测试、README/方案、执行指纹及控制2/1/写入平行解释器同步验证。worker源码、facts-v4原wire、Schema/golden、提示词与公共runner不变。其他语言及非claim/legacy/分片路径不得继承本批资格。

上一批30份仓库源/文档的字节保留在`/tmp/authz-python-async-previous-source-snapshot`并逐项匹配旧manifest SHA；其中两个Java文件在本批早期试改后按旧内容重建归档，并以旧SHA确认，并非宣称整个工作树未经修改。上一批manifest未重写。

## 3. 版本、字段与恢复

- facts/adapter仍4；新消费者`python-fastapi-sqlalchemy-source-consumer/8`，新控制`python-operation-control-ast/3`。
- consumer7作为`EXCEPTION_VERSION`显式映射控制2；consumer6映射控制1，旧5/4/1—3原义保留。现有公共runner仍`python-isolated-ast-subprocess/1`，旧写入资源未改。
- 新`executionEvaluation`包含`kind`、`awaitSource`、`handlerKind`和独立边界。kind是`DIRECT_AWAIT_SYNTAX`或`CALL_WITHOUT_DIRECT_AWAIT_SYNTAX`，不命名为“已执行/已完成”。
- `AWAIT_SUSPENSION_OR_CANCELLATION_UNRESOLVED`始终保留await的挂起/取消未知；`AWAIT_SUSPENSION_OR_CANCELLATION_MAY_INTERRUPT`记录可能中断边。async handler无直接Await另留`ASYNC_HANDLER_CALL_WITHOUT_DIRECT_AWAIT_SCHEDULING_UNRESOLVED`。
- 继续输出共同必要条件、逐路径构造/输入/接收者及finally待决退出。遇到await前的调用失败被捕获时，不能借用后面尚未执行的检查。
- 来源义务恢复重新解析冻结源码，核版本、内置脚本摘要及完整派生结构。改await kind/source、删evaluation、新记录降级consumer7、旧7仅改consumer8均不能取得资格；操作与未决债务保留。

## 4. 支持域与不做的推断

直接await选定调用、选定调用之前的普通await、await布尔条件和finally中的await可产生有界语法关系；参数/属性来源仍不是稳定堆值或运行时类型。调度包装如`await schedule(db.execute(...))`不被标成对execute的直接await；未await调用、返回coroutine都只记录语法事实，不直接判漏洞或安全。

**不能把awaitable的输入当作await的返回对象。**例如`statement = await query_expression`不意味着statement与query_expression相同；控制3返回`AWAITED_QUERY_RESULT_BINDING_UNRESOLVED`，不给出伪造的查询输入资格。真实worker尚未支持这一query结果绑定，本批也不补猜测。普通先构造query、await别的调用、再改别名后执行，则保留query原构造时定义。

选定调用到达时停止其后分析；因此不证明coroutine被调度、await完成、SQL效果、commit/rollback、TaskGroup/gather/回调、调度公平性、取消如何匹配实际handler，或后续副作用。typed handler仍为保守MAY匹配，取消不是已确认的运行时异常类型。await/comprehension/不透明复杂表达式中的选定操作仍未决；async with/for、协程结果值、任务别名与跨文件/反射/真实dependency override均未形成完整模型。

控制3脚本小于32KiB，公共runner未扩上限；其余源/AST/路径/工作/输出预算沿用控制2。截断/域外/无解释器/超时保持未决，不用关键词兜底；脚本只解析冻结文本，不导入或运行被审项目。提示词没有变化，更没有预置漏洞结论。

## 5. 真实框架与测试环境

实际运行固定FastAPI0.121.1、SQLAlchemy2.0.44、httpx0.28.1、Starlette0.49.3；异步新增测试专用aiosqlite0.21.0与其实际安装的typing_extensions4.16.0。新依赖仅位于`/tmp/authz-python-async-test-deps`，通过测试进程PYTHONPATH加载，未修改仓库依赖/镜像或原框架venv，不宣称生产已部署或这些是最新版本。

执行器仅运行仓库控制的8组生成器，不执行任意被审归档；使用真正AsyncSession、AsyncEngine和ASGI请求，在同一event loop内执行，各请求观察SQL/参数、Session中行，随后rollback复原。schema/基线创建与请求内效果分开，不能把测试rollback当作生产提交证明。未await受控场景的RuntimeWarning保留于记录，但静态结论不靠警告文本。

语言/框架参考为原始文档：`https://docs.python.org/3.9/reference/expressions.html#await-expression`与`https://docs.sqlalchemy.org/en/20/orm/extensions/asyncio.html`。本批完成度由下面实际生产与运行证据决定，不以文档存在替代验证。

## 6. 最终源码实测

| 层 | 最终结果 | 边界 |
| --- | --- | --- |
| Java8定向 | **1179=251扫描编排+928后端**，0失败/错误/跳过；含planner30、写入AST Java9、H2选择62 | 选择集非全仓全量；2017份原输入和执行源摘要未变 |
| 当前v4追加 | **65=30planner+9写入AST+26H2**，0失败/错误/跳过；1886份原输入未变 | 与1179重叠，不相加 |
| Python | Python3.14.0/3.9.6各53项：控制3新10+控制2原20+控制1原14+写入9，均通过 | 新测试单独模块，无重复导入TestCase虚增；最终r2日志对应await结果绑定修正后源码 |
| 实际异步消费 | 8组真实worker-v4→mapper→冻结→来源/恢复，均PARTIAL且有条件路径关系；直接await与非直接await分别可见 | 候选发现不等于操作枚举完整；async挂起债务不闭合 |
| 篡改/旧资格 | 新4种evaluation/降级篡改拒绝；真实上一批consumer7/控制2观察恢复成功，强升8拒绝；12组旧7观察投影逐项等价，旧5投影仍等价 | 旧7/6分别运行控制2/1原脚本，原脚本与写入脚本SHA保持 |
| Native/H2 | await检查、检查后改值、先构造后改值、未await、finally待决raise、捕获await前调用绕过后续检查六场，各12claims/12来源；主审和新会话复核实际收到evaluation，恢复无额外调用 | scripted模型；COMPLETED但OPEN/EVIDENCE_GAP、0 findings，非真实模型检出成绩 |
| 异步真实行为 | 8场40请求，8个无效凭证401/0SQL；20次SQL效果，8条必要条件及20个逐路径selector/字段值配对；未await4个有效请求0SQL；finally待决raise4次已有SQL但响应418 | 只对受控直接参数/简单谓词配对；不是“无直接await就永不执行”或取消行为验证 |
| 原同步回归 | 原18场90请求/48SQL，16必要条件、44逐路径selector/字段；原异常12场60请求/22SQL，10必要条件、22逐路径selector/字段 | 循环4效果的控制未知仍在；三组不合并成检出样本量 |
| 契约/重建 | 新32文件双次字节一致，原72/异常48不变；76份实际worker输出+20golden经19相关Schema；旧控制2/写入资源未改 | Schema/文件数非语义oracle |
| 运行故障 | 控制3/2/1及写入1各正常/缺Python/受控超时，共12个真实子JVM；成功脚本摘要匹配，故障UNRESOLVED且无成功资格 | 超时约3.25秒；不等于生产隔离/多节点门禁 |

本批过程材料未覆盖：最初Python46项中1项因不支持await结果绑定报错，临时放宽后又在语义检查中发现输入/结果身份不可借用，最终改为明确未决；最终两版本各53项以及1179/65均在此修正后运行。先前65通过仅属于早期快照，不替代最终日志。

## 7. 可复验记录

- 最终命令/环境/源ledger：`/tmp/authz-python-async-final-invocation.json`、`/tmp/authz-python-async-fresh-final-invocation.json`及对应result、java8.log、reports。
- Python最终日志：`/tmp/authz-python-async-final-r2-python314.log`、`/tmp/authz-python-async-final-r2-python39.log`。
- 新实物：`/tmp/authz-python-async-fixtures-current`、`/tmp/authz-python-async-fixtures-rebuilt`；Java只在新final/fresh-final副本写派生物，旧7/6历史另复制，不写回原目录。
- 真实框架：`/tmp/authz-python-async-final-framework.json`、`/tmp/authz-python-async-final-control-framework.json`、`/tmp/authz-python-async-final-exception-framework.json`；配对：`/tmp/authz-python-async-final-runtime-pairing.json`。
- 兼容/契约：`/tmp/authz-python-async-final-artifact-verification.json`；故障：`/tmp/authz-python-async-final-runtime-faults.json`；测试依赖安装日志：`/tmp/authz-python-async-test-deps-install.log`。
- 最终manifest：`/tmp/authz-python-async-validation-manifest.json`；二次核验：`/tmp/authz-python-async-manifest-verification.json`。登记源码/文档、固定测试依赖、脚本、日志/XML、输入/派生及上一批30份源快照；执行源ledger递归含eval大语料，不是生产源码数/测试数/效果样本。

临时制品仍未受控长期归档，SHA二次核验不是签名供应链证明。后续变化新建批次并保留本批源与摘要，不更新旧清单伪造历史一致性。

## 8. 原范围剩余工作

本批只减少“await导致已有候选无法独立控制分析”和“调用到达与直接await混淆”的缺口。跨文件声明/运行配置、真实dependency override、主体真实性、连接/租户/对象实例与动作/字段政策仍缺；状态/金额/事务/幂等/竞态和外部效果仍需跨入口不变量与真实修复对。

其他语言不能借Python通过获得能力；非claim/legacy/分片/跨执行器全路径、独立人工/live效果、生产权限/DDL/多节点隔离/GC/回滚及受控归档仍须原门禁。新的政策权威/API/DDL、生产环境或计费live先确认。原P0—P5保持未完成，不用测试数、OPEN保留或有限语法资格替代总体目标。
