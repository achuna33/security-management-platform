# Agent Python独立AST写入核验设计与实施

## 1. 本批实际关闭的缺口

日期：2026-11-19，Asia/Shanghai。承接原P0—P5和下一阶段设计，不另建运行时。

原consumer/4独立重查了冻结源码范围、调用顺序和valueUse引用，但字段/调用集合仍来自worker。攻击者可构造有真实源码坐标、又自洽删掉某字段的图，或给字面量字典键贴上另一个字段名，旧派生摘要重算后也不代表集合完整。本批新增**从冻结文件重新解析AST的独立实现**，在受限支持域内比较全部values调用、实参、字段、值使用和有限参数别名关系，而不是再次相信候选图。

本批“独立”指与worker提取实现、输入图及派生摘要分离；两端均使用Python标准库AST，不是不同解析器之间的多样性保证，也不是独立人工漏洞真值。**独立核验某操作的写入结构，不等于已经证明授权成立或漏洞存在。**

## 2. 改前影响与授权范围

实施前已核对八层影响；本批属于总设计§14原授权的事实、语义、消费/恢复及回归范围，没有新政策权威、权限/API、DDL、生产部署或live计费。

| 级别 | 绝对路径证据 | 实际联动 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:12` | 新consumer/5；保留consumer/4及旧版本来源身份与恢复含义 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonIndependentWriteAst.java:18` | 独立解析、有界子进程、源码摘要、图对照及缓存/累计预算 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_write_ast.py:28` | 只消费源码与操作锚点，标准库AST重建写入和有限别名，不导入worker或被审项目 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | 新核验版本进入policyDigest，旧运行不能静默取得新资格 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:470` | 自洽删字段、字典错名/值错绑、伪造/删除新派生记录及降级对抗 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:502` | 实际主审/新会话复核收到独立核验；H2落库与恢复，仍保留语义债务 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent多语言值来源与授权语义闭环设计-2026-11-18.md:109` | 主体/字段政策权威与生产配置不由本批决定 |

数据仍复用scope observation与冻结assessment JSON；没有改变worker-v4原始契约、Schema/golden、数据库表、UI/i18n或生产配置。后端镜像已有Python3，本批没有安装新解释器或包。跨语言平行实现不获得Python这份核验资格；legacy/非claim/分片路径也不自动继承。提示词没有修改，更没有预置漏洞结论。

## 3. 已实现的独立关系与限制

新增`python-independent-write-ast/1`，新消费为`python-fastapi-sqlalchemy-source-consumer/5`；facts/adapter仍是4，原`pythonWriteRecheck`及source-recheck/1保持原义。新字段`pythonWriteAstRecheck`另外记录核验状态、来源摘要、实际解析器版本、内置脚本摘要及逐项结构，不将原source-recheck状态偷偷升格。

独立解析器从完整冻结文件定位handler、实际execute调用和query：

1. 查询必须是执行参数本身，或同函数内唯一且先于使用的简单赋值所指的查询；把query锚点缩到内层不能隐藏外层values。
2. 从选定query沿有限方法链重新枚举所有values调用，保留内到外顺序；分别重建位置/关键字实参、字面量字典键、值表达式的真实UTF-8字节范围及AST类型。
3. 与worker逐项比较调用/字段数、名称、范围、实参和valueUse引用。匹配只限当前操作；不证明producer没有完全漏报其他入口或操作。
4. 对支持域内的显式字面量字段，记录`effectiveLiteralWrites`，按语法顺序保留同字段最后一次赋值的索引；所有先前赋值仍保留，不能据此声称先前表达式没有副作用。
5. 独立追踪有限Name/Attribute、同函数单次简单赋值和参数路径；与worker已解析的参数/别名声明对照。重写、控制结构、动态表达式或晚定义明确未决。该关系仅是语法来源，不证明属性稳定、身份真实或运行值相等。

支持域是已明确导入的update/insert名称、受限where/values/returning链、关键字或字面量字符串字典字段、有限函数边界及execute/简单query别名。动态键/spread、批量/混合参数、默认写入、未知方法链、复杂作用域、域外语法或超限不产生完整集合资格。复杂装饰器锚点等也不在普遍支持承诺内；完整Python作用域/CFG、类型绑定、框架配置、SQLAlchemy对象真实性及SQL/事务语义仍未完成。

## 4. 状态、恢复和资源守门

- `INDEPENDENT_AST_LITERAL_WRITES_MATCHED`：当前受限调用链的字面量写入集合及引用匹配；每个origin仍有自己的解析/未决状态。
- `INDEPENDENT_AST_WRITE_GRAPH_MISMATCH`：结构或执行/查询锚点存在独立反证；计划保留该操作及明确债务，不直接报漏洞。恢复/来源义务重新解析并拒绝伪造匹配结果。
- `UNRESOLVED`：解释器不可用、超时、源/工作预算、解析或不支持语法；不含已核有效字段资格。其他身份/实例/政策/控制债务始终保留。

生产子进程固定执行内置资源，命令为`python3 -I -S -B -X utf8 -c <trusted-script>`，工作目录为临时目录。被审源码只作为stdin JSON被解析，不运行、不导入、不触发应用启动。它不是执行不可信项目的沙箱；本批不新增任意代码运行能力。

预算：单文件64KiB、AST 12000节点、query链64层、values最多16调用/每调用128实参/64写入、别名/属性最多16跳；每reader最多32个子进程及1MiB累计输入源码。交换输出上限256KiB，单次交换3秒，退出等待最多1秒；超限/中断清理进程和IO线程。POSIX CPU2秒和地址空间512MiB是可用平台上的附加限制，不声称所有OS均执行同一内存限制。不存在解释器时不自动安装或回退为关键词证明。

新语义进入执行指纹；恢复核原冻结来源、解析器/脚本记录与实际派生结构。输入、版本或解析能力变化不能用旧记录自证新资格。旧consumer/4可以按其原来源契约读取，但不能携带或取得consumer/5独立AST资格；v1—v3同理。累计预算或运行环境差异导致重算不能一致时，保留证据缺口，不静默升级。

## 5. 实际验证结果

| 层 | 本批实际执行 | 证明与边界 |
| --- | --- | --- |
| Java8定向最终回归 | **1155=scan-orch251+backend904**，0失败/错误/跳过 | 含21项Python planner、9项新增独立AST Java测试、47项H2选择集；不是全仓测试 |
| 当前v4追加兼容 | **41=21planner+9独立AST+11Native/H2**，0失败/错误/跳过 | 原基础14组、来源26组、依赖30组重建v4另测，不重复累加到1155 |
| 解析器 | 本地Python3.14与系统Python3.9.6分别**9项通过** | 同一9项案例，不当18份独立业务样本；无生产容器演练声明 |
| 生产消费/恢复 | 原22组实物→真实mapper→冻结ZIP→FLOW→来源义务→恢复；**10匹配、12未决** | 含全部字段/调用、重复键/覆盖、晚定义及域外/限额，不冒充所有Python语义 |
| 自洽对抗 | 字段删除/错名、字典值与use同时调换、调用删除、缩query隐藏外层、假脚本摘要/缺记录/携新证明降级等 | 独立结构重建或恢复比较阻止新资格；不宣称已覆盖所有语义篡改 |
| 真实框架 | 固定FastAPI0.121.1/SQLAlchemy2.0.44/httpx0.28.1/Starlette0.49.3，**22场66请求**重新执行 | 仅仓库受控生成器，不执行被审归档；无效凭证401且0 SQL，rollback恢复 |
| 独立结果到实际效果配对 | **18次SQL字段集合、26个最终参数/别名写入值**与实际Session行相符 | 消费的是生产consumer/5派生结构，不是直接拿worker候选给框架做断言；测试输入是合成的，非生产政策 |
| 诚实未知 | 数值算式2次保留`VALUE_EXPRESSION_UNSUPPORTED`；late-alias两个有效身份500/0SQL | 字段集合匹配不代表表达式必执行；独立晚定义债务与真实失败相符，不强补运行值 |
| 真实运行时故障 | 3个子JVM：正常解释器匹配；PATH无解释器未决；受控sleep替身约3秒超时未决 | 后两者无effectiveLiteralWrites或脚本证明；不是生产部署/OS隔离验收 |
| 保真 | **1667份本批复制源输入、3964份记录源码/契约执行前后不变**；追加兼容自己的1536份源输入不变 | 数量含历史派生文件，不是独立漏洞真值数；所有测试先复制新目录，不覆盖历史批次 |

两条本批继续执行的写入Native/H2各12claims、12来源，真实主审及新会话复核均收到新记录；执行COMPLETED但**semanticCoverage仍OPEN/EVIDENCE_GAP、0 findings**，恢复不新增模型调用。scripted provider不是live模型，不作为检出提升分数。

初始验证修正记录：新增手写Java测试夹具先出现字节数组length拼写和未初始化valueUses问题；修正后13项定向通过。第一次1155选择集只有新增旧版本身份断言失败：聚合器会合并已包含的来源，不能假定原细粒度target ID仍是聚合Map的键；改为直接核原consumer/4 requirements目标身份，再核聚合来源全部RESOLVED。最终第二次1155全通过；生产实现未因该断言调整。上述失败日志保留，不隐去或算作最终通过。

本批没有重跑未改动的其他语言worker、Python worker原78项、Go模型Schema测试、Java17隔离worker或前端构建；不把旧批结果冒充新执行。未调用真实计费LLM、未建立独立人员标签、未做生产迁移/多节点/灰度验收。

## 6. 复现与证据

仓库可直接复现独立解析器案例：

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s AICodeaudit/backend/src/test/python -p test_python_write_ast.py -v
```

Java8环境按Python worker README设置，使用新生成/复制的制品目录运行原planner/H2命令，并追加`AuditPythonIndependentWriteAstTest`和`-Dauthz.python.writes.fixtureDir=<新目录>`。测试会写派生文件，禁止直接使用需保留的历史目录。

本批精确命令、环境、源摘要、日志与XML：`/tmp/authz-python-independent-ast-final-r2-invocation.json`及对应`-result.json`、`-java8.log`、`-reports/`；当前v4追加为`/tmp/authz-python-independent-ast-fresh-v4-*`。两套Python日志为`/tmp/authz-python-independent-ast-python-tests.log`和`/tmp/authz-python-independent-ast-python39-tests.log`。

真实框架结果`/tmp/authz-python-independent-ast-framework.json`；独立输出配对`/tmp/authz-python-independent-ast-runtime-pairing.json`；实际解释器缺失/超时探针`/tmp/authz-python-independent-ast-runtime-faults.json`。探针仅改变测试子JVM的PATH，不改生产解释器配置。

最终清单`/tmp/authz-python-independent-ast-validation-manifest.json`及逐条核验`/tmp/authz-python-independent-ast-manifest-verification.json`登记本批源码、测试、报告、命令、日志和制品。旧批manifest保留其历史摘要，不强行改成新代码摘要；临时制品仍需受控归档。

## 7. 原范围仍未完成的工作

本批关闭受限写入集合依赖worker自报这一缺口，**不等于下一阶段Python首包全部完成，更不是P0—P5完成**。继续独立Python定义/控制/返回与跨文件真实配置、主体真实性、资源实例/连接/对象键、动作/字段政策、跨入口状态/数值/事务/竞态/幂等、其余语言实质纵切、全执行路径、独立人工/live效果及生产门禁。不能再用更多同类字面量测试替代这些语义与效果要求。
