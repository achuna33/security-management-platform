# Agent Python独立控制与检查—使用关系设计与实施

日期：2026-11-19。范围：原P0—P5整改内，Python受限handler路径与检查—使用关系的独立重建。**本批已实施并验证，不代表Python首包、多语言检出能力或总体整改完成。**

## 1. 问题与设计目标

“函数中出现检查”“检查参数名与查询参数名相同”“有raise/return”都不足以证明检查约束了实际副作用。此前独立AST核的是写入结构，仍不足以区分：

- 检查结果被忽略或只赋值，不参与到达操作的条件。
- 失败分支退出与正分支执行；被捕获的异常、finally中的效果不能借用表面退出条件。
- 检查后重新赋值，操作使用另一个定义；先构造查询后再改变量，不能用执行时别名覆盖构造时输入。
- 分支汇合的多个定义、循环、死分支、两边均退出，以及选定操作之后的无关代码。

设计只增加从冻结源码独立推导的有限语法关系，帮助Agent看见上述差异；不预置漏洞标签，不替代身份、资源实例、政策或业务不变量判断。继续使用NativeAgentRuntime、HitDefectAuditOrchestrator、AuditLlmClient和进程内补码，不新增调度体系。

## 2. 八层影响与实施边界

沿用总设计§14已授权范围；本批实施前已做只读影响检查，本表归档最终锚点。新政策权威、权限/API、DDL、生产部署和计费live不在本批变更内。

| 级别 | 证据 | 联动与动作 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:89` | 新观察字段、版本分发、债务和恢复重算必须一致；不能只给模型加文本 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonOperationControl.java:8` | 新只读消费者独立核来源摘要、锚点、预算与结果缓存 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAstRunner.java:9` | 与旧写入AST共用有界子进程；须回归旧消费者及运行时故障 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | 控制实现及runner版本进入policyDigest，避免沿用旧资格 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:534` | 实际worker→mapper→冻结→scope→来源义务→恢复；派生篡改与降级反例 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:213` | 主审、新会话复核、H2落库及恢复真正消费控制记录 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/README.md:25` | 文档同步consumer6；worker-v4、Schema/golden不扩张 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计下一阶段实施设计-2026-11-19.md:109` | 政策权威、独立标签、真实环境和live预算仍需有效输入/授权 |

八层结论：直接调用和按consumer字符串的动态恢复联动已处理；对外API、数据表、UI/i18n不变，使用现有冻结observation JSON。测试、文档及执行指纹同步。旧写入AST是本批平行实现回归对象；其他语言、legacy、非claim及其他分片路径不自动取得此资格。worker源码、原Schema/golden和提示词没有修改，不新增漏洞诱导表述。

## 3. 数据流与版本

`冻结源码与handler/query/实际执行锚点 → 独立标准库AST → 有限控制与定义关系 → pythonOperationControlRecheck → scope及来源义务 → 主审/复核 → 恢复时重新计算`

- facts和adapter仍为v4；新增`python-fastapi-sqlalchemy-source-consumer/6`。
- 独立控制版本`python-operation-control-ast/1`；公共进程版本`python-isolated-ast-subprocess/1`。
- 原consumer5作为`INDEPENDENT_VERSION`保留，consumer4以及1—3按原含义恢复；旧记录不自动补上新资格，携新字段降级也不被接受。
- 派生记录包含来源/脚本摘要和实际解释器版本。恢复不信任保存的派生JSON，重新解析冻结材料并比较完整结构。篡改条件、输入、关系、path、脚本摘要或删字段导致来源义务无效；操作与未决债务不被删除。
- 写入AST脚本资源保持上一批字节；仅共用进程runner，并对返回的解析缓存深拷贝，防止调用者污染后续观察。

## 4. 独立关系与诚实边界

| 输出 | 有限含义 | 不能据此推出 |
| --- | --- | --- |
| `pathStatus`、`constructionStatus` | 支持域内选定操作/查询构造的条件、不可达或未决 | 全程序可执行性、异常全集或漏洞witness |
| `necessaryConditions` | 到达实际执行点的必要布尔结果与读取版本 | 条件足够、检查真实有效或授权正确 |
| `constructionConditions` | 查询表达式构造时的路径关系 | 构造就已执行SQL或提交 |
| `operationInputs`、`expressionSource` | 查询构造时selector/显式写入表达式中的叶读取候选，另带整个表达式范围 | 整个selector/write值等于任一叶值，或属性/堆值稳定 |
| `executionReceiver` | 执行接收者的有限语法来源 | 真实Session/连接/租户/资源实例 |
| `checkUseRelations` | 必要条件与操作输入是否来自同一参数路径和定义版本 | 运行时相等/不等、对象相同/不同或类型正确 |
| `preOperationCalls`、`reasonCodes` | 到达路径中的有限调用观察与未解析原因 | 任意调用无副作用、有效授权或完整调用图 |

三类关系分别为`SAME_BINDING_AND_PARAMETER_PATH_SYNTAX`、`SAME_PARAMETER_PATH_DIFFERENT_DEFINITION`、`DIFFERENT_PARAMETER_PATH_SYNTAX`。不同定义仍可能取相同值，不同路径也可能别名；同一路径也可能是动态属性，绝不转写为值等价或不等价。

顺序/if/return/raise形成有限handler分析。失败退出后的必要False与正分支True分别保留；仅调用/赋值而未用作分支的检查不成为有效guard。字面量死分支及两边退出可标`UNREACHABLE_IN_FINITE_HANDLER_FLOW`，不据此声称程序全局安全。分支汇合不选有利别名，查询输入绑定构造时状态，不受之后赋值污染；选定执行之后的无关代码不污染此前关系。失败退出路径中的调用也不污染实际可达的操作路径。

循环、try/finally等复杂控制、未知调用效果和不支持的作用域保留PARTIAL/UNRESOLVED。短路BoolOp/IfExp增加`SHORT_CIRCUIT_READ_EVALUATION_UNRESOLVED`，lambda、generator和comprehension不被当成即时读取，增加`DEFERRED_OR_COMPREHENSION_READS_UNRESOLVED`。`inputBoundary`明确叶读取候选不是必求值、稳定堆值或整个selector/write值相等的证明。

状态是`FINITE_HANDLER_PATH_RELATIONS`、`PARTIAL`、`UNRESOLVED`和`AST_BINDING_MISMATCH`。有限状态只表示该语法域内关系；部分结果仍带各自债务，不能用总体状态抹去缺口。

## 5. 资源与运行安全

只把冻结源码放入stdin JSON，执行仓库内置脚本；不导入worker、不执行/导入被审项目。命令为`python3 -I -S -B -X utf8 -c <trusted-resource>`，工作目录为临时目录。它是只读解析进程，不是任意被审代码的执行沙箱。

单源64KiB、AST12000节点、控制深度12/访问1024、条件64、输入64、关系2048、调用事件64；每reader至多32个子进程及1MiB累计源输入。脚本32KiB、交换输入512KiB/输出256KiB、交换3秒/退出最多1秒；中断/超时销毁进程并关闭IO线程。POSIX可用时附加CPU2秒、地址空间512MiB，属于best effort，不冒充跨OS强制内存隔离。缺解释器或超限不自动安装、不回退为关键词证明，也不伪造成功摘要。

## 6. 最终源码验证

下表对应最后一次短路/延迟边界及表达式范围修正后的源码。前一快照的first/fresh-v4日志仅保留为历史，不替代最终结果，各组数字不累加为检出样本。

| 验证 | 实际结果 | 边界 |
| --- | --- | --- |
| Java8定向回归 | **1162=251扫描编排+911后端**，0失败/错误/跳过；planner24、写入AST Java9、H2选择51 | 选择集，不是所有模块全量测试；1739份原输入及执行记录源码未变 |
| 当前v4追加兼容 | **48=24planner+9写入AST+15H2**，0失败/错误/跳过；1608份原输入未变 | 与1162重叠，不相加 |
| Python解析器 | Python3.14、3.9.6各23项：本批14+旧写入9，均通过 | 两个实际本地版本，不代表全部解释器 |
| 实际生产消费 | 18组worker-v4输出经实际mapper/冻结消费；11有限/7PARTIAL；路径14条件/2不可达/2未决 | 候选覆盖不代表完整操作枚举或召回 |
| 篡改/兼容 | 8种控制记录篡改或携新资格降级均拒；实际旧consumer5观察去除新字段后逐项等价 | 旧consumer身份与来源义务保留，不升级旧证明 |
| Native/H2 | 检查后改值、先构造后改值、吞异常、finally四场各12claims/12来源；实际主审和新会话复核收到新记录；恢复不额外调用 | 脚本化模型而非live模型；执行COMPLETED但覆盖OPEN/EVIDENCE_GAP、0 findings |
| 真实框架行为 | FastAPI0.121.1、SQLAlchemy2.0.44、httpx0.28.1、Starlette0.49.3，18场90请求；48次SQL效果 | 固定本地版本，不称最新；Session内观察后rollback，不证明提交 |
| 生产派生与行为配对 | 16条必要条件、40个对象selector值、48个字段值配对；8次selector未知保留；8次不可达请求无SQL | 仅受控简单谓词/直接参数字段，不把叶读取推广成任意表达式值 |
| runner故障 | control/write各正常、PATH缺Python、受控sleep超时，共6个真实子JVM；故障均UNRESOLVED | 无条件/有效写入/scriptSha成功资格；超时约3.24秒 |
| 可重建/契约 | 72文件双次字节一致；36份实际worker输出及20golden经19份相关Schema；旧写入脚本未变 | Schema、哈希和测试数不是授权真值 |

实际行为差异：check-then-change检查后改为next_id，效果落到foreign；query-before-change先构造，效果仍落到owned；swallowed-raise与try-finally中条件不匹配也可能执行SQL；both-exit/literal-dead的有效身份请求无SQL。这些只描述受控实物，不自动标成生产漏洞或政策正确。

## 7. 证据与可复验材料

- 最终命令/环境/执行前摘要：`/tmp/authz-python-control-final-invocation.json`、`/tmp/authz-python-control-fresh-final-invocation.json`；对应result、java8.log及reports目录保存最终日志/XML。
- 两Python日志：`/tmp/authz-python-control-final-python314-tests.log`、`/tmp/authz-python-control-final-python39-tests.log`。
- 原始18组：`/tmp/authz-python-control-fixtures-current`及独立重建目录；测试使用`/tmp/authz-python-control-final-history-fixtures`和fresh-final副本，未在原始/旧历史目录写派生物。
- 真实行为：`/tmp/authz-python-control-framework.json`；最终配对：`/tmp/authz-python-control-final-runtime-pairing.json`；故障：`/tmp/authz-python-control-final-runtime-faults.json`；兼容/契约：`/tmp/authz-python-control-final-artifact-verification.json`。
- 最终清单：`/tmp/authz-python-control-validation-manifest.json`；二次核验：`/tmp/authz-python-control-manifest-verification.json`。登记最终源码/文档、脚本、日志/XML、冻结输入和派生物，并实际重核执行前源摘要ledger及原输入摘要。执行源ledger递归包含大量eval语料，约9.1万项不是生产源码数、用例数或检出成绩。

这些是本机临时制品，尚未受控长期归档；清单不等同于签名供应链证明。清单封存后不为追新代码改写历史哈希；后续修正新建批次。

## 8. 下一步与退出条件

本批仅减少“有限控制关系仍靠worker自报/参数名猜测”的缺口。尚需：完整Python作用域/CFG/失败语义、跨文件配置和真实dependency override；主体真实性；连接/租户/对象实例；动作及字段政策；跨入口状态、金额、事务、幂等/竞态和外部效果。其他语言必须分别做实质纵切，不能借用Python证明。

后续优先独立确认资源实例与政策输入边界，建立历史漏检—修复对和独立标签，再验证根因级TP/FN/FP及case级FPR；没有独立材料时保留UNKNOWN，不以OPEN占比或通过数充当召回改善。非claim、legacy、分片及跨执行器全路径、生产权限/迁移、多节点隔离/GC/回滚也未完成。涉及新政策/API/DDL、生产环境或计费live仍需先确认，原P0—P5保持未完成。
