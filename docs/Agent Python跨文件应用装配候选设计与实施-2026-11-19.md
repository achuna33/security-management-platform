# Agent Python 跨文件应用装配候选设计与实施

日期：2026-11-19。状态：**consumer11装配候选已接线；完整A包入口发现、B包有效初始化及原P0—P5仍未完成。**

## 1. 目标与实际交付

承接`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent应用装配与有效授权证据闭环详细设计-2026-11-19.md:103`，本批把冻结归档内的跨文件router/应用声明、include链及额外曝光候选真正送入现有Python审计观察，而非只新增设计或关键词。沿用总方案§14的开发范围及已列明影响，不新增外部启动/政策权威、平台API/权限、DDL或生产部署。

当前版本为`python-fastapi-sqlalchemy-source-consumer/11`与`python-source-application-assembly/1`，新增`pythonApplicationAssemblyRecheck`。worker-v4及原覆盖1、模块1、控制3/2/1、写入1和公共runner保持原字节/语义。旧consumer10新增独立常量，恢复仍按原覆盖合同；仅将版本字符串强升11、缺少新观察或降级夹带新观察均不能获得新来源资格。

**没有完成的发现链必须单列**：现有worker仅在同文件已有应用挂载时生成相应route及操作，本批不会把装配器发现的额外候选静默加入冻结入口清单。`entryInventoryQualification=SUPPLEMENTAL_HANDLER_EXPOSURES_NOT_ENTRY_SNAPSHOT_DISCOVERY`及对应scope债务保留。因而本批不是“跨文件未发现handler全部检出”的完成证据。

## 2. 改前影响与写集合

改前依据为上述详细设计§8的分级清单。新增范围之外继续原确认门禁。改前将上一批清单登记的49份仓库源码/文档逐项匹配SHA后保存至`/tmp/authz-python-assembly-previous-source-snapshot`；原manifest不改写。

| 级别 | 实际位置 | 实施动作 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:12` | consumer11/旧10版本隔离、新观察规划和完整重算、完整模块来源及债务 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:528` | 新解析器版本进入原policyDigest；旧资格不自动升级 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_application_assembly_ast.py:1` | 新独立固定AST解析器，不导入或执行被审模块 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonApplicationAssembly.java:10` | 有界冻结目录、字节、UTF-8、预算、缓存与故障处理 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:23` | 15组实际worker制品、新结构篡改及真实旧10恢复；旧4/5降级投影显式去掉新字段 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:500` | 三场新双审/H2恢复及全部当前v4样本的完整模块实际交付 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/eval/generate-python-assembly-fixtures.py:1` | 新受控制品生成器，历史输入先复制后执行 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/eval/run-python-assembly-fixtures.py:1` | 仅执行可信生成器输出，采集真实route表/provider对象关系/HTTP/SQL |
| 仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditClaimSourceRequirements.java:178` | 沿用完整范围包含折叠，不另改来源合同或放宽校验 |
| 需继续 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:293` | 未挂载handler尚不生成操作；须下一增量补事实/入口发现，不能借补充观察宣称闭环 |

新增AST/reader各有独立测试；配置、数据模型、UI/i18n及平行语言consumer不改。文档同步只追加当前状态，不能将新测试数回填到旧快照。

## 3. 有限装配关系与边界

### 3.1 已解析的候选关系

- 显式导入、模块别名、有限变量别名、重导出和有包初始化文件的相对导入，定位唯一`FastAPI()`/`APIRouter()`构造声明。
- handler装饰器的字面量path/method及`APIRouter.prefix`；逐来源保留各include的parent/child、prefix、选项和绑定来源。
- 跨文件及嵌套include的完整声明链、多应用、多次挂载和重复path；不将不同构造声明合并为同一应用。
- 顶层同模块登记/include的有限源码先后关系；登记晚于include时标记`INCOMPATIBLE_IF_LEXICAL_EVENTS_EXECUTE`，仍不是运行不可达证明。
- 条件/函数内include单列执行条件未知。**延后语句的源码位置不能证明其执行先后**，也不能让内层延后事件给外层顶层include提供虚假的已就绪时点。

所有曝光的`resolution`均为`DECLARATION_MOUNT_CANDIDATE_NOT_EFFECTIVE_EXPOSURE`，不是部署生效、内存实例或有效provider绑定。按文件排序仅用于稳定枚举，不用于执行顺序。

### 3.2 未决、污染与来源

工厂调用、未知/重绑定接收者、星号/歧义/循环导入、动态prefix/options、自定义装饰器、框架遮蔽均保留原因；`mount`、直接add_api_route、中间件、router/routes/provider/override相关引用进入影响来源及债务。未知影响不被忽略后用于安全负向证明。

全部扫描到的非空模块作为完整`DECLARATION`来源；空包初始化文件仅进摘要，不虚构范围。任一模块解析失败，装配结果整体未决，不悄悄删文件。重复key、危险路径、缺字节、无效UTF-8及handler锚点/SHA错误拒绝。handler范围须为两个非负有序整数，不能让浮点或bool借数值相等通过。

没有应用候选只表示本支持域未解析出关系，不能断言部署中不存在路由。工厂两次调用仍未决，不因为都叫`app`就接到同一声明。

### 3.3 预算

目录4097探测、超过4096未决；Python最多32文件、单64KiB、总256KiB；每reader最多32进程/8MiB输入，深拷贝缓存。AST累计20000节点、关系工作16384、include/影响引用各128、曝光64、绑定/挂载深8。触限保留明确失败，不截断伪装完整。

公共runner维持隔离启动、输入512KiB/输出256KiB及受控超时；CPU/地址空间设置仍为best effort，不是生产OS隔离、容量或多节点验收。新脚本约23KiB，在原runner的32KiB脚本读取域内。

## 4. 来源交付、恢复与历史兼容

消费者恢复读取同冻结归档，重算整个新观察并逐项比较，检查完整模块SHA和字节/UTF-16范围。删除mount/exposure/source、换接收者/顺序/目录摘要、伪造SHA、缺字段及降级夹带新字段均拒绝。

完整模块可能包含原来的多个较小来源，现有包含折叠使来源义务数量减少；这不是材料减少或校验放宽。扩大回归的初次失败中26项是旧H2计数断言，另1项是旧planner的片段数量下界；已据完整模块范围核实并改为对应精确数量，保留两轮工具消息的完整原文/SHA检查，而非删除失败断言。最终结果见§8。

主审和新会话复核实际收到完整模块，H2恢复不产生额外模型调用；新增三场分别为跨文件mount、工厂未决、应用override。它们使用scripted模型，`COMPLETED`但`OPEN`、0 findings，不是独立检出成绩。

## 5. 受控框架行为与生产候选配对

15组源码、32个实际应用对象、128请求、56次SQL。FastAPI0.121.1、SQLAlchemy2.0.44、httpx0.28.1、Starlette0.49.3。只运行可信生成器，runner不接收审计归档。

| 分组 | 观察 | 资格边界 |
| --- | --- | --- |
| 26个应用 | 候选path/method及重复次数与真实route表，在受控初始化条件下相配 | 不证明被审项目启动根或模块执行顺序 |
| 4个应用 | 条件/延后include候选，实际可执行或未执行；保持条件未知 | 不将源码if True或实际一次执行推广为必执行 |
| 2个工厂应用 | 实际各有不同挂载路由，生产解析器没有对应实例声明关系 | 单列缺口，不按名字补写为已解析 |
| 同模块include时点 | include后才登记的route不在真实复制表；已有worker仍可能给出该候选入口 | 新观察标记时点不兼容，不把旧入口facts当有效曝光；入口发现纠偏仍待完成 |
| provider对象 | 真实route的override provider指向实际接收应用；应用override与router上自建同名属性行为不同 | 受控运行观察，生产仍不取得有效provider/身份/政策资格 |

配对使用同一源码SHA，保留原始候选、实际route表、provider对象标签及SQL参数。没有匹配的动态实例/未决条件不混入已解析计数。配对材料：`/tmp/authz-python-assembly-final-runtime-pairing.json`；原始框架：`/tmp/authz-python-assembly-framework.json`。

## 6. 下一必要增量：真实入口发现与有限初始化

本批没有替代详细设计A/B包的完整要求。下一步在源码支持域内补真实入口发现，而不是等待外部政策后停止：

| 影响层 | 接缝与待做关系 |
| --- | --- |
| 提取/动态引用 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:293`：保留未挂载handler/操作声明，跨文件mount后形成条件化曝光；纠正同模块include复制时点 |
| 契约/共享DTO | worker-v4当前没有独立的未挂载handler集合；须新增明确版本，核对PythonAuthorizationFacts、服务端decode、严格Schema/golden和旧consumer，不静默扩大旧合同 |
| mapper/入口清单 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/pipeline.py:117`及`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/scan/inventory/FactsRouteEntryNormalizer.java:31`：新增候选进入真实清单，应用/挂载/条件上下文进入entryKey及快照；不能把条件未知当运行可达 |
| 数据/恢复 | 核对既有快照/计划JSON和版本失效，无默认DDL或旧任务自动升级；声明候选和已枚举入口分母必须分开 |
| UI/i18n | 若新增coverage/原因无法在现有视图准确表达，先单列契约影响；不显示为“全支持” |
| 测试/文档 | 未挂载→跨文件真实进入任务、重复/遮蔽/时点、同一handler多应用、恢复、分母及双审；更新实际语言支持域 |
| 平行实现 | inventory其他语言、ENTRY/FLOW、legacy和非claim路径核对，不赋予新资格；原覆盖/模块/控制/写入保持版本解释 |

完成入口发现后继续B包：有限启动假设、模块初始化、工厂调用上下文与生命周期；再连接可信主体、DB/Tx、租户/对象实例及动作/字段政策、跨入口不变量。新增外部配置/政策权威、API/权限、DDL、生产或付费live继续单独确认。

## 7. 验收口径

工程接线、受控框架行为、独立人工标签、live Agent效果分开。Schema、AST、H2或SHA全绿不能替代各语言根因召回、未知分母、生产权限/迁移/隔离/回滚/GC/归档和成本门禁。完整跨执行器/非claim路径及原P0—P5仍待完成。

## 8. 最终验证与封存

本节由本批实际最终命令和清单补记，不能用较早脚本快照代替最终源码。

| 层 | 实际最终结果 | 不授予的资格 |
| --- | --- | --- |
| Java8定向 | `authz-python-assembly-final`：1229=251扫描编排+978后端，0失败/错误/跳过 | 不是全部项目测试或效果分母 |
| 当前v4重叠追加 | `authz-python-assembly-fresh-r2`：115=39planner+8装配reader+8覆盖reader+9模块reader+9写入AST+42H2，0失败/错误/跳过 | 与1229重叠，不能相加 |
| Python | 3.14与3.9各115=原90+装配25，全部通过 | 不代表其他语言/框架 |
| 双次制品 | 新107文件，旧覆盖120/模块71/控制72/异常48/异步32，逐字节一致 | 只在受控生成器材料上验证 |
| 旧10解释 | 写入22/控制18/异常12/异步8/模块13/覆盖17，共90观察投影逐项等价；六份原AST脚本SHA不变 | 不为旧job补写新装配资格 |
| 原worker合同 | 166份实际worker结果+20golden，经19相关Schema | 不改变worker-v4，不证明额外入口发现完成 |
| 新观察对抗/恢复 | 九类删改/换接收者/顺序/摘要/降级拒绝；真实旧10读取来源通过，强升11拒绝 | 未知关系不借新版本变确定 |
| 实际子JVM | 全部Maven结束后独立21次：新装配1与原覆盖1/模块1/控制3/2/1/写入1，各正常、缺Python、受控超时 | 故障UNRESOLVED，不含成功关系/来源资格；非生产隔离验收 |

两次Java各2687/2556份原输入及执行源摘要未变。初次扩大回归115项有27失败，保留原日志，原因及修正见§4；不把失败快照归入最终通过。早期23项AST通过之后又加入延后顺序及非法handler范围两项，最终以两Python各115及当前脚本摘要为准；受控配对重新绑定最终脚本SHA，没有修改旧配对结果。

文件索引：

- 最终命令/环境/执行源：`/tmp/authz-python-assembly-final-invocation.json`、`/tmp/authz-python-assembly-fresh-r2-invocation.json`及相应result、java8.log、reports。
- Python：`/tmp/authz-python-assembly-final-python314.log`、`/tmp/authz-python-assembly-final-python39.log`。
- 制品/合同/历史：`/tmp/authz-python-assembly-final-artifact-verification.json`；原输入`/tmp/authz-python-assembly-fixtures`及独立重建`/tmp/authz-python-assembly-fixtures-rebuilt`。测试只向新history-fixtures副本写派生物。
- 实际框架/配对：`/tmp/authz-python-assembly-framework.json`、`/tmp/authz-python-assembly-final-runtime-pairing.json`；21个子JVM：`/tmp/authz-python-assembly-final-runtime-faults.json`。
- 改前49份仓库来源：`/tmp/authz-python-assembly-previous-source-snapshot/index.json`；原清单为`/tmp/authz-python-overrides-validation-manifest.json`，不改写旧SHA。
- 本批最终封存：`/tmp/authz-python-assembly-validation-manifest.json`；独立二次核验：`/tmp/authz-python-assembly-manifest-verification.json`；脚本`/tmp/authz-python-assembly-seal.py`。

封存及二次核验须证明新清单全部字节/SHA一致、两次执行源/原输入ledger一致、49份改前材料与上一清单相同且原manifest未改写。ledger含大eval语料，其记录数不能当源码数、测试数或检出效果。临时目录与SHA仍非签名长期归档；本批不是有效部署/身份/政策、独立人工/live召回或生产上线证据。**原P0—P5保持开放。**
