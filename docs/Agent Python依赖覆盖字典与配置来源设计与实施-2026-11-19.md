# Agent Python依赖覆盖字典与配置来源设计与实施

日期：2026-11-19，Asia/Shanghai。本批承接原权限与业务逻辑审计整改方案 P0—P5，在已授权的冻结源码审计范围内继续开发；不引入新的配置权威、政策权限、对外API、DDL或生产变更。

## 1. 本批解决什么

上一批 consumer9 能定位跨文件 provider 声明并交付完整身份模块，但 `dependency_overrides` 仍只有泛化未决提示。由此存在三个具体信息缺口：

1. 覆盖注册可能在 handler/provider 导入链以外的 bootstrap 文件；只沿依赖链补码，模型看不到实际配置材料。
2. 同一个 key 先覆盖、后改回、清空或删除时，不能将第一次出现的替代函数当作最后配置；不同应用实例的覆盖不能混用。
3. 替代函数有自己的依赖签名；不得因原 provider 有凭证检查，便默认替代函数仍执行该检查。

本批新增**有限源码顺序字典变换**及其来源交付，而非再给关键词一个风险分数。实现保留每次写入、删除、清空、重置和字面量update，在明确前提下重算单个源码模块中的最后键映射；独立定位原函数/替代函数、应用构造声明和替代函数的依赖。相关完整模块实际送达主审和新会话复核，恢复时重算。

**不能由此推导的结论**：哪个模块在部署时真正被导入、导入先后/回调是否执行、应用/函数对象身份是否稳定、主体可信、政策允许或漏洞成立。没有静态引用也不是没有运行时override的证明。

## 2. 改前影响面与授权边界

本批修改前已输出只读分级清单，沿用总设计 §14 已确认的实施范围。以下为当前实现定位；不把实施后行号冒充改前行号。

| 级别 | 证据位置 | 联动处理 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:12` | consumer10，显式保存consumer9；新字段进入规划、债务及来源恢复 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:200` | 重算完整覆盖变换、逐模块校SHA/字节/坐标，复用DECLARATION义务 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | 新解析器版本纳入policyDigest |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:849` | 多配置制品、完整来源恢复、十类篡改及真实旧consumer9记录 |
| 很可能，已落实 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:457` | 配置模块不只存在于scope；两轮实际工具消息均断言完整原文和SHA |
| 仅相关，保持原义 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:188` | 原worker override未决语义不删，不把新静态关系写回成worker成功 |
| 需确认，未实施 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent权限与业务逻辑审计下一阶段实施设计-2026-11-19.md:159` | 部署入口、有效配置/政策权威及外部证据接入须另做确认 |

八层结论：调用和字符串版本分发、scope JSON/恢复与缓存、来源义务、历史测试/平行解释器、配置/能力文档须联动。继续复用冻结归档、NativeAgentRuntime、既有来源工具及assessment，不改worker Schema、数据库、UI、i18n或提示词；无新增生产权限和计费live。

## 3. 版本与处理链

| 对象 | 本批版本 |
| --- | --- |
| 当前consumer | `python-fastapi-sqlalchemy-source-consumer/10` |
| 新独立解析器 | `python-source-dependency-overrides/1` |
| 新观察字段 | `pythonDependencyOverrideRecheck` |
| 既有跨文件解析 | 仍`python-frozen-module-dependencies/1`，原资源不改 |
| 控制分析 | 仍控制3；旧consumer8/7/6分别控制3/2/1 |
| 原worker | facts/adapter仍4，原未决图和Schema不改 |

consumer9保留模块解析1、控制3，不自动取得覆盖变换字段。旧9只改版本升10缺少新派生记录时拒绝；新10携新字段降9也拒绝。更早4/5/6/7/8保持原解释；历史原义与当前资格分开，不回写旧指纹。

```mermaid
flowchart LR
  A["冻结归档、原worker-v4事实"] --> B["原模块解析1：原依赖声明和源码"]
  A --> C["新覆盖解析：有界扫描全部冻结.py"]
  C --> D["应用/函数声明与每次字典操作"]
  D --> E["每个源码模块独立的有限顺序变换"]
  D --> F["替代函数自己的依赖声明"]
  E --> G["未决前提、配置/替代provider完整源码义务"]
  F --> G
  B --> G
  G --> H["主审与新会话复核：实际源码送达"]
  G --> I["冻结恢复：完整派生结构重算比对"]
  H --> J["继续保留有效配置、主体/实例/政策未知"]
```

## 4. 有限变换语义

### 4.1 接收者和函数声明

独立识别唯一显式导入、有限模块别名/重导出、静态包相对导入以及单写局部模块别名，回到冻结的函数或 `FastAPI()`/`APIRouter()` 构造赋值声明。工厂和绑定冲突、星号导入、动态表达式、歧义模块、循环/超限明确未决。

handler装饰器接收者与配置接收者指向相同冻结构造声明时，记录 `SAME_FROZEN_CONSTRUCTOR_DECLARATION`；其他对象或尚未证明mount关系的router记录 `OTHER_OR_UNMOUNTED_DECLARED_RECEIVER`。两者均不证明运行时对象同一；当前未实现完整router挂载、应用工厂/闭包及部署实例绑定。

声明时defaults/annotations/decorators、类内global、推导式walrus及match捕获等名称改写保守计入绑定冲突；推导式局部迭代变量不误作模块重绑定。装饰器函数可保留完整源码，但不能据其裸声明取得稳定函数key资格。

### 4.2 支持的字典操作

| 源码操作 | 变换 |
| --- | --- |
| `app.dependency_overrides[original] = replacement` | 同一声明key的最后写入覆盖此前写入，全部历史行仍保留 |
| `del app.dependency_overrides[original]` | 在操作成功的前提下移除该key，记录knownAbsentKeys；不证明删除不会KeyError |
| `app.dependency_overrides.clear()` | 在标准dict且调用成功前提下清空已枚举映射 |
| `app.dependency_overrides = {...}` | 字面量有序重置，保留重复key的每个绑定，最终映射按顺序重算 |
| `app.dependency_overrides.update({...})` | 字面量有序更新，不借第一个key或第一个provider断言最后配置 |

`sourceOrderTransforms`按**配置所在源码模块 + 接收者声明**分组。不把归档路径排序当模块导入顺序，不把不同模块的变换拼成一个“全局有效配置”。初始映射未知时保留`remainingKeysUnknown`；没有成功枚举的键不得当作不存在。

所有变换明确携带三个适用前提：各模块内枚举操作按源码顺序成功执行、接收者属性是标准dict且函数key稳定、没有未枚举的初始化/回调/别名/外部改写。它们是有限语法变换的前提，不是由平台自证成立的部署事实。

### 4.3 明确未决与保守失效

- `if`/`try`/函数/类等条件或延后注册不按顶层必执行处理；当前不以字面量True/False为借口宣称完整配置求值。
- 动态update/映射、展开、任意方法、属性反射、配置字典别名及动态函数key未决。
- 同模块中任意无法绑定接收者的覆盖引用，都可能影响已知应用；该模块的现有变换一并失效，不能保留一个看似确定的最后映射。
- 替代函数的自身依赖单列，递归/深度/选项/装饰器保持明确债务；不默认为沿用原provider的凭证检查，也不把依赖声明当执行成功。
- 全部扫描内未出现引用时为`NO_STATIC_OVERRIDE_REFERENCE`，不新增完整模块义务；不是部署没有override或配置已完整的负向证明。

## 5. 来源、恢复及预算

新实现：`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonDependencyOverrides.java:11`；内置脚本：`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_dependency_overrides_ast.py:1`。

扫描完整有界的冻结`.py`集合，不仅依赖导入链。只要存在相关静态引用，全部扫描到的非空模块进入来源义务，包含bootstrap、替代函数、凭证实现、全局表和配置声明。空文件只保留摘要，不虚构非空范围。源集合中任何模块解析失败都不能被悄悄忽略后宣称配置扫描成功；该解析结果整体未决，但既有原操作/模块来源继续保留。

恢复重新读取同一冻结归档、计算目录/文件摘要、运行固定解析器并比较完整派生结构。删除mutation/transform/依赖/来源，改接收者/替代函数/摘要或目录，均不能取得资格。来源复用原`DECLARATION`类型，逐个检查完整模块的SHA、字节范围和UTF-16坐标，不创造不能被原coveredBy支持的FILE类型。

| 限制 | 处理 |
| --- | --- |
| 归档源码路径4097探测、超过4096 | 明确未决，不用截断目录作完整性依据 |
| 冻结`.py`最多32文件、单文件64KiB、累计256KiB | 全量扫描仅在此域内；触限不截断假装成功 |
| UTF-8 | 严格解码，错误编码不替换后冒充原字节 |
| 每reader最多32子进程、累计输入8MiB | 深拷贝缓存不暴露可变资格；新handler锚点不能重置预算 |
| AST累计20000节点、工作8192、128引用 | 导入/依赖深8，字面量每操作32键、替代依赖64 |
| 公共runner | 固定内置脚本，隔离Python启动；stdin512KiB/输出256KiB，超时强制终止，脚本摘要进入派生记录 |
| POSIX CPU/AS | CPU2秒、地址空间512MiB为best effort；不是跨平台生产隔离证明 |

新解析器不导入或执行被审项目、不访问网络；真实框架测试只执行仓库受控生成器的输出。原模块/控制/写入解析脚本不改，缺Python/超时保持UNRESOLVED且不产生成功变换或来源资格。

## 6. 验证口径

验收分开计：生产消费接线、有限变换语义、实际源码送达、受控框架行为、独立检出效果和生产门禁。前四类通过不能冒充后两类完成。

本批真实框架验证特别记录每个请求实际进入的源码函数、声明行、SQL及selector参数；不是只看HTTP成功或仅比较静态JSON。安装环境中实际执行的依赖求解器为`/opt/homebrew/lib/python3.14/site-packages/fastapi/dependencies/utils.py:602`，测试版本及该源码摘要进入封存材料。

控制反例保持相同冻结归档，分别以orders和bootstrap为运行入口：前者不执行配置模块、后者执行覆盖注册，无效凭证对应401/0SQL与200/1SQL。静态源集合和摘要完全相同，因此解析器必须继续保留“有效入口/导入未证明”债务，不能根据找到配置文件自动认定其生效。

最终测试、逐来源配对、历史合同与封存索引见后续实测节；它们不提供独立人工漏洞标签，不宣称真实模型召回率。

## 7. 下一步与剩余门禁

本批缩小“覆盖字典如何改写provider选择、配置/替代函数源码是否可见”的缺口，尚未闭合真实启动入口、import root、安装布局、router/app工厂装配、初始化回调/外部override和实际对象身份。

后续在已冻结材料内优先做应用/路由装配与配置执行路径的精确影响分析，不能假定所有配置文件都会执行。新的外部运行证据、配置/政策权威、平台权限/API/DDL、生产环境或计费live，须先确认后接入。

主体真实性、连接/租户/资源实例、动作/字段政策、状态/金额/事务/幂等/竞态/外部效果、各语言独立纵切，以及非claim/legacy/分片/跨执行器全路径、独立标签/live效果、生产迁移/隔离/GC/回滚与受控长期归档继续原要求。**原P0—P5保持未完成，不以本批有限变换或测试数替代总体目标。**

## 8. 最终实测与可复验材料

| 层 | 结果 | 边界 |
| --- | --- | --- |
| Java8定向 | **1215=251扫描编排+964后端**，0失败/错误/跳过；含planner36、覆盖reader8、原模块reader9、写入AST9和H2选择75 | 最终final-r2源码；不是全仓全量 |
| 当前v4追加 | **101=36planner+8覆盖reader+9模块reader+9写入AST+39H2**，0失败/错误/跳过 | 与1215重叠，不相加；两Java执行分别2412/2281份原输入及执行源摘要未变 |
| Python | Python3.14.0/3.9.6各**90=原70+覆盖20**，全部通过 | 包含动态属性误当直接写入、未知接收者失效及替代依赖循环的独立回归 |
| 真实制品 | 17组实际worker-v4各1路由/1操作；120文件双次字节一致 | 无覆盖、直接set/last-write/clear/delete/reset/update、其他应用、条件/延后、动态/装饰/替代依赖及外部bootstrap |
| 来源与恢复 | 17组新派生及完整模块义务恢复通过；十类新结构篡改/降级拒绝；真实旧9来源恢复可读，强升10拒绝 | 不宣称历史旧job自动升级为新资格 |
| Native/H2 | bootstrap、inline、last-write、clear、条件注册、替代凭证依赖、其他应用七场；各12claims，来源为bootstrap10、其余各9；两轮实际工具消息有完整原文/SHA，恢复无额外模型调用 | scripted模型，COMPLETED但OPEN、0 findings，身份/政策/有效配置债务保留 |
| 实际框架 | 17组源码+同归档不同入口一组，共18场108请求/89SQL；9场可适用的有限变换与实际函数调用和SQL相配 | 只运行受控生成器输出；不是审计归档执行或独立漏洞标签 |
| 残余配对 | 6场条件/延后/动态/装饰变换保持未决，1场其他应用，1场配置模块未导入；260次实际函数调用与生产声明锚点配对 | 动态update的6次替代函数调用没有生产声明关系，明确单列，不能冒充已解析；另有1次Python3.14合成annotation thunk，单列不计provider锚点 |
| 历史与合同 | 旧9写入22/控制18/异常12/异步8/模块13，共73观察投影逐项等价；原模块1/控制3/2/1/写入1五份脚本SHA未改；136份实际worker结果+20golden经19相关Schema | Schema与投影相同不是运行/政策证明 |

环境版本记录：FastAPI0.121.1、SQLAlchemy2.0.44、httpx0.28.1、Starlette0.49.3。实际函数调用来自受控运行的线程profile，不将框架注解合成函数或生产未解析的动态替代函数混入声明已解析计数。

过程材料保留且不计最终通过：初次生成器因替换base.sources造成递归，改为先保存原函数后在新目录生成；最早动态getattr误进入直接写入分支，已改未决并加入测试。第一轮1215对应增加未知接收者失效前的旧快照，最终以新final-r2重跑为准。配对辅助程序最初漏分Python3.14的合成annotation thunk及动态update未解析callee，现单列这两类，不通过放宽生产资格掩盖缺口。

### 8.1 文件索引

- 最终命令/环境/执行源ledger：`/tmp/authz-python-overrides-final-r2-invocation.json`、`/tmp/authz-python-overrides-fresh-final-invocation.json`，及对应result/java8.log/reports。
- Python最终日志：`/tmp/authz-python-overrides-final-r2-python314.log`、`/tmp/authz-python-overrides-final-r2-python39.log`。
- 原始/重建：`/tmp/authz-python-overrides-fixtures-r2`、`/tmp/authz-python-overrides-fixtures-rebuilt`；每次Java只向新history-fixtures副本写派生物，不回写原输入。
- 真实框架：`/tmp/authz-python-overrides-final-framework.json`；配对：`/tmp/authz-python-overrides-final-runtime-pairing.json`及runtime-pairing-r2.log；辅助脚本：`/tmp/authz-python-overrides-pair-runtime.py`。
- 字节/合同/旧观察：`/tmp/authz-python-overrides-final-artifact-verification.json`。
- 改前保存：`/tmp/authz-python-overrides-previous-source-snapshot/index.json`登记42份上一批仓库源码/文档；先匹配旧SHA再复制，原manifest不改写。

最终实际子JVM探针、封存清单及二次核验补记于§9。临时目录不是受控长期归档，SHA复核不是签名供应链证明；执行源ledger包含大eval语料，其记录数不能当生产源码数、测试数或效果成绩。

## 9. 最终故障探针与封存

在两次最终Maven构建都结束后，独立运行18个真实子JVM：新覆盖解析1、原模块解析1、控制3/2/1和写入1，各含正常、缺Python及受控超时。正常结果的内置脚本SHA匹配当前源；故障全部UNRESOLVED，不含成功变换/来源/控制/有效写入资格，最长约3.26秒。结果为`/tmp/authz-python-overrides-final-runtime-faults.json`及对应log；这不是生产容量、多节点或OS隔离验收。

最终清单：`/tmp/authz-python-overrides-validation-manifest.json`；独立二次逐文件/执行ledger核验：`/tmp/authz-python-overrides-manifest-verification.json`；脚本：`/tmp/authz-python-overrides-seal.py`。清单登记当前源码/文档、最终命令/日志/XML、原输入及派生物、真实框架/配对、实际子JVM、改前42份仓库来源快照、原manifest和实际框架依赖版本/求解器源码摘要。

最终依据是final-r2与fresh-final；更早全量通过只对应其当时快照，不覆盖后来新增的未知接收者防线。二次核验必须同时证明当前执行源/原输入ledger一致、所有封存记录字节/SHA一致、42份改前材料与上一批manifest一致且原manifest未改写，不能用更新旧哈希消除变更。

本批结果证明有限语法变换、信息送达及受控行为，不证明独立漏洞检出效果、有效部署配置、业务政策或生产上线。原P0—P5目标保持开放。
