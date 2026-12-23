# python-analysis-worker（PYTHON_SAST）

Python 语言的 SAST 扫描节点：**纯 Python 标准库（`ast` 模块）自研污点引擎，零第三方依赖**，与
go-analysis-worker（go/ast）、node-analysis-worker（TS Compiler API）同构。CLI 与 HTTP（worker-v1
契约）双承载，默认端口 **18090**（18083-18089 已被 java/verifier/go/ai/php/csharp/node 占用）。

## 当前入口发现版本（2026-11-19）

服务端最新consumer17新增`python-operation-dependency-use-relations/1`：使用既有独立control/3的逐路径输入及receiver，连接同root/handler/app参数声明与条件provider，并在相同operand范围比较worker来源；构造后重新赋值不重绑已捕获输入，alias/分支定义版本分离。该关系不是可信主体/同对象连接/政策/必经性证明，保持PARTIAL/UNRESOLVED，不因REFUTED候选关系自动报漏洞。旧16原声明/请求/共享及真实恢复、旧14/15格式保持，worker facts5/adapter5/Schema/原AST脚本不变。1479广泛/108重叠定向、5组12次受控SQLite替换配置请求及旧框架通过，非独立召回；专项及后续主体/实例/跨语言设计见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python操作输入与请求依赖语义关联设计实施-2026-11-19.md:1`。下文“最新consumer16/15/14”保留历史时点。

服务端最新consumer16增加`python-source-dependency-declarations/1`与请求图/2：固定可信AST扩展观察签名/注册语法并核对原初始化事件不变，标准Annotated仅在显式eager假设下连接定义时FUNCTION候选和替代子图；future/延后/未知metadata/冲突与实际注册/有效启动仍未决。新16格式`python-same-input-fact-references/2`在同输入无损共享相同python*Recheck事实，不增加预算或削减来源义务；旧15请求/1、旧14/15呈现/1及恢复原义保持。worker facts5/adapter5、Schema及原初始化AST/1不变。1460广泛/89重叠定向、两Python和固定框架验证不是独立召回/生产验收；源码、失败和边界见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python签名依赖声明与条件绑定设计实施-2026-11-19.md:1`。下文“最新consumer15/14”保留对应历史时点。

服务端最新consumer15新增`python-observed-request-dependencies/1`：仅从初始化实际观察的DEFAULT依赖调用连接当前应用候选override及替代函数默认子图，同节点不重复override替代key；声明时捕获/多app/未知mutation与prefix分开。来源/恢复全量重算，旧consumer14原控制状态、共享呈现与执行/恢复资格保留，worker facts5/adapter5、Schema及初始化AST/1不变。Annotated、完整注册/有效启动、运行时函数对象、可信主体/政策仍未决；保持PARTIAL。1444广泛/73重叠定向、两Python回归和固定框架复现不是独立召回或生产验收；生成器/受控runner、失败过程与验证边界见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python请求依赖条件选择与覆盖子图设计实施-2026-11-19.md:1`。下文consumer14“最新”保留对应历史时点。

服务端最新consumer14新增`python-initialization-control-state/1`及同输入完整事实引用格式`python-same-input-fact-references/1`：同根应用/工厂候选、override变换、include时观察进入主审/复核与恢复重算。仅最终输入无损共享完全相同初始化事实，冻结scope/来源义务不变；worker wire facts5/adapter5及旧consumer13原义不改、不升级历史任务。状态不是有效启动、provider/函数对象或政策证明；真实模型理解引用与独立召回仍待验收。实施、受控复现和失败/环境边界见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python同根装配与覆盖状态设计实施-2026-11-19.md:1`。

服务端后续以consumer13新增`python-source-initialization-events/1`：冻结源码的显式IMPORT_MODULE假设、有限导入/直调顺序及每调用activation进入主审/复核和恢复重算。worker facts5/adapter5与旧consumer12原义不改，目录和候选事件不是有效部署、实例/provider或政策；不执行上传代码。详见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python有界初始化事件关系设计与实施-2026-11-19.md:1`。下文consumer12是该增量前的服务端批次，不是要求历史任务自动升级。

CLI/HTTP默认输出`python-fastapi-sqlalchemy-facts/5`及adapter5；严格Schema5、consumer12和`python-source-entry-discovery/1`支持handler/router同文件而应用跨文件include的挂载候选。未解析曝光保留非HTTP的CONFIG_DECLARED声明发现项；mountChain保留绑定和来源，不同应用/重复include不按handler名合并。显式`--authorization-facts-version 4`仅作历史回放，旧v4继续consumer11，不升级旧任务。候选不是有效部署、provider/主体或政策证明。

v5装配域32源码文件/单64KiB/总256KiB，超限/解析失败留债。服务端另以`python-frozen-discovery-index/1`从冻结目录有界枚举候选，`python-frozen-discovery-coverage/1`分别核对reported/inventory/planned；整route/operation/facts删除及worker自报降级仍保留零HTTP入口的来源调查，有可读完整模块才执行。未知分母为null，完整送码不关闭部署/身份/政策债务；新核对不升级旧consumer资格或历史已冻结任务。实际引擎→collectAndPersist→READY已验证，legacy读回丢装配字段仍未修复。工厂实例、导入router装饰器的生产提取、跨文件Table/其他ORM、域外/部署全集及非claim回退仍未闭环。最新专项见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python冻结发现全集与缺项调查实施设计-2026-11-19.md:1`。受控生成器/runner为`AICodeaudit/eval/generate-python-entry-discovery-fixtures.py`、`AICodeaudit/eval/run-python-entry-discovery-fixtures.py`，不执行任意审计归档，不把工程测试作为真实漏洞召回成绩。

以下为v1—v4历史基线和逐批实施说明；其中“当前”指各批当时版本，现行默认以上节为准。

服务端消费接续：v2计划、单入口/主审/复核/FLOW、coverage及settle现统一使用`frozen-entry-inventory-reader/1`，显式绑定project+snapshot/READY，保留全部装配且不改旧key；自动触发不再因legacy表空而压制来源调查。实际事件→JobService→协调器→Native/H2还修复options写入丢null模型binding键的问题，原模型指纹守门不放宽。worker wire/Schema未改；legacy非claim/旧列表/覆盖缓存及有效初始化/身份/实例/政策仍未闭环。详见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent快照入口读取与自动调查接线设计-2026-11-19.md:1`。

后续服务端覆盖事实已增加`authz-coverage-observations/2`：实际会话源身份、冻结project/snapshot/facts/版本、逐entryKey聚合与有界缓存进入Native主审/复核/恢复。注册声明/路径候选不授予适用或有效性，未冻结主轨保留SOURCE_ONLY，历史知识不当当前证明。该增量不改Python wire或consumer12含义，也未完成legacy覆盖/记忆、有效初始化、主体/实例/政策及真实召回验收。详见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent覆盖事实同源绑定与逐入口聚合实施记录-2026-11-19.md:1`；上一段是较早批次记录。

## 授权与业务关系首批适配（2026-11-18）

服务端最新旧轨辅助增量采用`legacy-observed-entry/1`区分当前已知route/装配，coverage/contrast/memory与重试不再按logicalId单值覆盖，并核对实际归档源；不是冻结entryKey、不是恢复legacy表丢字段。worker wire/consumer12未改，持久化/结果投影、FLOW/INTEL与有效初始化/主体/实例/政策仍开放。1359广泛及129兼容是工程回归，不是召回；详见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent旧轨辅助事实身份与同源守门设计实施-2026-11-19.md:1`。前文是较早服务端批次记录。

当前输出独立`python-fastapi-sqlalchemy-facts/4`、adapter `python-fastapi-sqlalchemy/4`；保留原v1/v2/v3 Schema/goldens及冻结任务原义，不改变`python-facts-v1`或借用Java/Node证明身份。复用同次标准库AST，支持明确`from ... import ...`、同文件静态FastAPI/APIRouter装饰器/include_router、多挂载、默认值或typing/typing_extensions.Annotated中的Depends/Security及同文件provider来源；SQLAlchemy Core显式Table和Session/AsyncSession参数（含受支持Annotated解包）上的execute/scalar/scalars直接查询或单次顶层局部query赋值。

保留实际query/where/values、比较及AND/OR/NOT候选树、谓词值的形参/Depends/provider来源；参数被重新赋值则不再标作原依赖来源。`get_user`、`tenant_id`、类型注解和Depends都不是可信身份或授权成立证明。Table仅为源声明候选，不证明运行时数据源/实例一致。装饰器、依赖、挂载、声明、import和实际操作均进入源码义务，必须由真实工具送达。

CLI与HTTP同源输出businessRelationFacts；生产PythonFactMapper显式透传并拒绝内外冲突。v4消费者`python-fastapi-sqlalchemy-source-consumer/4`重查源摘要/UTF-8字节与UTF-16行列、冻结唯一handler、谓词拓扑/范围、入口绑定及写入引用；旧v1/v2/v3仍分别使用consumer/1、consumer/2、consumer/3，不原地升级。**来源重查不是独立Python AST或控制必经证明**。仅原生有证据的单入口允许FLOW_DISCOVERY调查，其他discovery仍阻断；PY_AUTHZ债务始终保留OPEN，不能用脚本SATISFIED消除。

v2每个值使用增加`python-value-origins/1`：最多16跳、顶层单目标单写赋值的Name/Attribute来源，连接实际查询条件到局部名字、参数及已有依赖/provider。字段路径有序组合；定义必须早于查询实际构建处的读取，不能用晚于查询的execute位置替代。重写、分支/循环内定义、调用/下标输入、动态作用域及超限均显式未决、空链，保留原操作。每跳来源计入引用预算。服务端`python-value-origin-source-recheck/1`核完整有限路径文本、赋值左右值、时序、终点及恢复摘要；**绑定仍由worker报告，非独立词法作用域、堆值、主体建立、对象或政策证明**。中间来源加入现有义务；完整handler覆盖时复用包含它的目标，不要求每跳创建重复目标。

v3新增`python-dependency-bindings/1`：handler参数依赖根、同文件provider子依赖、provider导入和return/raise/if BODY/ELSE来源、选项源码、查询参数到根的投影。声明scopes不是实际授权检查；返回某类型不是可信主体。复杂try/yield/装饰器等保留完整provider、空退出候选及明确缺口。服务端`python-dependency-source-recheck/1`回读所有来源，核owner/根/子引用、退出/guard嵌套及参数/原依赖投影，派生`pythonDependencyRecheck`供冻结恢复重核；**provider绑定及退出语义仍由worker报告，不是独立Python控制、身份/对象政策或执行效果证明**。来源包括provider中明确导入引用；外部定义、全局数据与动态运行配置仍需补证。

边界与预算：UTF-8源码、每文件2MiB，动态/跨文件注册、类型别名/字符串或复杂Annotated、隐式/外部provider、其他ORM及运行时override/控制/事务语义未解决；错误编码、解析/文件跳过、增量及不支持范围明确留债。依赖图64节点/64根、深8、每provider32退出/全图128退出、guard深8、选项8、provider导入32；触限显式未决，Unicode依赖名当前整图未决，不生成错误标识。逐来源引用出现次数计入全局100000，不能凭缓存绕过。worker累计AST/重复匹配工作200万、坐标前缀64MiB、资源4096/操作10000/路由5000/债务500、总谓词20000/每操作128、每操作值使用256、挂载深度6/变体64。消费者64文件/累计8MiB/单2MiB、源码重查64MiB/缓存50000、引用100000、匹配100万、总观察10000、每scope12入口/960观察；预算耗尽不当作完整覆盖。

v4新增操作级`python-write-bindings/1`：保留链内全部values调用（内到外）、参数来源、关键字/字面量字典字段与赋值表达式、逐值valueUseIndex及既有局部来源；重复字段不抹去早期赋值，spread/动态键/批量/混合调用明确PARTIAL。最多16调用、每调用128参数、64写入；新来源按出现次数计入原全局预算。服务端`python-write-source-recheck/1`独立核冻结来源、范围/顺序/值使用引用及关键字前缀，**字段/调用语义仍由worker报告，不是独立Python AST、有效SQL、提交、可信身份或字段政策证明**。没有values的INSERT/UPDATE保留执行默认值债务；DELETE不假装成字段赋值。

### 实际制品与回归复现

此前服务端新增consumer/5与`python-independent-write-ast/1`，worker facts/adapter仍为v4。后端只用内置标准库AST脚本解析冻结源码，不执行或导入项目；在有限支持域独立枚举全部values调用/字面量字段、执行—查询锚点及有限参数别名，派生`pythonWriteAstRecheck`。旧consumer/4及原source-recheck/1保持原义，新记录不等于运行时SQL、身份/实例、政策、控制或commit证明。解释器缺失、超时、动态/批量/默认/域外/限额继续UNRESOLVED；图不一致保留操作和债务，恢复重新核验。独立解析器测试可运行`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s AICodeaudit/backend/src/test/python -p test_python_write_ast.py -v`；Java选择集另加`AuditPythonIndependentWriteAstTest`。完整边界和本批实测见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python独立AST写入核验设计与实施-2026-11-19.md:1`。

此前服务端为consumer/6，新增`python-operation-control-ast/1`及`pythonOperationControlRecheck`，facts/adapter仍v4，旧consumer5/4按原义恢复。独立冻结AST重建有限handler必要条件、查询构造时输入和检查—使用定义关系；公共`python-isolated-ast-subprocess/1`只解析内置脚本的stdin源码、不执行被审项目，超时/缺解释器/超限保持未决。叶读取候选另带整个表达式范围，不证明必求值、稳定堆值、整个selector/write值相等、身份/实例/政策或全CFG；短路/延迟与复杂控制明确PARTIAL。恢复重新核完整派生结构，新资格不从旧版本继承。解析回归可运行`PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s AICodeaudit/backend/src/test/python -p 'test_python*ast.py'`。详见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python独立控制与检查使用关系设计与实施-2026-11-19.md:1`。

此前服务端consumer/7使用`python-operation-control-ast/2`，facts/adapter仍v4；旧consumer6通过保留的控制1恢复，旧5/4原义不变。独立冻结AST有界传播try/except/else/finally的正常/返回/异常路径，保存finally待决退出与逐路径构造/输入；共同必要条件对全部候选路径求交。typed捕获为MAY，路径不是可执行反例或身份/实例/政策/完整CFG证明；循环、await等域外、未解析来源与预算保留未决。详情截断不会只对展示路径求交；恢复重算完整结构，跨版本升降级不能借资格。公共runner/旧写入脚本/原Schema/golden不变，解析器两版本回归各43项；完整边界与实测见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python异常控制流与逐路径输入设计与实施-2026-11-19.md:1`。

此前服务端consumer/8使用`python-operation-control-ast/3`，worker facts/adapter仍v4；旧consumer7/6分别使用保留的控制2/1恢复，旧脚本/Schema/golden不变。控制3只独立分析已有AsyncSession候选的Await语法与路径，executionEvaluation区分DIRECT_AWAIT_SYNTAX与CALL_WITHOUT_DIRECT_AWAIT_SYNTAX，不证明coroutine调度、await完成或SQL效果；挂起/取消及非直接await调度保持未决。await返回对象不等于awaitable输入，相关查询结果绑定明确UNRESOLVED。直接await资格篡改/跨版本升降级拒绝，恢复重算完整派生结构；两Python各53项、8场40真实异步请求及完整边界见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python异步调用与直接Await关系设计与实施-2026-11-19.md:1`。

此前服务端consumer/9新增`python-frozen-module-dependencies/1`和`pythonModuleDependencyRecheck`，worker-v4原同文件图/外部provider未决语义不变，控制仍3。内置AST只解析冻结源码中的显式绝对/相对导入、别名、重导出及递归依赖，把完整非空模块纳入来源义务；空包初始化保存摘要，不虚构非空范围。动态/重绑定/装饰/星号/歧义/循环/超限、导入根/初始化/override/provider身份及政策保持未决，不导入或执行项目。旧consumer8保留控制3且不得携新字段；恢复完整重算，篡改/强升降级拒绝。双Python各70项、13组多文件、六场实际送达/H2和同源码外部override反例见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python冻结源码跨文件依赖设计与实施-2026-11-19.md:1`。多文件生成命令：`PYTHONDONTWRITEBYTECODE=1 python3 -B AICodeaudit/eval/generate-python-module-fixtures.py --output <新目录>`；框架复验脚本`AICodeaudit/eval/run-python-module-fixtures.py`只运行受控生成器代码，不用于被审归档。

此前服务端consumer/10新增`python-source-dependency-overrides/1`和`pythonDependencyOverrideRecheck`；worker-v4、原模块1/控制3/2/1/写入1不变。独立有界扫描冻结.py，补齐bootstrap及替代provider的完整模块和自身依赖，在明确前提下逐源码模块重算set/delete/clear/字面量reset/update及最后key写入，不伪造跨模块导入顺序。其他应用、条件/延后/动态/装饰和未知接收者保守处理；没有静态引用不证明没有运行时覆盖。旧9按原义恢复，不借新字段资格。两Python各90项、17制品、七场实际双审/H2、18场108请求/89SQL与同归档不同入口反例见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python依赖覆盖字典与配置来源设计与实施-2026-11-19.md:1`。新目录生成：`PYTHONDONTWRITEBYTECODE=1 python3 -B AICodeaudit/eval/generate-python-override-fixtures.py --output <新目录>`；受控框架脚本`AICodeaudit/eval/run-python-override-fixtures.py`不接收或执行被审归档。有效配置、身份/实例/政策及原P0—P5仍未完成。

当前服务端consumer/11新增独立`python-source-application-assembly/1`与`pythonApplicationAssemblyRecheck`；worker-v4和旧六份AST脚本不变，旧10按原义恢复。跨文件构造/别名/重导出、include/prefix/method、多应用/重复曝光与有限同模块登记时点进入补充观察，完整模块实际送达主审及独立复核。所有关系仅为声明/装配候选；工厂、条件/延后、初始化/provider实例和政策保持未决，额外曝光尚未进入入口快照/分母，不能据此宣称完整A包或P0—P5完成。新制品生成器`AICodeaudit/eval/generate-python-assembly-fixtures.py`及受控runner`AICodeaudit/eval/run-python-assembly-fixtures.py`不接收任意审计归档；最终工程、真实route表/provider/SQL配对及残余发现接缝见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python跨文件应用装配候选设计与实施-2026-11-19.md:1`。

在仓库根目录使用新目录生成14场景；已有目录拒绝覆盖。后端使用JDK8/UTF-8，Java worker单独使用其要求的JDK。

```bash
PYTHONDONTWRITEBYTECODE=1 python3 AICodeaudit/eval/generate-python-authorization-fixtures.py --output /tmp/authz-python-repro-new
PYTHONDONTWRITEBYTECODE=1 python3 AICodeaudit/eval/generate-python-value-origin-fixtures.py --output /tmp/authz-python-origins-repro-new
PYTHONDONTWRITEBYTECODE=1 python3 AICodeaudit/eval/generate-python-dependency-fixtures.py --output /tmp/authz-python-dependencies-repro-new
mvn -f AICodeaudit/pom.xml -pl backend -am '-Dtest=AuditPythonAuthorizationPlannerTest,PythonFactMapperTest,WorkerContractConformanceTest,AuditFlowExecutionDatabaseTest#actualPython*+unresolvedPythonAlias*+pythonSecurityScope*+swallowedPython*' -Dsurefire.failIfNoSpecifiedTests=false -Dauthz.python.fixtureDir=/tmp/authz-python-repro-new -Dauthz.python.origins.fixtureDir=/tmp/authz-python-origins-repro-new -Dauthz.python.dependencies.fixtureDir=/tmp/authz-python-dependencies-repro-new test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s AICodeaudit/python-analysis-worker/tests -v
```

未设置`authz.python.fixtureDir`会跳过原条件制品测试；26组来源和两条H2另需`authz.python.origins.fixtureDir`；30组依赖与三条H2另需`authz.python.dependencies.fixtureDir`，不能以默认构建成功替代。生成器始终输出当前v4；旧v1/v2/v3恢复兼容必须另用保留制品副本，不能把新生成的相同源码称为旧协议。另可在**隔离环境**安装SQLAlchemy 2.0.44、FastAPI 0.121.1、httpx 0.28.1及Starlette 0.49.3后运行：

```bash
PYTHONDONTWRITEBYTECODE=1 python3 AICodeaudit/eval/verify-python-authorization-framework.py --output /tmp/authz-python-framework-new.json
PYTHONDONTWRITEBYTECODE=1 python3 AICodeaudit/eval/verify-python-value-origin-framework.py --output /tmp/authz-python-origins-framework-new.json
PYTHONDONTWRITEBYTECODE=1 python3 AICodeaudit/eval/verify-python-dependency-framework.py --output /tmp/authz-python-dependencies-framework-new.json
```

此脚本只执行仓库内受控生成器，不接受被审源码；核验实际路由/依赖注入、SQLite对象条件配对、OR分支、override及租户受限写入。它验证声明测试政策下的样本行为，**不是独立人工真值、Agent TP/TN或live召回评测**，不将临时测试依赖加入生产运行时。

新依赖验证脚本另核有效/无效/缺失凭证、显式scope检查与仅声明scopes的配对、替换/常量主体返回、吞掉认证异常及子依赖override。拒绝请求应零SQL；object-or使用真实first()返回记录核对，不能假定返回的一定是请求ID。依赖未拒绝也不意味着存在生产漏洞：这里是显式测试政策下的行为，不是未审计项目的既定政策。

v4写入复现：`python3 AICodeaudit/eval/generate-python-write-fixtures.py --output /tmp/authz-python-writes-repro-new`，将`-Dauthz.python.writes.fixtureDir=/tmp/authz-python-writes-repro-new`加入上述Maven命令以启用22组写入、12组改接反例和两条Native/H2。隔离框架环境可运行`python AICodeaudit/eval/verify-python-write-framework.py --output /tmp/authz-python-writes-runtime-repro-new.json`，核实际写入和rollback；只执行仓库受控生成器，不证明commit、生产政策或Agent召回。

## 检测能力（基线 14 条规则）

| 规则码 | 类型 | 级别 |
|---|---|---|
| python-sql-injection-raw-execute | SQL 注入（DB-API execute 拼接） | high |
| python-sql-injection-sqlalchemy-text | SQL 注入（SQLAlchemy text） | high |
| python-command-injection | 命令注入（subprocess/os.system） | critical |
| python-code-execution | eval/exec 动态执行 | critical |
| python-path-traversal | 路径穿越 | high |
| python-pickle-deserialization | pickle/shelve 反序列化 | critical |
| python-yaml-deserialization | yaml.load 非 SafeLoader | high |
| python-ssrf | requests/urllib/httpx SSRF | high |
| python-xss-template | Markup/mark_safe/render_template_string XSS | high |
| python-xxe | XML 外部实体注入 | high |
| python-open-redirect | 开放重定向 | medium |
| python-hardcoded-secret | 硬编码密钥（模式） | medium |
| python-weak-crypto | MD5/SHA1（模式） | medium |
| python-debug-enabled | Flask/Django 调试模式（模式） | medium |

污点源覆盖 **Flask / Django / FastAPI(starlette)** 三框架请求面（`request.args/form/values/json/
data/files/cookies/headers`、`request.GET/POST/body`、`request.query_params` 等）与 `sys.argv`。

判定分级（与其他 worker 同刻度）：污点链确认 **PROVEN(1.0)**；高危无污形态（shell=True、
eval 非常量、非 SafeLoader yaml、反序列化点）降级 **CANDIDATE(0.45)**。

免报语义：`execute(sql, params)` 参数化模板、`int()/float()` 强转、`secure_filename`、
`html.escape`、`Markup.escape`、`shlex.quote`、`os.path.basename`、`yaml.SafeLoader`、
`usedforsecurity=False`、`if x in <常量集合>` 白名单守卫。

## 快速使用

```bash
# CLI（facts JSON 落盘）
python3 bin/python-analyze --project /path/to/project --output /tmp/facts.json \
  [--enabled-rules python-ssrf,python-code-execution] [--changed-files a.py] [--max-call-depth 8]

# HTTP 服务（worker-v1）
python3 bin/python-analyze --serve --port 18090
PYTHON_WORKER_TOKEN=... python3 bin/python-analyze --serve   # 默认 18090

# 单测
python3 -m unittest discover -s tests
```

## HTTP 端点（worker-v1，对齐 node-analysis-worker）

- `GET /healthz` / `GET /metrics`（Prometheus 文本）
- `GET /worker/v1/capabilities`（含 auditDialect 机器契约与 ast.dump/symbol.at 能力位）
- `POST /worker/v1/analysis-runs` → 202 `{analysisRunId, state:"QUEUED", engine:"PYTHON_SAST"}`
  （并发 2 / 队列 64，满载 409 `SCAN_RESOURCE_BUSY`）
- `GET /worker/v1/analysis-runs/{id}` / `/{id}/result` / `POST /{id}/cancel` / `GET /{id}/logs?tail=`
  （logs 端点 fail-closed：未配置 token 一律 401）
- **Inspect SPI（同步，独立并发闸 4）**：
  - `POST /worker/v1/ast-dump` `{entryName, sourceText, mode?: compact|annotated}` →
    `{astText, parseError, truncated}`（语法错误 200 带内，对齐 go-analysis-worker）
  - `POST /worker/v1/symbol-at` `{entryName, sourceText, offset(utf-8 字节)}` →
    `{found, kind, name, base, declLine}`（未命中 found=false 带内）

鉴权：`X-Worker-Token`（常量时间比较）。心跳：`ENGINE_HEARTBEAT_SERVER_URL/TOKEN/
INTERVAL_SECONDS`（heartbeat-v1，engineCode=PYTHON_SAST）。

## facts 信封（python-facts-v1）

```json
{
  "schemaVersion": "python-facts-v1",
  "project": {"language": "python", "framework": "FLASK|DJANGO|FASTAPI|UNKNOWN", "parser": "python-ast"},
  "symbols": [{"kind": "function", "name", "logicalId": "python:<rel>#<func>", "file", "startLine", "signature"}],
  "routes": [{"method", "path", "handlerLogicalId"}],
  "calls": [{"callerLogicalId", "calleeLogicalId", "kind", "line", "file", "calleeText"}],
  "findings": [{"ruleCode", "type", "severity", "file", "line", "verdict", "confidence",
                 "methodName", "message", "fix", "trace": [{kind,file,line,logicalId,expr}],
                 "chains", "sanitizers", "sourceKind", "sourceCategory", "scoreBreakdown"}],
  "parseErrors": [{"file", "message"}]
}
```

## 部署

`docker-compose.python-deep.yml` overlay（叠加即开启 HTTP 主链路，撤掉即回退 CLI）：

```bash
docker compose -f docker-compose.yml -f docker-compose.python-deep.yml up -d
```

主控配置段：`analysis.python.worker.*`（见 `backend/src/main/resources/application.properties`）。

## 引擎实现说明（src/taint/engine.py）

两轮分析（对齐 node worker 的两遍模式）：

1. **round1 参数污摘要**——每个函数以"参数独立污点标记"跑一遍，记录参数可触达的 sink
   （`param_sinks`）与返回值污点来源（参数污 / 直接框架源）。
2. **round2 真实污点**——flask/django/fastapi request 单例源 + 模块级污点变量驱动；
   本地函数调用按摘要传播：实参污点触发被调函数内 sink（过程间 PROVEN，trace 含
   source→调用点传播帧→sink 帧）、返回污点继承。触达 sink 的链路必然携带真实源。

分析深度：函数内数据流（赋值/拼接/f-string/下标/with/for/分支合流）+ 同文件过程间
（深度帽 `--max-call-depth`，默认 8）。跨文件调用链由主控 Neo4j 调用图（calls facts）承载。

## 上下文调用链过程间重构（2026-12）

引擎升级为**项目级过程间污点分析**（入口 → 中间方法 → Sink 的真实调用链证据，非 k-CFA，
`contextSensitive` 保持 false）：

- **pass0 项目符号索引**（`ProjectIndex`）：模块名 → 文件、模块级函数/类方法（`Class::m` 键）、
  全项目唯一性索引与基类关系。import 覆盖绝对/相对（`from . import x`）/星号（`from pkg import *`）/
  别名/函数体内 import；`site-packages` 等第三方文件按 sys.path 根重推模块名（`requests/api.py`
  → `requests.api`）。解析不到的被调方如实留空（`calleeLogicalId: null`），由主控
  `backfillEdgesByCalleeName` 兜底。
- **嵌套函数**：函数体内的 `def` 入 `symbols`（`python:<rel>#外层.内层`，带 `sourceBoundary`），
  可作 calls 边终点；函数体在**调用点**按当时环境内联展开（闭包变量 + 形参实参），定义之后才拿到
  污点的闭包变量也能覆盖。同签名调用点不重复展开，直接/互相递归不展开；从未被调用的（工厂/
  装饰器返回）按定义点快照分析。命中与链帧归属外层函数，行号是函数体里的真实行。
- **round1 摘要 + worklist 不动点**（`SummaryEngine`）：每函数以参数符号污跑摘要
  （`param_sinks[param] = [{ruleCode, line, expr, chain, depth, resolution}]`，chain 是从本函数
  到 sink 的真实调用帧链）；某函数摘要变化后其调用方**当轮**入队重算（工作表），线性调用链一轮
  收敛；受 `MAX_SUMMARY_ROUNDS=16`、`MAX_CHAIN_FRAMES=17` 双帽约束，超限/截断显式写 `debts`
  （`SUMMARY_FIXED_POINT_LIMIT` / `CALL_DEPTH_LIMIT`），不静默丢弃。递归/互递归靠深度帽+帧帽+
  命中去重保证终止。摘要还记「形参净化后流出」：调用方拿到净化标记，sink 处出 SANITIZED 证据；
  多值返回（`return opts, args`）逐元素记源头形参。
- **round2 真实污点**：handler 参数播种驱动；解析到的被调方按摘要出**多跳过程间 finding**，
  链 = 入口函数帧 → 中间帧 → sink 帧，每帧 `file/line/methodName/logicalId` 都是该函数自己的，
  sink 帧行号是 sink 调用所在行。`maxCallDepth` 是真实跳数上限（链帧数 ≤ maxCallDepth+1）。
- **被调方解析置信**：import 符号/同文件/self-cls 同类与基类链/接收者类型推断（构造器赋值、
  注解）→ `EXACT`（finding PROVEN）；基类按派生类定义文件的 import 表还原（别名、点分路径、
  相对导入、`import x as m`），项目里有同名类时按定义文件取对；receiver 类型不可判定时按全项目
  唯一叶子名兜底 → `BY_NAME`（finding 降 CANDIDATE，calls 行带 `resolution: "BY_NAME"`），
  不冒充 PROVEN；兜底不解析回当前函数自己（库方法与项目方法同名时不造自环边）。
- **入口形态**（B6）：在 flask/django/fastapi 之外新增 websocket（`@app.websocket`、
  `@sock.route`，连接对象首参播种）、gRPC servicer（基类名 `*Servicer`，播种 `request`）、
  GraphQL（graphene `resolve_*`/strawberry `@field`，播种 info 之后参数）、Celery 任务
  （`@shared_task`/`@app.task`/`@task`，需 celery import 信号，播种载荷参数）。django 约定视图
  收窄为「文件有 django import 信号 + 模块级公开函数 + 首参 request」，helper/方法不再误登记
  路由 `/`；fastapi handler 播种不再含 `self`（B5）。
- **绑定与传播**：`*args`/`**kwargs` 溢出实参绑定（C7）；属性写（`self.x = t`）与常量下标写
  （`d['k'] = t`）经 env 键传播到后续读取，`async for`/`async with` 目标绑定（C9）；
  sanitizer 命中保留一步证据（C10）——引擎出 `verdict=SANITIZED` 记录（trace 含
  source→sanitizer→sink 三帧 + `sanitizers` 字段），facts 信封将其放 `sanitizedEvidence`
  字段（平台口径 SANITIZED=不报告，`findings` 不含）。
- **第三方目录口径**（D12，`collector.py`）：`site-packages`/`dist-packages`/`.venv`/`venv`/
  `env`/`.env`/`__pypackages__`/`node_modules`/`vendor` 内的代码**收集但不产 finding**——符号入
  `symbols`/项目索引（被调方参与解析、识别 sink），findings/routes/calls/framework hints 不输出；
  链终点在第三方文件时写债 `THIRD_PARTY_SINK_SUPPRESSED:<rel>`。`tests/`、`test/`、`migrations/`
  属于项目代码，照常收集分析（此前误跳过）。项目文件优先占满 20000 文件预算，第三方只用余量。
- **candidateSinkMethods 语义**（D11）：来自主控的候选 sink 名**只用于摘要同轮探索优先排序**
  与 facts `hints` 回显，**绝不据此产 finding**——漏洞判定仍由规则与代码证据独立得出；
  「候选为空/非空行为一致」有专门测试。
- **facts 输出契约**：`python-facts-v1` 信封与 `symbols/routes/calls/findings/parseErrors` 字段
  形态不变（findings `verdict`→主控 proofStatus 映射不变）；新增字段全部 additive：
  `debts`（引擎级留债）、`hints`（候选/maxCallDepth 回显）、`sanitizedEvidence`（SANITIZED 证据）、
  calls 行 `resolution`、chains `resolution`、链节点 `methodName`。逻辑 ID 形态不变
  （`python:<rel>#<函数名 或 Class.method>`）。
