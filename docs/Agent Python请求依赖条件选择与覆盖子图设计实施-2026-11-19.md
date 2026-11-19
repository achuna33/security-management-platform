# Agent Python请求依赖条件选择与覆盖子图设计实施

日期：2026-11-19。承接N3同根状态，建立声明时观察的Depends/Security原始函数、当前应用覆盖映射及替代函数子依赖之间的条件关系；不将关系候选当作有效部署、运行时函数相等、可信主体或政策成立。

## 1. 改前八层只读影响清单

| 层/级别 | 改前证据（绝对路径） | 联动动作 |
| --- | --- | --- |
| 调用/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:119` | 新consumer15派生请求条件子图；仅已有同根事件和状态，不执行上传代码 |
| 动态/仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/resources/audit/python_initialization_ast.py:188` | 复用实际默认值调用捕获的callee/arguments及每调用activation，不能以最终变量名重绑原始provider；旧AST/1不改 |
| 契约/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:12` | consumer14原义和执行/恢复资格保留，不改worker facts5、API或历史任务 |
| 数据/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:278`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:544` | 来源要求/冻结恢复全量重算、派生版本进入政策摘要；不改DDL或持久化身份 |
| UI/仅相关 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/frontend/src/components/entryPatrol/AuditPlanV2Panel.tsx:271` | 继续PARTIAL与证据债务，不新增外部字段展示或i18n |
| 测试/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:1165` | 选择/来源/摘要篡改、真实旧14恢复、不允许强升；区分同名重定义、多应用、未知变更及替代子图 |
| 文档配置/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python同根装配与覆盖状态设计实施-2026-11-19.md:73` | 更新接续与未决边界；原预算不放宽，政策/外部启动、生产/计费live另确认 |
| 平行/必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonFactPresentation.java:43`、`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:743` | 新旧14/15都保留相同初始化事实共享；实际主审/新会话复核与恢复验证请求关系真实送达，不只检查DTO |

沿原持续实施授权处理内部N3接缝；API/权限/DDL、历史迁移、政策权威和生产/计费调用仍另确认。改前材料与上一67000记录清单副本保全于`/tmp/authz-python-request-previous-source-snapshot/index.json`。

## 2. 语义规格与不变量

1. 每根IMPORT_MODULE假设独立，函数身份按实际定义事件来源和activation，原始provider采用Depends/Security求值时的FUNCTION引用；不按同名函数或最后同名声明重绑。装饰函数或未观察函数引用保持未决。
2. 当前应用只取同根控制状态中的routeApplicationCandidateIds，直接应用另可与route.routerSource的实际BINDING_WRITE来源对应；不能以URL/handler相同借用其他app。无绑定不猜测唯一应用。
3. 在明确的、未截断前缀内存在当前同key写入时，输出“同根正常返回及标准框架假设下观察到的替代关系”；字典缺键仅是原函数分支假设，不是无覆盖证明。未知变更或prefix不能升格为确定请求选择。
4. 每个依赖查一次原始key；选中替代函数后遍历替代函数的默认依赖，**不再把替代函数当key递归替换同一节点**。原函数的子依赖只属于原分支，不能借来证明替代分支的检查仍有效。替代函数的子依赖仍分别用原始key查同一应用映射。
5. 仅覆盖初始化事件实际观察的默认参数调用；Annotated、路由/构造器dependencies、装饰器注册与函数对象相等、动态签名、缓存/async/yield退出及真实启动仍未决。没有观察到子调用不表示叶子完整或无控制。
6. 全部结果PARTIAL/UNRESOLVED，引用同输入完整初始化事实并绑定初始化、控制状态及route摘要。恢复先重算既有来源，再重算新关系；删字段/伪造选择、图边或假设必须拒绝。有限深度/事件/节点和输出字节超限留明确未决，不静默截断。

框架行为依据只取本机已安装FastAPI0.121.1实现：`fastapi/dependencies/utils.py`中的`solve_dependencies`先以original_call查覆盖，再对替代call执行get_dependant并递归其子依赖；后续用固定受控样本配对并记录实现SHA，不外推所有框架版本。线上官方页面在本轮工具未返回可读内容，不以此作为验证证据。

## 3. 实施与验证

### 3.1 已实现的内部接缝

- 新增`AuditPythonRequestDependencies`，契约`python-observed-request-dependencies/1`；按冻结初始化根、定义事件、activation及当前应用分别生成条件依赖图。仅从实际观察的默认参数调用取得原始FUNCTION引用，不按名称猜测身份。
- `AuditPythonAuthorizationPlanner`新consumer15带`pythonRequestDependencySelection`及独立证据债务。consumer14继续持有原控制状态，consumer13及更旧语义不变；worker facts5/adapter5、Schema和初始化AST/1不修改。
- 来源要求与冻结恢复先重算初始化、控制状态，再全量重算条件图；删除字段、替换场景/摘要/版本或抹去假设不能取得来源资格。新派生版本进入政策摘要，不将历史scope自动升级。
- 同输入无损共享完整初始化事实的格式仍为`python-same-input-fact-references/1`，适用于consumer14/15；请求图只引用同输入初始化根和事件，不另附一份截断源码，不将共享呈现当授权证明。
- 不改API、权限、DDL、持久化身份、UI/i18n及生产预算；不改提示词，不增加漏洞倾向性描述，不调用生产或计费模型。

### 3.2 风险场景与验收预言

| 场景 | 当前应观察到的结果 | 不得推导的结论 |
| --- | --- | --- |
| original→replacement，双方各有子依赖 | 选替代函数并遍历替代子图，不能混入原函数子图 | 不能因原函数有检查就认定替代请求仍受该检查约束 |
| replacement自身也是override字典的key | 同一依赖节点不再次以replacement作为key替换；其子依赖各自查表 | 不能把多次字典查找拼成不存在的请求链 |
| 两个应用挂载同一router | 每个入口按自己的应用候选取条件图；一个替代、一个原分支可以并存 | 不能按URL/handler相同共享override状态 |
| 捕获别名、后续同名重定义 | 原provider绑定求值时的定义事件和activation | 不能按最后同名声明重绑依赖key |
| 未知update、未完成初始化前缀 | 不输出确定选择，保留未决边 | 不能把旧写入或缺键当最终有效状态 |
| 装饰函数、Annotated而无默认值事件 | 明确未决或空的观察子图，声明覆盖仍不完整 | 不能把未观察到依赖当不存在控制 |
| 依赖环、深度、场景/事件超限 | 环/深度留下未决边，输入容量超限整体UNRESOLVED | 不能静默剪枝后宣称完整叶子或安全 |

最后一轮定向验证已补充依赖环、深度和场景/事件容量反例；不放宽任何最终断言。双应用Native测试改为遍历全部observation，分别解引用各自初始化事实，并同时验证替代子图和另一个应用的原分支；不能只检查排序后的首个入口。

### 3.3 执行记录

`/tmp/authz-python-request-focused-final-result.json`记录Java8定向73项全部通过：新投影17、planner48、事实共享5及新增真实Native/H2路径3；运行期间源码与历史输入摘要均未变化。

失败过程完整保留，不以最后通过覆盖：focused-r1编译因测试缺少ObjectMapper import失败；focused-r2的67项中13项失败，根因是错误读取旧FUNCTION候选不存在的byteEndExclusive，改为索引完整定义事件；focused-r3的67项通过；native-r1的70项中1项失败，双应用测试只检查首个未替代入口，实际第二入口已携带正确替代子图，修正测试遍历范围而非修改生产逻辑迎合测试。对应每轮invocation/result/log保留原路径；中间失败源码没有全部逐版归档，不能据日志宣称每个中间版本均可完整重放。

当前批次承接的上一67000条manifest和4383份改前材料已只读预检一致；历史路径变化时引用改前副本，不改写历史清单。全部`/tmp`材料仅为本机暂存，不是长期归档保证。

### 3.4 最终验证与证据入口

| 层次 | 实际结果 | 证据边界 |
| --- | --- | --- |
| Java8广泛回归 | **1444=273+1171**，0失败/错误/跳过；其中Native/H2整类85项含本批新增3项 | 选定回归集，不是全仓库测试或独立召回；与73定向有重叠，不相加 |
| 运行同源性 | 两轮各3926份源码、41组fixture属性；源码与历史输入前后摘要无变化 | 指本轮被记录材料，不替代部署或外部政策来源 |
| Python3.9/3.14 | 每版本AST150、worker88（87通过、1缺本地probe跳过）、离线评测46；记录源码未变 | 不把跳过当通过，不是新真实漏洞样本 |
| 真实worker重建 | 3组各5模块、7符号、1操作，routes分别1/1/2，0解析失败；新旧生成材料逐字节相同 | 仅实际worker执行，发现0 findings不是安全判定 |
| Schema与历史制品 | 392份既有实际结果、20golden及新3份结果通过20Schema；旧967+新24共991份文件重建相等 | 同源工程对拍，不是独立业务真值 |
| 历史scope | 312文件/383观察核对；21个consumer15 scope剥离新增图/债务并15→14后等价，其余原样相等 | 包含历史fixture副本；不宣称新scope逐字节不变或新增383个独立样本 |
| 最终模型输入 | 28份同scope输入解引用后与数据库冻结scope完整相等，其中8份使用多事实引用；本批12份输入核替代子图/应用隔离 | 另36份不同scope输入明确排除该项相等比较，不作匹配；脚本化主审/新会话复核，不是真实LLM理解 |
| 固定框架运行 | FastAPI0.121.1/Starlette0.49.3/HTTPX0.28.1；11组，10组正常初始化并完成11请求，另1组预期NameError | 只执行逐字节匹配的内置受控源码，不执行任意审计归档，不外推其他版本 |

框架`replacement-key`实际返回`replacement:new-guard`，子依赖单独覆盖返回`replacement:fresh`；unknown-update和decorated-replacement实际分别返回fresh/decorated，但静态仍不选定；prefix初始化失败仍保留未决。反例说明“没有确定图”不能转化为clean。

改前索引所覆盖Java生产源中仅原有planner、事实呈现及执行服务3个文件改变，1666份保持原摘要；另新增请求投影器。145份受核对的旧worker/Python/AST/Schema材料不变。该统计只代表索引覆盖域，不表示全仓库生产源总数或其他既有工作区改动已消失。

可追溯入口（均为本机临时材料）：

- 最终执行：`/tmp/authz-python-request-full-verified-{invocation,result,historical-baseline}.json`、`/tmp/authz-python-request-full-verified-java8.log`及对应reports；定向用`focused-final`。
- 两Python：`/tmp/authz-python-request-python-results.json`与六份独立日志；框架：`/tmp/authz-python-request-runtime-verified.json`及同名log，包含固定源码/投影SHA与三份框架实现SHA。
- 全量核对：`/tmp/authz-python-request-artifact-verification-final.json`及`/tmp/authz-python-request-artifacts.py`；较早较窄核对结果保留`artifact-verification.json`，不覆写。
- 封存：`/tmp/authz-python-request-validation-manifest.json`；独立二次核验：`/tmp/authz-python-request-manifest-verification.json`。材料数、清单SHA和`allMatch`以二次核验JSON为准；历史清单不原地重算覆盖。

Java8测试继续显式继承`-Dfile.encoding=UTF-8 -Dsun.zip.disableMemoryMapping=true`及UTF-8 locale。ZIP开关只是之前原生崩溃的测试环境限定缓解，不是生产修复；非致命Surefire stdout警告保留日志/转储，不以其替代实际测试结果。

## 4. 仍未解决的检出缺口与接续顺序

1. **补齐声明/注册证据而不冒充运行时**：Annotated、路由/构造器dependencies、装饰器与动态签名尚不能由本投影推导。下一步先确定独立、可恢复的声明位置事实及受支持框架版本，不直接把词法名字或默认图扩大为完整依赖图。
2. **启动和实际函数对象**：本图建立于IMPORT_MODULE假设、观察前缀及标准FastAPI查表语义；外部启动、工厂实际调用、注册结果、运行时函数对象相等、缓存/yield/async退出与后续mutation仍开放。外部启动/政策接入需单独确认，不自动执行审计归档。
3. **从provider到可信主体及资源不变量**：返回值、认证主体可信根、数据库连接/租户/对象键、动作/字段政策及检查到副作用的必经关系未证明；条件选择成功并不等于越权可利用或授权成立。N4—N7继续，不把“选到函数”当作权限闭环。
4. **跨入口业务逻辑和其他语言**：状态迁移、金额/数量约束、事务/幂等/并发，以及Java、Go、Node/TS、PHP、C#各自框架的真实纵切仍按总设计推进；本批只扩展Python有界观察能力，不能宣称多语言缺口已解决。
5. **执行器、指标与独立门禁**：旧轨持久化/结果logicalId、floor/cap/skip、FLOW/INTEL、非claim和全执行器仍开放。历史authz/framework错误FPR预言已在上批实际修正；realworld34项中10份源码缺失、独立人员裁决、真实模型召回、UI未知分层和生产灰度仍未完成。原P0—P5持续实施，不能整体验收。
