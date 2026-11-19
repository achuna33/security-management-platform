# Agent Python逐字段写入与值来源接线设计

## 1. 本批问题与目标

日期：2026-11-19，Asia/Shanghai。继续原P0—P5整改，不另建Agent运行时。

改前Python操作仅保存整段`dataSource`，且沿查询链遍历时它最终指向最内层values调用；谓词叶会进入valueUses，而写入表达式没有逐字段连接到局部变量、请求参数或依赖/provider。因此重复values覆盖、请求自带owner/tenant、状态直接写入和数值更新可能只作为整段源码被模型碰巧注意，不能形成明确可追溯的调查关系。

本批新增**调用→字段赋值→实际值使用→局部来源/依赖参数**纵切，保留所有候选与未决。不能从“字段名像owner”“来自Depends”“SQL执行过”推出授权成立或存在漏洞；不能把一次Session内可见的写入当作commit或并发/幂等证明。

## 2. 改前影响分析与授权边界

实施前已只读核对定义、调用方、共享契约、模型/存储、UI/i18n、测试、文档/配置和平行路径；联动清单已在会话输出。属于总设计§14已授权的多语言事实、来源、执行与回归范围；本批没有新增政策批准方、权限/API、DDL、生产部署或live调用。

| 级别 | 绝对路径证据 | 影响与动作 |
| --- | --- | --- |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/python-analysis-worker/src/authorization.py:331` | 改前只保留单个values和谓词值；保留全部调用并将写入值送入原来源算法 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/PythonAuthorizationFacts.java:12` | 新facts/adapter4与可空加法字段；旧v1/v2/v3序列化及冻结任务不改义 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlanner.java:163` | 严格协议、消费器分派、源码义务与恢复重算联动 |
| 必改 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/contracts/worker-v1/schema/analysis-result.schema.json:31` | 新Schema注册；原三个版本与goldens保留 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditUnitExecutionService.java:534` | 新consumer/write-recheck进入policyDigest，旧运行不冒充新能力 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditPythonAuthorizationPlannerTest.java:316` | 原v3固定消费断言与新v4生成器分开，补新纵切/篡改测试 |
| 很可能 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/AICodeaudit/backend/src/test/java/com/codeaudit/code_audit_backend/audit/ai/evidence/AuditFlowExecutionDatabaseTest.java:182` | 新Native/H2、独立复核、恢复与旧场景支持域不能混同 |
| 需确认 | `/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent多语言值来源与授权语义闭环设计-2026-11-18.md:109` | 字段/状态/数值政策权威未确认；继续未知，不由本批自签 |

数据模型复用既有冻结facts与scope/assessment JSON，不增加表；UI没有新增操作或覆盖状态；配置/预算沿原模型通道；Java/Node/Go/PHP/C#平行适配不据Python这份候选图取得能力。新增文档不改变既有提示词或预设漏洞结论。

## 3. 新版本与生产事实

- facts：`python-fastapi-sqlalchemy-facts/4`；adapter：`python-fastapi-sqlalchemy/4`。
- 子契约：`python-write-bindings/1`，每个operation强制携带`writeBindings`。
- consumer：`python-fastapi-sqlalchemy-source-consumer/4`；来源重查：`python-write-source-recheck/1`。
- 原`python-value-origins/1`与依赖图1原义不变；v1/v2/v3仍分别由consumer1/2/3消费。历史Schema/goldens和来源目标身份保持，不静默重算历史任务为v4。

同次AST中，SQLAlchemy查询根已绑定明确import/Table，实际终结调用仍满足原Session/AsyncSession及参数限制。新提取器保留values调用链**内到外**的全部调用，包含call source和各实参source；关键字及字面量字符串字典字段保存fieldName/fieldSource/valueSource/callIndex/valueUseIndex。重复字段保留每次定义，不提前合并成一个“有效授权写入”。

赋值表达式送入原valueUses：有限Name/Attribute别名可到原参数与依赖/provider；定义需早于查询构造处，不能把execute前但构造后的赋值误认为原值。数值算式、下标/动态值保持完整表达式来源及原算法未决，不伪造代数或运行值结论。

边界：批量list/tuple、混合位置参数+关键字、动态键、字典/关键字spread、不合法字段标识、无values执行默认值、超限均有精确reason。能保留的明确字段可以保留，但整图PARTIAL，不据剩余前缀证明全部写入；非INSERT/UPDATE标记NOT_A_WRITE_API，不将DELETE当字段赋值。其他ORM、execution参数批量、ordered_values、RETURNING后使用、触发器、默认值与运行扩展不在本批已证明域。

预算：16次values调用，每调用最多128实参，最多64个明确写入；原每操作256值使用和全局100000来源引用按实际出现次数计入。字段/调用/参数超限留债，正常预算下不删除实际操作；全局硬预算仍可停止产出，必须保留原债务，不表示完整覆盖。

## 4. 冻结来源守门与恢复

Java严格键/枚举/数量/整数/引用wire检查后，独立回读冻结SHA/UTF8字节/UTF16范围，核query内嵌、调用内到外嵌套顺序、字段写入顺序、valueSource位于真实参数范围、valueUseIndex精确指向同一来源。关键字还核fieldName与冻结关键字文本前缀一致。全部写入新来源进入原主审/独立复核义务；完整handler覆盖的来源可以按包含关系去重，不要求把同一正文重复发送。

派生`pythonWriteRecheck`在观察恢复时重算，不只比较worker给的graphDigest。版本进入policyDigest。缺图、缺派生、未知字段、浮点引用、篡改摘要、越界/改接值、调用/写入乱序、关键字改名、声明可信或降级旧consumer不能变成可信来源义务。

**证明等级不夸大**：固定状态`WRITE_SOURCE_REFERENCES_AND_VALUE_USE_JOINS_RECHECKED_FIELDS_AND_CALLS_WORKER_REPORTED`；边界`NOT_INDEPENDENT_PYTHON_AST_EFFECTIVE_SQL_COMMIT_IDENTITY_OR_FIELD_POLICY_PROOF`。这不是独立Python AST/CFG、所有values调用/字段的完整性算法，也没有独立解释字面量字典的所有转义/重复键语义。某些自洽语义删改或字典字段错绑仍可能不被拒绝；不能以12组反例通过声称全部篡改均可检出。

## 5. 真实框架验证设计

只执行仓库受控生成器；不执行被审项目归档。固定本地FastAPI0.121.1、SQLAlchemy2.0.44、httpx0.28.1、Starlette0.49.3；按本地实际执行结果判断，不假称核对了最新在线文档。

22场景各测试无效凭证、alpha和beta，共66次HTTP请求。真实依赖运行，无效凭证401且0 SQL；记录实际SQL/参数与同一Session中写后数据，最后rollback再核初始数据恢复。验证：来自主体与请求的赋值不同；后values与重复字典字段的实际覆盖；字典spread、动态键与算式；INSERT/批量INSERT/DELETE/SELECT；无values、混合/重复关键字、未知字段和晚定义在实际框架中的成功/失败差异。

这里的合成身份和“chosen-owner”只是受控输入，不是生产主体建立或独立人工政策标签；执行顺序与状态不自动变成漏洞结论。rollback后数据恢复明确排除“已提交”解释；没有并发调度、唯一幂等键或外部副作用原子性证明。

## 6. 验证结果与证据

最终Java8定向 **1143 = scan-orch251 + backend892**，0失败/错误/跳过，包含18项Python planner（12组来源/改接/降级反例）、47项H2选择集和既有AI_MEM/多语言选择集，不是全仓库测试。运行前后被记录源码/契约摘要不变；**1619份原输入（1531份前批输入+88份本批写入输入）**摘要未变，历史制品全部复制到新目录后测试。

当前v4另重建原14组基础、26组值来源、30组依赖场景，再执行 **18planner+11Native/H2=29项**追加兼容，0失败/错误/跳过，不重复累加到1143。该兼容执行自己的1488份输入基线亦未变；旧v1/v2/v3恢复与新v4重建分开。

22组新写入均通过真实CLI→PythonFactMapper→冻结ZIP→FLOW_DISCOVERY→来源义务→序列化恢复；图分布10候选/10PARTIAL/2非字段赋值API。两条新Native/H2各12claims、12来源，实际主审与新会话独立复核收到写入图/派生边界，最后仍 **OPEN/EVIDENCE_GAP、0 findings**；恢复无新增模型调用。scripted provider不作为live检出成绩。

Python worker **78运行、77通过、1既有跳过**，含写入6项与实际排队HTTP/CLI同源；Go模型契约 **17通过**，仅`./internal/model/...`。新增golden来自实际v4 worker，原三个goldens不改。19相关Schema验证 **461实际结果文件**：460份完整结果信封、1份旧Java原始输出仅验证其businessRelationFacts（未伪造缺少的analysisRunId）；另核20goldens与15协议反例。文件含不同版本/复测，不是461个独立业务真值。

22组制品的源码、ZIP、facts和结果共 **88文件**双次重建字节一致。66次受控HTTP、全部runtime来源SHA与本次源码匹配；对支持域内成功执行的 **18次UPDATE/INSERT**，独立脚本核实际SQL字段集合与候选字段集合一致。图10个候选不代表10个成功执行：late-alias在两个有效身份请求均500且0SQL，valueOrigin仍为DEFINITION_NOT_BEFORE_READ；不能把字段范围可核验当作表达式必然执行。PARTIAL场景按真实执行记录保留，不强提完整有效写入。

最终证据：

- `/tmp/authz-python-writes-final-invocation.json`、`/tmp/authz-python-writes-final-java8.log`、`/tmp/authz-python-writes-final-result.json`及`/tmp/authz-python-writes-final-reports/`：环境、属性副本、运行前源码摘要及1143项JUnit。
- `/tmp/authz-python-writes-fresh-v4-invocation.json`及对应结果/日志：29项当前v4追加兼容，单独计数。
- `/tmp/authz-python-writes-framework-first.json`：22场66请求、SQL、会话内结果与rollback；`/tmp/authz-python-writes-artifact-verification.json`：88文件重建、框架SHA及18次SQL字段配对。
- `/tmp/authz-python-writes-worker-final.log`、`/tmp/authz-python-writes-go-model.jsonl`、`/tmp/authz-python-writes-schema-complete-result.json`：worker、Go模型与协议最终结果。
- `/tmp/authz-python-writes-validation-manifest.json`及`/tmp/authz-python-writes-manifest-verification.json`：最终源码/报告/日志/制品清单与二次核验，仍需受控归档。

验证脚本的初始假设已纠正：全信封校验误接一份无analysisRunId的旧Java原始输出，后按原始业务facts单独核验而非补造信封；SQL配对最初误把候选图当作必然成功，late-alias实际500暴露该错误，现明确记录而非把结果改成200。早期first样本返回CursorResult，后改中性JSON响应并生成新的current/rebuilt目录；最终框架SHA、golden与制品均匹配current，不混用旧样本。

本批未重跑未改动的Java17隔离worker、Node/PHP/C# worker、前端build/lint或生产部署；旧批通过不算本批新执行。未调用真实计费LLM、未做独立人员真值或数据库/多节点生产验收。

## 7. 仍须完成的原范围

本批不等于Python或A包完成。继续独立Python定义/返回/控制语义、跨文件与真实运行配置、主体真实性、实例键/租户/动作/字段政策、状态/数值/事务/竞态/幂等跨入口关系；其余语言需各自实质纵切；非claim/legacy/分段与跨执行器路径不能借用该图闭合。独立人员标签/live效果、生产writer/迁移/多节点/隔离/GC回滚与受控归档继续原门禁，新政策权威、权限、环境或计费仍先确认。

原P0—P5保持进行中；不把候选图、保守OPEN、Schema通过或测试数量当作召回提升及总体验收完成。
