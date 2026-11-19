# worker-v1 契约（前案 P1 / M1）

backend 与分析 worker（go-analysis-worker :18085 / java-analysis-worker :18083）之间的 HTTP 契约单点固化。

- **端点**：`POST /worker/v1/analysis-runs`（提交）→ `GET /{id}`（状态）→ `GET /{id}/result`（结果）→ `POST /{id}/cancel`（取消）；同步交互：`POST /worker/v1/ast-dump`、`GET /worker/v1/capabilities`；鉴权头 `X-Worker-Token`。
- **契约版本**：`worker-v1`。不兼容变更必须升版本（`worker-v2`），不允许原地改语义。

## 目录

- `confidence-scale-v1.json`：各语言 worker 共用的 verdict→confidence 静态映射与贯通钉死/否定封顶（TODO-033）。
- `schema/`：四个 DTO 的 JSON Schema（草案性质，字段以 fixtures 为准绳）+ `error.schema.json`（统一失败体，TODO-017）+ `ast-dump-*.schema.json` + `capabilities-response.schema.json`（Inspect SPI）。
- `fixtures/`：golden 文件（由 backend Jackson 序列化生成，含 null 字段——null 也属于契约面，worker 必须容忍）。
  - `analysis-request.{minimal,full}.json`：backend → worker 的提交载荷；
  - `analysis-status.full.json`：worker → backend 的轮询状态；
  - `analysis-result.{minimal,full}.json`：worker → backend 的最终结果；
  - `analysis-result.business-relations.json`：独立 `businessRelationFacts` 可选字段，Java17/Java8/Go 严格解码对拍；缺失时省略、不改变旧 golden，不代表 Go 已实现资源抽取；
  - `analysis-handle.json`：提交响应；
  - `capabilities-go.json` / `capabilities-java.json`：go/java-analysis-worker 能力发现 golden（含可选 `auditDialect`）；
  - `error-*.json`：统一失败体每码一个 golden（9 码；wire/HTTP/retryable 以此为准绳，多语言实现共用）。
- `security-agent/`：security-agent-verifier 契约（contractVersion=`security-agent-verify-1`），
  含 `schema/`、`fixtures/`（verify-request、verify-result 三态、verify-batch、verification-handle、verification-run-status）。
- `ai-audit/`：ai-audit-worker 契约（contractVersion=`ai-audit-1`，方案 S4-4a CLI 承载薄壳），
  含 `schema/` 与 `fixtures/`（run-request/handle/status/result）。
- `api.md`：三组端点（分析 worker / security-agent verifier / ai-audit worker）、AI_MEM 外置预留字段说明、
  **错误响应章节（统一失败体 + worker 码表 + php CLI 退出码附录）**。

## 变更流程（先红后绿）

`businessRelationFacts` 的声明候选 schema 见 `schema/business-relation-facts-v1.schema.json`。
当前 `business-relation-graph/1` 仅接受 `java-business-relations/1` Adapter，完整性固定 PARTIAL；
它独立于 `callGraph`，不证明连接、对象键、主体/租户、政策或执行条件。
源码摘要/原字节/行列及独立方法归属由消费方再次核验；元信息读取不是模型交付。
本字段为加法式可选响应，历史结果不自动生成该字段或新证明。

Java worker 0.18.0 新输出 `business-relation-graph/2` / `java-business-relations/2`，见
`schema/business-relation-facts-v2.schema.json` 和 `fixtures/analysis-result.business-values.json`。
v1 Schema 与 golden 保留。v2 增加有原字节来源的 Value、赋值版本、操作实参引用及键/实体实参角色；
TRACKED 仅表示受支持的词法来源链，DECLARED_ARGUMENT_ROLE 仅表示声明方法的参数角色。
两者均不证明连接、实际对象、主体/租户、政策或控制/执行关系，完整性仍固定 PARTIAL。
复杂控制流/调用/字段读写、批量和复合键保留未决；Java8 消费方验证来源/方法/引用/限额后才纳入冻结范围。
Go 仅严格解码可选字段，不因此获得资源/值流 Adapter。

Java worker 0.19.0 输出 `business-relation-graph/3` / `java-business-relations/3`，见
`schema/business-relation-facts-v3.schema.json` 和 `fixtures/analysis-result.business-controls.json`。
v1/v2 Schema、golden 与历史读取语义保留。v3 新增有源 Predicate/ControlBinding：仅包含 if 分支归属
及同块直接 return/throw guard 的后续结构关系；条件输入固定 UNRESOLVED，图仍为 PARTIAL。
wire 的绑定等级只能是 WORKER_REPORTED_STRUCTURAL，不能由 worker 自报 AST_RECHECKED_STRUCTURAL；
Java8 消费者回读完整方法、独立解析 AST 并核对关系后，才在派生 FLOW 范围中赋予后者等级。
源码哈希一致、结构重查通过及实际送达均不证明对象键/主体/租户绑定、政策或全路径执行关系。
图/方法/范围和累计重查预算耗尽必须留债；Go 仅保证可选 Map 字段的协议兼容。

Java worker 0.20.0 输出 `business-relation-graph/4` / `java-business-relations/4`，见
`schema/business-relation-facts-v4.schema.json` 和 `fixtures/analysis-result.business-inputs.json`。
v1—v3 Schema/golden 保留。v4 Predicate 增加 `inputs: [{valueId, source}]`，每条件最多 16 个读取；
`inputResolution` 只允许 WORKER_REPORTED_LEXICAL 或 UNRESOLVED，后者必须携带 `inputReasonCode`，
前者禁止该原因字段。Operation 新增独立的 `argumentBindingResolution`，不能借用条件输入等级。
worker 仅报告受支持的参数/局部/字面量及简单 COPY 来源，不解释条件结果、政策或运行时值相等。
Java8 消费者从冻结原始方法独立重建实际读取位置的到达定义、赋值版本与 COPY 链；只有派生 FLOW
范围可取得 AST_RECHECKED_LEXICAL，wire 禁止自报该等级。首片操作实参重查仅覆盖 0/1 实参，
多实参、复杂控制、调用返回/字段及超限保留未决。条件输入值闭包与操作实参闭包共同进入 scope 2.7
及 claim-source-binding/5；历史范围不自动升级，原 facts 不被派生证明回写。
JSON Schema 约束结构、来源格式、限额和 wire 等级，不证明引用对应正确的实际定义；合法格式的
错 valueId/COPY 根/赋值版本仍须由消费者 AST 校验拒绝。完整性仍固定 PARTIAL，真实对象键、
连接、可信主体/租户、政策、全路径执行与业务不变量未被该等级证明。Go 不解释这些 Java 证明等级；其独立 SQL 协议见下节。

Java worker 0.21.0 继续输出上述v4契约，当前capabilities方言同步升级；历史0.20.0结果golden不改写。
对纯条件、无else、直接return/throw（或单语句块）的退出分支，实际遍历退出表达式，保留其中调用实参的来源；
退出后恢复外层赋值版本与终止状态，避免把分支内赋值泄漏到后续路径或丢弃后续操作。
消费者仍需独立完整方法/词法/结构重查，worker不自报AST证明；一般分支合流、多语句块、转换、
异常可达性、政策及运行时值相等仍不由该覆盖声明证明。

### Go database/sql 资源候选（0.4.0）

Go worker `go-deep-ast/0.4.0` 从已经解析的 AST 产生独立的
`go-sql-resource-facts/1` / `go-database-sql/1`，见
`schema/go-sql-resource-facts-v1.schema.json` 与从真实生产结果派生的
`fixtures/analysis-result.go-sql-resources.json`。不复用 Java JPA/实体语义，完整度固定 PARTIAL。
首批仅支持真实 `database/sql` 导入下具名结构体的明确 `*sql.DB` / `*sql.Tx` 字段，
及该 receiver 字段上的 Query/QueryRow/Exec 与 Context 变体、直接字面量单表 SQL。
动态/多表/子查询/多语句、未知 receiver 或写入/遮蔽、未归属闭包均保留债务。
字段声明与表名只是调查候选；资源身份还包含具体字段名，避免 `DB, Other *sql.DB`
同一声明范围下两个不同字段被错误合并。该身份仍不证明真实连接、实例或对象键。

源码锚点以原始 UTF-8 字节计半开区间，行号从 1 起、列按 UTF-16 code unit 从 1 起，
CRLF/非 BMP 字符需跨端对拍。worker 每图最多 4096 资源、10000 操作、500 债务，
本阶段抽取累计预算为 2000000 工作单位，计入 AST 访问、字段索引及坐标转换；
按方法/字段缓存稳定性检查和来源锚点，耗尽留 `SQL_EXTRACTION_WORK_LIMIT`，取消继续向调用方传播。
字符串长度守门在生产者与服务端一致保守执行，超限不发非法事实。

服务端 `go-sql-source-consumer/2` 独立核验归档/hash/字节/坐标及冻结 Go 方法边界，
不是独立 Go AST 或 SQL 语义重查。派生 `goSqlCallPath` 仅含冻结图唯一边及逐跳完整 caller/callee
来源义务，缺失/重复边/方法错绑保留缺口；不借 Java callBindingRefs，不证明参数映射或执行。
此路径属于服务端 scope，不增加 worker wire 字段。消费器版本进入既有 policyDigest；
Java scope2.11/claim-source-binding9/return-origins3 与历史派生身份保持不变。
来源读取每次最多 64 文件、累计 8MB、单文件 2MB；不同来源范围累计重查 64MB、缓存至多 50000 项。
FLOW 每片最多 12 入口/960 观察，单入口及跨片关系保留债务；旧文本候选可与新候选共存，
不能以同表名直接合并证明。所有 GO_SQL 未决关系须传入 assessment，完整取码或脚本 SATISFIED
不能消除政策/实例/事务等未决债务。Schema/契约通过不代表 live 检出效果或生产验收。

Node来源增量（2026-11-18）：`node-express-prisma-facts/3`/adapter3每操作强制携带
`audit-value-relations/1`；v1/v2 Schema与golden不改义。新关系是worker报告的词法候选，
handler/operation/argument、定义/读取精确来源和实际查询叶引用严格绑定，累计20000节点。
后台consumer4与`node-value-source-recheck/2`回读来源/名称/路径/引用并在恢复时重算派生摘要；
`node-finite-lexical-recheck/1`独立解析有限JS域并核每项词法定义/读取候选，不复用TypeScript producer。
支持域之外保留NOT_RECHECKED与原因；支持域也不是身份信任、堆值或执行证明，相关债务保持OPEN。
此增量不改wire1、facts3及旧golden，消费者和派生Map的版本进入执行指纹。新增原生golden由真实CLI输出的操作事实生成，
Java8/Java17/Go均单独消费新golden；旧golden保留。

1. 改 backend DTO；
2. 重新生成 golden：
   - 分析契约：`cd backend && mvn test -Dtest=WorkerContractConformanceTest -Dcontract.update=true`
   - security-agent 契约：`cd backend && mvn test -Dtest=SecurityAgentContractConformanceTest -Dcontract.update=true`
   （可用 `-Dcontract.dir=` 指定目录）
3. 三端对拍同步：
   - backend：`mvn test -Dtest='WorkerContractConformanceTest,SecurityAgentContractConformanceTest'`
   - java-analysis-worker：`mvn test -Dtest=WorkerContractConformanceTest`
   - go-analysis-worker：`go test ./internal/model/`（DisallowUnknownFields 严格解码）
   - security-agent-verifier：`mvn test -Dtest=SecurityAgentContractConformanceTest`（严格解析）
4. 任一端未同步（红）则不允许合入；schema 文档随 fixtures 一并更新后提交。

## 约束

### Node独立授权事实（2026-11-18）

新增`node-express-prisma-facts/1`（adapter `node-express-prisma/1`）与`analysis-result.node-authorization.json`，Schema为`schema/node-express-prisma-facts-v1.schema.json`。Node的CLI facts及HTTP顶层结果同源输出；生产NodeFactMapper显式透传到AnalysisResult.businessRelationFacts并拒绝顶层/内层事实冲突，冻结快照不能只保存在facts里再丢弃。

首批为同文件静态Express注册/mount/handler和Prisma直接操作的有源候选；注册、middleware、client/import、handler、操作、where/data均保存原始文件摘要、UTF-8字节半开区间与1-based UTF-16行列。所有字段严格解码、禁止浮点坐标/缺失必需nullable字段/未知字段。Java、Go仍只容忍并传输此原生payload，不获得Java语义证明。

消费者`node-express-prisma-source-consumer/1`独立核验来源与冻结handler边界；单入口有证据scope可执行，多挂载分别保留入口，未知注册/主体/租户/对象/控制/政策继续留债。完整源码交付或脚本SATISFIED不能关闭NODE_AUTHZ未决。边界/预算见Node README；本协议、Schema和测试通过不等于真实框架版本/业务政策、live召回或全部P0—P5验收。

### Node有序查询条件增量（2026-11-18）

当前生产升`node-express-prisma-facts/2`、adapter2，每操作必需`prisma-query-constraints/1`，
见`schema/node-express-prisma-facts-v2.schema.json`、`schema/prisma-query-constraints-v1.schema.json`与
`fixtures/analysis-result.node-query-constraints.json`；v1 Schema/golden不修改。
查询树保留有序对象/数组/字面属性、表达式、扩展/未支持属性与原始来源，where/data/create/update槽位按源码顺序重算。
重复键不取首次命中；后置动态覆盖不推断已生效。AND/OR/NOT只是对象结构，属性路径不证明可信身份、值或实际Prisma条件。
消费者2使用`node-query-source-recheck/1`独立核有限字面结构/边界与顺序；未知语法只取得范围级状态，不冒充完整AST/运行证明。
新身份进policyDigest，冻结恢复重新校验完整子契约及派生摘要；旧任务不自动取得查询证明。
单查询256节点/深度16/成员64/64KiB、累计20000节点，超限保留未决而非前缀完整。

### Python FastAPI/SQLAlchemy原生候选协议

当前Python生产者默认facts/adapter **v5**，严格`schema/python-fastapi-sqlalchemy-facts-v5.schema.json`及独立analysis-result分支保持，旧v1—v4 Schema与golden字节保留。route强制`assemblyBinding`，kind仅MOUNT_CANDIDATE/HANDLER_DECLARATION，携带声明、mount来源、登记顺序和条件未决标记；不得自报有效部署/授权等级。声明项真实入口传输method/path为空、kind为CONFIG_DECLARED。consumer12核单条候选，旧v4仍consumer11。服务端新增独立内部index/coverage子契约核对冻结源码有界候选全集；新规划不因worker自报旧wire跳过来源调查，旧wireUNKNOWN不升级为v5证明，历史已冻结任务不新增单元。没有扩本worker wire/DDL，实际部署全集、初始化/实例/政策仍未知。v5实际制品与旧golden分开校验，不冒充v5三端新golden覆盖。最新专项见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python冻结发现全集与缺项调查实施设计-2026-11-19.md:1`；以下v1—v4为历史增量，其中“当前”指当时版本。

新增`python-fastapi-sqlalchemy-facts/1`（adapter `python-fastapi-sqlalchemy/1`）、严格Schema `schema/python-fastapi-sqlalchemy-facts-v1.schema.json`与真实`analysis-result.python-authorization.json`。来源载体沿用UTF-8字节半开区间/UTF-16行列；Python函数来源含全部装饰器，handlerLine仍为实际def行，消费者核对冻结唯一方法边界与入口HTTP动词/路径，不能以装饰器行替代def归属。

操作保留SQLAlchemy query/where/data、supportSources、后序谓词节点及根索引、值使用/形参/依赖/provider来源；索引必须后向、根可达全部节点、范围嵌套有效，非法树或来源不能生成可信义务。所有关系仍为候选，不由PARAMETER/DEPENDENCY_RESULT标签推出可信principal或对象/租户授权。

CLI/HTTP输出与生产PythonFactMapper显式透传同源，拒绝内外层冲突；消费者版本`python-fastapi-sqlalchemy-source-consumer/1`纳入冻结执行政策，旧任务不静默升级。单入口调查不闭合PY_AUTHZ未决；Java/Go/Node协议与来源身份不变。三端golden/严格消费、真实H2恢复及受控框架样本行为分别验证，不把任一层当独立语义oracle或生产发布验收。支持范围和限额见Python README。

v2严格Schema `schema/python-fastapi-sqlalchemy-facts-v2.schema.json`与真实`fixtures/analysis-result.python-value-origins.json`保留；以上v1/v2说明保留原协议含义。v2 `valueUses`必需携带`valueOrigin`，子契约`python-value-origins/1`，保留根路径、参数路径、最多16跳赋值及其source/targetSource/valueSource。未决必须清空链和绑定并保留明确原因。来源引用总预算包含每跳三个引用，不以cache命中抵扣。

v2 consumer/2及`python-value-origin-source-recheck/1`进入policyDigest；来源文本/范围/顺序重查派生`pythonValueOriginRecheck`，恢复重算，不能仅信任worker的自报摘要。仍标明`SOURCE_PATH_REFERENCES_RECHECKED_BINDINGS_WORKER_REPORTED`：不是独立Python作用域、堆值、身份建立、对象/政策或运行效果证明。v1冻结观察保留consumer/1及原来源目标身份，不新增v2字段；不使用同一个Schema版本改变旧语义。

依赖增量facts/adapter **v3**新增严格`schema/python-fastapi-sqlalchemy-facts-v3.schema.json`、`schema/python-dependency-bindings-v1.schema.json`与实际`fixtures/analysis-result.python-dependencies.json`。操作级`dependencyGraph`保留默认/Annotated中的Depends/Security、注册call与导入/类型/选项来源、同文件provider与子依赖、provider导入及有限return/raise/if guard来源。图64节点/64根、深8、每provider32/全图128退出及其他限额见Python README。新增来源实际出现次数计入原累计引用预算；超限/冲突/循环/外部/复杂退出显式未决，不删除实际操作。

consumer/3和`python-dependency-source-recheck/1`加入执行指纹；重查源范围、根/子关系、查询终点参数到原依赖/provider投影，并派生`pythonDependencyRecheck`，恢复重算而非只信任graphDigest。状态固定为`SOURCE_REFERENCES_AND_QUERY_PARAMETER_JOINS_RECHECKED_DEPENDENCY_EXECUTION_WORKER_REPORTED`，不等于独立Python控制、主体可信、scopes实际检查、对象政策或执行效果。v1/v2原Schema/goldens、consumer1/2及目标身份保留。真实框架配对只执行仓库受控样本，不进入生产提示词或冒充live召回。

当前新生产为facts/adapter **v4**，新增`schema/python-fastapi-sqlalchemy-facts-v4.schema.json`、`schema/python-write-bindings-v1.schema.json`与实际`fixtures/analysis-result.python-writes.json`。操作强制携带writeBindings，保留values调用顺序、逐字段赋值来源和valueUseIndex；动态/批量/覆盖/限额不被解释为有效写入或已授权。16调用/每调用128参数/64字段和逐来源引用预算均有限，写入值连接原局部来源/依赖图。consumer/4和`python-write-source-recheck/1`进入policyDigest，冻结恢复重算pythonWriteRecheck；旧v1/v2/v3 Schema、goldens、consumer1/2/3与来源目标身份保留，不原地升级。严格来源/顺序/引用及关键字文本核验仍不是独立Python AST、有效SQL/commit或字段政策证明。

此前服务端新消费为consumer/5，另加`python-independent-write-ast/1`及`pythonWriteAstRecheck`，没有更改上述worker-v4 wire、Schema或golden。独立标准库AST实现从冻结源码和实际execute/query锚点重建有限values/字面量字段集合、覆盖与参数别名；匹配/结构反证/未决单独记录，恢复重算并进入policyDigest。consumer/4继续保留原义和目标身份，不能携带新AST资格；动态/批量/默认值、域外、超限或解释器失败不产生完整核验。独立语法结构仍非SQL运行、身份/实例/动作/字段政策或业务不变量证明。

此前服务端消费为consumer/6，另加`python-operation-control-ast/1`和`pythonOperationControlRecheck`，worker facts/adapter仍v4，原wire/Schema/golden不变。独立冻结AST记录有限handler必要条件、查询构造时输入与检查—使用定义版本；来源摘要/完整派生结构恢复重算，旧consumer5/4不取新控制资格，携新资格降级不被接受。有限必要条件不是有效授权，叶读取另带expressionSource且不等于完整selector/write值；短路/延迟、复杂控制及运行故障明确未决。公共`python-isolated-ast-subprocess/1`只解析、不执行被审代码。身份/资源实例/政策、全CFG/框架配置、事务及独立检出效果仍不在本资格内；边界与最终验证见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python独立控制与检查使用关系设计与实施-2026-11-19.md:1`。

此前服务端consumer/7使用`python-operation-control-ast/2`，facts/adapter仍v4；旧consumer6通过保留的控制1恢复，旧5/4原义不变。独立冻结AST有界传播try/except/else/finally的正常/返回/异常路径，保存finally待决退出与逐路径构造/输入；共同必要条件对全部候选路径求交。typed捕获为MAY，路径不是可执行反例或身份/实例/政策/完整CFG证明；循环、await等域外、未解析来源与预算保留未决。详情截断不会只对展示路径求交；恢复重算完整结构，跨版本升降级不能借资格。公共runner/旧写入脚本/原Schema/golden不变，解析器两版本回归各43项；完整边界与实测见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python异常控制流与逐路径输入设计与实施-2026-11-19.md:1`。

此前服务端consumer/8使用`python-operation-control-ast/3`，worker facts/adapter仍v4；旧consumer7/6分别使用保留的控制2/1恢复，旧脚本/Schema/golden不变。控制3只独立分析已有AsyncSession候选的Await语法与路径，executionEvaluation区分DIRECT_AWAIT_SYNTAX与CALL_WITHOUT_DIRECT_AWAIT_SYNTAX，不证明coroutine调度、await完成或SQL效果；挂起/取消及非直接await调度保持未决。await返回对象不等于awaitable输入，相关查询结果绑定明确UNRESOLVED。直接await资格篡改/跨版本升降级拒绝，恢复重算完整派生结构；两Python各53项、8场40真实异步请求及完整边界见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python异步调用与直接Await关系设计与实施-2026-11-19.md:1`。

此前服务端consumer/9新增独立`python-frozen-module-dependencies/1`和`pythonModuleDependencyRecheck`，不扩worker-v4 Schema、不改原外部provider未决语义。只从冻结归档有界解析显式导入/重导出/递归provider声明，完整非空模块进入来源义务，空初始化文件留摘要/范围债务；运行模块选择/override/身份与政策未决。控制仍3，旧consumer8/7/6按原控制3/2/1解释；完整派生结构恢复重算，旧记录不自动借新资格。13组实际多文件输出及其重建、原控制/异常/异步结果共102份实际worker结果和20份golden通过19相关Schema，不能当作检出率；实际送达/行为反例及完整边界见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python冻结源码跨文件依赖设计与实施-2026-11-19.md:1`。

此前consumer/10新增独立`python-source-dependency-overrides/1`及`pythonDependencyOverrideRecheck`，不改worker-v4 Schema或原override未决事实，原模块/控制/写入脚本不变。全量有界扫描冻结.py中的覆盖引用，配置和替代函数完整模块进入来源义务，逐源码模块/接收者重算有限字典操作并明确适用前提；不同模块导入顺序、真实应用/provider身份、主体和政策仍未决。旧9及更早记录不自动取得新资格；新结构完整重算防删改/升降级。新17组制品及重建、原模块/控制/异常/异步共136份实际worker结果及20golden经19相关Schema；不能据此宣称召回或生效配置已验收。完整实测与同归档不同入口反例见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python依赖覆盖字典与配置来源设计与实施-2026-11-19.md:1`。

当前服务端consumer/11新增独立`python-source-application-assembly/1`与`pythonApplicationAssemblyRecheck`；worker-v4和旧六份AST脚本不变，旧10按原义恢复。跨文件构造/别名/重导出、include/prefix/method、多应用/重复曝光与有限同模块登记时点进入补充观察，完整模块实际送达主审及独立复核。所有关系仅为声明/装配候选；工厂、条件/延后、初始化/provider实例和政策保持未决，额外曝光尚未进入入口快照/分母，不能据此宣称完整A包或P0—P5完成。新制品生成器`AICodeaudit/eval/generate-python-assembly-fixtures.py`及受控runner`AICodeaudit/eval/run-python-assembly-fixtures.py`不接收任意审计归档；最终工程、真实route表/provider/SQL配对及残余发现接缝见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent Python跨文件应用装配候选设计与实施-2026-11-19.md:1`。

- server 上下文字段（`scanExecutionContext` / `incrementalScanPlan`）永远不出现在 wire 格式（backend 侧测试静态断言 @JsonIgnore）。
- 三端对 unknown 字段的容忍策略不同（go 严格、java 宽松），但**契约面以 fixtures 为唯一事实源**——backend 加字段必须同步两 worker 的容忍字段（参考 `internal/model/model.go` 中 "worker 仅容忍" 注释块）。
- **错误契约（TODO-017）**：全部 HTTP worker 失败输出 `error.schema.json` 定义的标准失败体
  （`{"success":false,"errorCode","message","retryable"[,"requestId"[,"details"]]}`，与平台
  `docs/api/errors-and-conventions.md` 同构）；`errorCode` 值域为平台 `ErrorCode` 的 worker 子集，
  各实现侧由契约测试对拍钉死：java 三 worker `WorkerErrorContractTest`/`VerifierErrorContractTest`/`AiAuditErrorContractTest`
  + go `error_contract_test.go`。新增码先改平台枚举与本 schema，再同步各实现，否则对拍变红。

服务端Python/v2消费接续（2026-11-19，不改变本worker wire）：`frozen-entry-inventory-reader/1`统一全部v2解码，显式project+snapshot/READY绑定、唯一key/类型/结构/预算校验，完整保留EntryVariant及历史key。旧表空值不阻止自动v2来源调查；模型descriptor的null键在实际options写回中保全，原摘要守门不放宽。legacy非claim/旧列表/覆盖缓存不借用v2资格，旧Schema/golden/consumer保持原义。专项`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent快照入口读取与自动调查接线设计-2026-11-19.md:1`。

后续覆盖事实增量（2026-11-19，仍不改worker wire）：`authz-coverage-observations/2`使用实际被审归档的源身份与冻结project/snapshot/facts/版本，逐entryKey保留装配并治理缓存；Native主审/复核/恢复消费相同来源观察。路径命中不是控制适用或有效证明；无冻结会话为SOURCE_ONLY，旧知识仅历史线索。legacy旧调度/列表/覆盖记忆与N3—N7仍未全部闭环，不升级旧consumer/Schema资格。实施与兼容既有red case见`/Users/ayahaoe/Documents/trae_projects/安全综合管理平台/docs/Agent覆盖事实同源绑定与逐入口聚合实施记录-2026-11-19.md:1`；上一段保留较早批次边界。

## PHP 原生业务来源候选（2026-11-18）

新增 `schema/php-laravel-eloquent-facts-v1.schema.json` 和
`fixtures/analysis-result.php-authorization.json`。后者来自真实PHP worker的single制品，
包含两个操作、一个路由及跨文件model/controller/registration来源，不改写旧golden。
Java8消费方严格解码全部键、整数、枚举、来源和限额，Java17与Go严格接收可选Map字段；
这不使任一非PHP worker获得PHP语义。Schema通过不替代Java运行时对原始数值类型、
范围先后、connection/source成对、累计来源数或原始制品的核验。

PHP CLI及worker-v2 HTTP单体/分片复用同一payload；分片仅权威片0携带，后续片重复或
业务字段非对象直接拒绝。`PARTIAL`、来源重查和真实送码不能证明主体/租户/对象、策略、
模型绑定、global scope或中间件实际生效。当前部署框架版本未知，保留未决；支持矩阵、
缓存版本及预算见PHP worker README。

## C# 原生Controller/DbSet来源候选（2026-11-18）

新增 `schema/csharp-aspnet-ef-facts-v1.schema.json` 与真实worker single制品的
`fixtures/analysis-result.csharp-authorization.json`，独立版本为`csharp-aspnet-ef-facts/1`，
固定PARTIAL。资源包含跨文件context/entity/显式DbSet和导入来源，操作保留真实参数/Where/过滤器/SaveChanges来源，
路由包含静态Controller属性注册及授权元数据；不是EF绑定、运行时数据库/表、可信主体/租户/对象、政策或执行证明。
Java8严格DTO与生产mapper透传，Java17/Go严格容纳Map，不使其他worker获得Roslyn语义。

原生facts Schema位于`../../docs/csharp-facts-schema-v1.json`（相对本目录），新增可选业务字段，并补齐
pipeline既有`affectedFiles`声明，未放宽顶层unknown字段。worker-v1 HTTP同步200与CLI复用同一payload，
没有新增分片或202协议。Schema通过不能替代原始制品绑定、唯一方法/字节/坐标核验或实际模型输入回执。
原生/统一Schema、15份结果golden和旧语言制品分别回归；完整支持矩阵和未支持项见C# worker README。

## 已由本契约拦截的漂移（2026-09-08 首次对拍发现）

- go `AnalysisMetrics` 缺 `failedFileCount/failedRuleCount/timedOutStageCount/truncatedResultCount/persistenceFailureCount`；
- go `UnifiedFinding` 缺 `vulnerabilityId`、`AnalysisWarning` 缺 `ruleId/unresolvedClassCount/sampleUnresolvedClasses/requestedClasspathMode/effectiveClasspathMode`；
- java worker `AnalysisResult` 缺 `completeness/analysisLevel/callGraph`、`AnalysisStatus` 缺 `completeness/metrics/warnings`、`AnalysisMetrics` 缺 5 个计数字段。

以上漂移在 2026-09-08 首次对拍中已全部补齐（各端标注"worker 仅容忍"）。security-agent 契约入列时（S2）同步完成 backend 侧 DTO 物化（`agent/worker/` 五类，替换 LinkedHashMap 手拼）。
