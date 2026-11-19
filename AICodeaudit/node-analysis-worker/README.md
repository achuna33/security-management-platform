# node-analysis-worker

`NODE_SAST` 的 Node.js 扫描 worker：解析 JS/TS 源码 AST facts + 污点规则，输出 `node-facts-v1` 契约结果。

## 授权/业务事实首批适配（2026-11-18）

`businessRelationFacts`当前采用独立`node-express-prisma-facts/3`、adapter `node-express-prisma/3`；v1/v2 Schema/golden和历史结果保留，不借用Java关系证明。复用同次TypeScript AST解析，支持明确Express导入及顶层const app/router、同文件静态字面量注册/挂载、具名函数或直接回调，及明确`@prisma/client`导入的const PrismaClient实例的直接delegate操作。支持ESM与受限CommonJS解构/别名导入；不加载或执行被审依赖。

- 输出每个实际挂载变体的handler位置、注册/mount/中间件源码；具名回调不再以最近函数猜绑定。中间件来源是调查候选，不证明控制生效；祖先中间件可能保守多收，执行顺序、路径匹配及错误分支仍未决。
- 输出Prisma client/delegate候选和操作、完整handler、argument、显式where/data区间及直接await标记。对象归属、可信主体/租户、实例、条件有效性、字段覆盖、事务/幂等和业务政策均不据此关闭。
- v2每操作增加`prisma-query-constraints/1`：真实AST有序对象/数组/字面属性/表达式/扩展树，保留AND/OR/NOT形状及where/data/create/update源码槽位；重复属性指向源码最后定义，后置扩展/计算/未知属性使槽位未决。路径只说明源码访问形式，不证明req.user可信、值非空、租户过滤生效或实际SQL。
- 消费者4保留原查询重查：独立核SHA/字节/UTF16、成员边界和槽位顺序，不是完整TypeScript AST/Prisma运行重查。模板/正则、计算/访问器/未知属性等不能独立核语法时只返回范围级状态，不发布已重查槽位；运行查询效果/政策始终未决。
- v3每操作新增`audit-value-relations/1`：按handler词法作用域报告参数/块级声明、读取、简单赋值和if/短路/条件表达式的候选定义集合，并绑定实际查询叶读取。未初始化读取不沿用未来定义；同名遮蔽分开。属性读取只绑定根变量，不证明堆对象/属性值稳定；const、await、未知调用不构成可信主体或不可变值证明。
- 来源消费者`node-value-source-recheck/2`核严格wire/引用、真实来源/名称/属性路径/节点种类和查询叶覆盖；后台新增`node-finite-lexical-recheck/1`，不调用producer，从完整handler重新分词/解析有限JS域的参数、词法声明、定义/读取、赋值及分支候选，逐项核对声明身份/来源/输入集合。自洽错绑旧定义或外层同名声明也会拒绝，不因重算派生摘要而通过。
- 独立支持域返回`FINITE_LEXICAL_CANDIDATE_DEFINITIONS_RECHECKED`；TS类型、arrow、ASI、模板/正则/除法、动态/过长属性、arguments别名等域外情况仍`NOT_RECHECKED`并保留原因。未支持不是漏洞/安全判断；堆值、可达/必经、主体/租户信任和政策始终未决。属性中的注释按token核对路径，避免合法源码被原正则误拒；不把注释当执行代码。
- 独立词法每handler最多64KiB/8192token、递归深度64、256定义/读取事件，单reader累计64MiB；逐READ路径扫描另计入原64MiB来源语法工作预算，已核坐标缓存不能抵扣扫描工作。旧冻结consumer/指纹不静默升级。
- 来源图遇到var、嵌套执行、循环/异常/switch、动态eval、解构写、逻辑赋值、不支持参数或超限输出空图与原因，保留实际操作/查询树。每方法256节点/256声明/512引用边、遍历深度64、累计20000节点；来源独立扫描64MiB，与原查询预算分别记账。取消向外传播。
- 不解析跨文件router/client别名、动态/条件注册、handler数组、插件、更复杂挂载、嵌套异步执行或运行时改写；对已观察到的缺口显式留债。未安装真实Express/Prisma版本，不能声明框架版本兼容或live检出率。
- 全部事实为PARTIAL。新独立消费者核对冻结制品、真实源码摘要/UTF-16坐标、handler边界和关联，但不是独立TypeScript AST重查或运行时证明。单入口操作可执行调查，多入口按12入口/960观察分片；未决NODE_AUTHZ债务强制OPEN。
- worker预算：AST工作2000000、源码坐标累计前缀64MiB、资源4096/操作10000/路由5000/债务500、mount深度6/变体64/每route中间件来源128。消费者：64文件/累计8MiB/单文件2MiB、来源重查64MiB/缓存50000、绑定工作1000000/总观察10000；超限留债，不把截断当完成。
- 查询树每操作最多256节点、深度16、每容器64成员、参数源码64KiB，producer及单份消费累计20000节点。超限/数组空洞保留实际操作和显式UNRESOLVED查询，不交付前缀树；冻结恢复重新核查询和派生摘要，旧任务不静默升级。
- `npm test`包含原heartbeat/pipeline/source-boundary及新授权AST、HTTP token/实际排队/CLI与HTTP结果一致性测试；HTTP测试仅访问临时本地端口，不调用模型或业务服务。

## 组成

- `src/server.js` — HTTP worker（worker-v1 端点，默认 `:18089`）
- `src/cli.js` — CLI 模式（`bin/node-analyze`），编排侧本地探测回退用
- `src/pipeline.js` — 内置规则 11 条（SQL 注入 / 命令注入 / 代码执行 / SSRF / 路径穿越 / NoSQL 注入 / 开放重定向 / 反序列化 / 原型污染 / 模板注入 / PP gadget）
- `rules/node-pp-gadgets-v1.json` — 原型污染 gadget 目录
- `src/zip.js` — 纯 Node zip 读取（零第三方运行时依赖，`typescript` 仅构建期）

## 运行

```bash
npm install
node src/server.js            # HTTP :18089
node bin/node-analyze --project <dir> --output /tmp/node-facts.json   # CLI
npm test                      # 心跳客户端单测
```

Docker：

```bash
docker compose -f docker-compose.yml -f docker-compose.node-deep.yml up -d node-analysis-worker
```

默认 `NODE_ANALYSIS_WORKER_ENABLED=true`、HTTP overlay 关（`http-enabled=false` 时编排走 CLI）、`fallback-to-compat=false`（fail-closed，见 `contracts/feature-flags.md`）。

## 授权事实回归复现

在仓库根目录运行以下命令，输出目录必须不存在；生成器调用真实worker，固定ZIP成员名与时间戳，不覆盖既有证据：

```bash
python3 AICodeaudit/eval/generate-node-authorization-fixtures.py --output /tmp/authz-node-repro
mvn -f AICodeaudit/pom.xml -pl backend -am -Dtest=AuditNodeAuthorizationPlannerTest,AuditFlowExecutionDatabaseTest,NodeFactMapperTest,WorkerContractConformanceTest,FactsRouteEntryNormalizerTest -Dsurefire.failIfNoSpecifiedTests=false -Dauthz.node.fixtureDir=/tmp/authz-node-repro test
```

运行前安装本worker的依赖并使用项目后端要求的JDK8及UTF-8；Java worker契约回归另用其要求的JDK。`authz.node.fixtureDir`未设置时，Node真实制品测试会跳过，不能把默认Maven绿色当作这些场景已执行。14个场景与对象条件配对只核验事实、取码及未决守门；不是独立漏洞真值、真实框架集成或live检出评测。

## 引擎心跳

`ENGINE_HEARTBEAT_SERVER_URL` 为空时不启动心跳（一条日志）。compose 默认指向 `http://backend:8082`，token 与 backend `engine.registry.heartbeat-token` 相同（`ENGINE_HEARTBEAT_TOKEN`），engineCode 固定 `NODE_SAST`。`setInterval` 上报，SIGTERM 发末次心跳（`shuttingDown=true`）；心跳失败退避重试、不影响扫描。
