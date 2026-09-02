# 默认扫描引擎 SQL 注入检测能力

## 目标

默认扫描引擎通过独立 `SecurityIssueDetector` 扩展点接入 SQL 注入检测，避免继续把漏洞规则堆叠在 `SimpleAuditEngine` 的逐行判断逻辑中。

## 检测覆盖

`SqlInjectionDetector` 聚焦用户可控输入进入动态 SQL 的常见模式：

- Java Servlet / Spring MVC / JAX-RS：`request.getParameter`、控制器绑定参数、`@RequestParam`、`@PathVariable`、`@RequestBody`、`@QueryParam` 等来源。
- JavaScript / TypeScript：`req.query`、`req.body`、`req.params`、`ctx.query` 等来源。
- Python / PHP 常见来源：`input()`、Flask/Django Request、`request.args`、`$_GET`、`$_POST` 等。
- SQL 动态构造：跨行字符串拼接、`.concat`、`MessageFormat.format`、JavaScript 模板字符串、Python f-string、格式化、`StringBuilder.append`、`join` 等。
- 数据库执行点：JDBC/JPA/Hibernate/JdbcTemplate/JdbcClient、R2DBC、Jdbi、jOOQ、Prisma Raw Unsafe、Python DB-API/SQLAlchemy 等明确数据库 API。

## 降低耦合方式

- `SecurityIssueDetector` 只依赖 `VulnerabilityDTO`，默认引擎只负责调度检测器。
- SQL 注入规则集中在 `SqlInjectionDetector`，后续新增 XSS、SSRF、命令执行等检测器时无需继续修改主扫描循环。
- 默认引擎构造函数注册内置检测器，保持现有 `AuditEngine` 接口不变。

## 污点追踪

`SqlInjectionDetector` 在单文件、方法作用域内完成 Source → 传播 → Sink：

1. **Source**：HTTP / Web 框架用户输入（`request.getParameter`、`@RequestParam`、`req.query` 等）。
2. **传播**：普通赋值、解构赋值、`+=`、`StringBuilder.append`、`toString()` 固定点迭代。
3. **Sink**：只有动态 SQL 进入 `executeQuery` / `createQuery` 等明确数据库执行 API 时才上报；单纯构造、记录或展示 SQL 文本不视为漏洞。多行调用会合并为逻辑语句后分析。
4. **结果字段**：写入 `methodName`（包围方法）与 `hit=true`（单文件污点已确认）。

扫描流水线在落库前：

- 通过 `ArtifactFindingCallGraphResolver` 补真实调用链；
- 对多跳调用链调用 `TaintTrackingCoordinator` 做跨方法污点校验，并覆盖 `hit`。

## 误报控制

检测器只分析方法内同作用域的污点，避免同名局部变量跨方法串扰。污点和动态 SQL 状态按语句顺序更新，变量被安全值覆盖后不会继续报警。普通业务对象上的 `query` / `update` / `run` 不再自动视为数据库执行点。

典型安全参数化模式不会报警，例如 `PreparedStatement`、JdbcTemplate 占位符、命名参数、MyBatis `#{}`、Python DB-API 参数绑定、Sequelize `replacements/bind` 等。数值类型收窄、固定字面量二选一的白名单映射和无污点源的常量拼接也不会报警。

`INTERNAL` / `INTERNAL_FAST` 调用图主链中，SQL 规则候选只有在污点追踪结果为 `hit=true` 时落库。JDBC、Spring JDBC/R2DBC、JPA/Hibernate、Jdbi 和 jOOQ Raw SQL API 只认可第 0 个 SQL 文本参数，安全绑定值的污点不会提升为 SQL 注入。污点结论同时按规则 ID 隔离，避免其他规则的命中污染 SQL 规则结果。

## 验证

新增 `SqlInjectionDetectorTest` 覆盖：

- Java 请求参数拼接进 SQL 后被执行，并解析包围方法名。
- `StringBuilder.append` 污点传播后进入执行 API。
- 无用户输入的 SQL 拼接不报警。
- JavaScript 模板字符串拼接请求参数后被执行。
- 参数化查询不报警。
- Java / Python 跨行 SQL 构造与执行。
- Spring 隐式控制器绑定参数、JavaScript 解构、Python f-string。
- 方法作用域隔离、注释忽略、普通业务 `update` 调用等误报回归。
- 未执行的动态 SQL、污点/动态 SQL 被覆盖、固定字面量白名单、非 SQL 参数污点和跨规则结论串扰。
- JDBC `addBatch` / `executeLargeUpdate` / `prepareCall`、Hibernate/Jdbi/jOOQ、Spring JdbcClient 和 Prisma Raw Unsafe API。
- `.concat`、`MessageFormat.format` 动态构造，以及 Prisma tagged-template 安全反例。
