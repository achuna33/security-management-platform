# 默认扫描引擎 SQL 注入检测能力

## 目标

默认扫描引擎通过独立 `SecurityIssueDetector` 扩展点接入 SQL 注入检测，避免继续把漏洞规则堆叠在 `SimpleAuditEngine` 的逐行判断逻辑中。

## 检测覆盖

`SqlInjectionDetector` 聚焦用户可控输入进入动态 SQL 的常见模式：

- Java Servlet / Spring MVC：`request.getParameter`、`@RequestParam`、`@PathVariable`、`@RequestBody` 等来源。
- JavaScript / TypeScript：`req.query`、`req.body`、`req.params`、`ctx.query` 等来源。
- Python / PHP 常见来源：`input()`、`flask.request`、`request.args`、`$_GET`、`$_POST` 等。
- SQL 动态构造：字符串拼接、模板字符串、格式化、`StringBuilder.append`、`join` 等。
- 数据库执行点：`executeQuery`、`executeUpdate`、`execute`、`query`、`update`、`createQuery`、`createNativeQuery`、`rawQuery`、`execSQL` 等。

## 降低耦合方式

- `SecurityIssueDetector` 只依赖 `VulnerabilityDTO`，默认引擎只负责调度检测器。
- SQL 注入规则集中在 `SqlInjectionDetector`，后续新增 XSS、SSRF、命令执行等检测器时无需继续修改主扫描循环。
- 默认引擎构造函数注册内置检测器，保持现有 `AuditEngine` 接口不变。

## 污点追踪

`SqlInjectionDetector` 在单文件内完成 Source → 传播 → Sink：

1. **Source**：HTTP / Web 框架用户输入（`request.getParameter`、`@RequestParam`、`req.query` 等）。
2. **传播**：赋值、`+=`、`StringBuilder.append`、`toString()` 固定点迭代。
3. **Sink**：动态 SQL 拼接或进入 `executeQuery` / `createQuery` 等执行 API。
4. **结果字段**：写入 `methodName`（包围方法）与 `hit=true`（单文件污点已确认）。

扫描流水线在落库前：

- 通过 `ArtifactFindingCallGraphResolver` 补真实调用链；
- 对多跳调用链调用 `TaintTrackingCoordinator` 做跨方法污点校验，并覆盖 `hit`。

## 误报控制

检测器会跳过典型安全参数化模式，例如 `PreparedStatement`、`setString`、`?` 占位符、命名参数、MyBatis `#{}`、Python DB-API 参数绑定、Sequelize `replacements/bind` 等。无污点源的常量拼接不报警。

## 验证

新增 `SqlInjectionDetectorTest` 覆盖：

- Java 请求参数拼接进 SQL 后被执行，并解析包围方法名。
- `StringBuilder.append` 污点传播后进入执行 API。
- 无用户输入的 SQL 拼接不报警。
- JavaScript 模板字符串拼接请求参数后被执行。
- 参数化查询不报警。
