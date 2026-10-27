# jaxrs-jersey 期望发现清单

扫描引擎：INTERNAL（默认）。

| # | 文件 | 类型 | 严重度 | 说明 |
|---|---|---|---|---|
| 1 | `src/main/java/com/lab/jaxrs/resource/ToolResource.java` | COMMAND_INJECTION | high | @QueryParam host 拼接 Runtime.exec |
| 2 | `src/main/java/com/lab/jaxrs/resource/UserResource.java` | SQL_INJECTION | critical/high | @FormParam keyword 拼接 Statement.executeQuery |

不期望发现（反例）：
- `OrderResource`（PreparedStatement 占位符）

组件（SCA 口径）：
- jersey-container-servlet 2.41 声明依赖
