# spring-mvc-war 期望发现清单

扫描引擎：INTERNAL（默认）。

| # | 文件 | 类型 | 严重度 | 说明 |
|---|---|---|---|---|
| 1 | `src/main/java/com/lab/war/servlet/AdminServlet.java` | COMMAND_INJECTION | high | web.xml 声明入口 `/admin/exec`，请求参数直进 Runtime.exec |
| 2 | `src/main/java/com/lab/war/servlet/UserQueryServlet.java` | SQL_INJECTION | critical/high | `/user/query` 参数拼接 Statement.executeQuery |
| 3 | `src/main/webapp/order.jsp` | SQL_INJECTION | high | JSP 脚本段 keyword 拼接查询（脚本级行检测口径） |

不期望发现（反例）：
- `SafeQueryController`（PreparedStatement 占位符）
- `PingServlet`（常量命令）
- `AuthFilter` / `BootListener`（部署事实类，无 sink）

部署事实（非漏洞，供复核）：
- web.xml 解析应产出 servlet/filter/listener 路由（`/admin/exec`、`/user/query`、`/admin/*`）
