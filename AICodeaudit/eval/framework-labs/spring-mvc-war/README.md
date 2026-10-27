# spring-mvc-war（传统 WAR 靶场）

传统 Spring MVC WAR 工程：**无 Spring Boot**、入口由 `WEB-INF/web.xml` 声明式暴露（Servlet 3.0 之前的部署形态），含注解 Controller、Filter、Listener 与 JSP。

## 结构

| 文件 | 形态 | 期望 |
|---|---|---|
| `WEB-INF/web.xml` | 声明 2 servlet + 1 filter + 1 listener | 全局上下文采集 `frameworkConfigEntries`（路由 `/admin/exec` 等） |
| `servlet/AdminServlet.java` | doGet，`request.getParameter` → `Runtime.exec` | **COMMAND_INJECTION 命中** |
| `servlet/UserQueryServlet.java` | doGet，参数拼接 `Statement.executeQuery` | **SQL_INJECTION 命中** |
| `servlet/AuthFilter.java` | doFilter 校验 X-Admin-Token | 部署事实（AdminServlet 可达性参考），无漏洞 |
| `controller/SafeQueryController.java` | @RestController + PreparedStatement | 反例：不报 SQL 注入 |
| `safe/PingServlet.java` | 常量命令 | 反例：不报命令注入 |
| `webapp/order.jsp` | 脚本段拼接查询 | **SQL_INJECTION 命中**（JSP 脚本级口径） |

## 使用

打成源码 zip（或 `mvn package` 出 war）上传扫描；语言选择「JAVA 源码」，引擎走默认 INTERNAL。核对 `expected-findings.md`。
