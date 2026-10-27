# framework-labs：Java 多框架端到端靶场（TODO-179）

三个可直接打包上传扫描的最小工程，覆盖非 Spring Boot 的 Java Web 形态，
配套 `benchmark/java-frameworks` 单文件门禁（CI 回归口径，见
`backend-scan-orch/src/test/java/.../analysis/benchmark/JavaFrameworkCompatGateTest.java`）。

| 工程 | 框架形态 | 正例 | 反例 |
|---|---|---|---|
| `spring-mvc-war/` | 传统 WAR：web.xml 声明 Servlet/Filter/Listener + 注解 Controller + JSP | 命令注入、SQL 注入、JSP SQLi | 参数化查询、常量命令 |
| `struts2-lab/` | Struts2：struts.xml 动作（约定 execute 与显式 method）+ ActionSupport | dvja 形态命令注入、ActionContext SQLi | 白名单映射 |
| `jaxrs-jersey/` | JAX-RS：@Path 资源 + @QueryParam/@FormParam/@PathParam | 命令注入、SQL 注入 | PreparedStatement |

## 使用

各工程打源码 zip（或将 `src` + `pom.xml` + `WEB-INF` 目录压缩）上传平台，
项目语言选「JAVA 源码」，引擎用默认 INTERNAL；逐条核对各工程 `expected-findings.md`。

## 边界

- 依赖只在 pom 中声明，不提供真实 jar——工程**不可运行**，只需可解析（源码/配置/构建清单）；
- JSP 只做脚本级行检测，不做 JSP→Servlet 编译建模（见 docs 能力边界）。
