# LOCALF07A693-25 漏洞靶场扫描复盘

## 1. GitHub Java 靶场清单

| 仓库 | 用途 | 本次状态 |
|---|---|---|
| [OWASP WebGoat](https://github.com/WebGoat/WebGoat) | OWASP 官方 Java/Spring 漏洞训练靶场 | 已浅克隆抽样扫描，HEAD `f824ac235e3852aa0967b8a52240397cec6dc929` |
| [OWASP BenchmarkJava](https://github.com/OWASP-Benchmark/BenchmarkJava) | SAST 工具 Java 基准语料 | 远端验证通过，HEAD `c70739b4080090407438fe0cfc982e4b0330313f`；浅克隆时网络中断，保留为后续全量基准 |
| [JoyChou93/java-sec-code](https://github.com/JoyChou93/java-sec-code) | Java 漏洞示例与安全编码对照 | 已浅克隆抽样扫描，HEAD `4711f4e186258c6e0dd5c3863e7c9592e7e9026a` |
| [appsecco/dvja](https://github.com/appsecco/dvja) | Damn Vulnerable Java Application | 已浅克隆抽样扫描，HEAD `597ece1ab79ffffea7289d49b0c443bb2ebcbd16` |
| [sasanlabs/VulnerableApp](https://github.com/sasanlabs/VulnerableApp) | 多漏洞 Web 靶场，覆盖 Java Web 场景 | 已浅克隆抽样扫描，HEAD `4c62acdd640988fa27f9eb44e4662ef0d7db2b9f` |
| [Contrast vulnerable Spring Boot application](https://github.com/Contrast-Security-OSS/vulnerable-spring-boot-application) | Spring Boot 漏洞演示项目 | 已浅克隆抽样扫描，HEAD `c36de809fa3cac37a4f54b73811fd06094b5300a` |

## 2. 本地基线扫描

运行命令：

```bash
JAVA_HOME=/Library/Java/JavaVirtualMachines/jdk-1.8.jdk/Contents/Home \
  ./mvnw -DforkCount=0 -Dtest=JavaDangerousApiDetectorTest,DefaultEngineQualityBaselineReportTest test
```

修复前 `/tmp/default-engine-quality-report-LOCALF07A693-25.json` 结果：

| 规则 | TP | FP | FN | TN | 未覆盖 | 结论 |
|---|---:|---:|---:|---:|---:|---|
| SQL_INJECTION | 5 | 0 | 0 | 2 | 0 | 已可用 |
| COMMAND_INJECTION | 0 | 0 | 2 | 1 | 3 | Java 源码检测未接入 |
| PATH_TRAVERSAL | 0 | 0 | 1 | 1 | 1 | Java 源码检测未接入 |
| ARBITRARY_FILE_WRITE | 0 | 0 | 1 | 1 | 1 | Java 源码检测未接入 |
| UNSAFE_DESERIALIZATION | 0 | 0 | 1 | 1 | 1 | Java 源码检测未接入 |

继续阶段后 `/tmp/default-engine-quality-report-LOCALF07A693-25-continued.json` 结果：

| 规则 | TP | FP | FN | TN | 未覆盖 | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| SQL_INJECTION | 5 | 0 | 0 | 2 | 0 | 1.0 | 1.0 |
| COMMAND_INJECTION | 5 | 0 | 0 | 1 | 0 | 1.0 | 1.0 |
| PATH_TRAVERSAL | 2 | 0 | 0 | 1 | 0 | 1.0 | 1.0 |
| ARBITRARY_FILE_WRITE | 2 | 0 | 0 | 1 | 0 | 1.0 | 1.0 |
| UNSAFE_DESERIALIZATION | 2 | 0 | 0 | 1 | 0 | 1.0 | 1.0 |

`passed=true`，22 个 v1 fixture 全部进入分析，`uncovered=[]`、`regressions=[]`。

## 3. 外部靶场抽样扫描

扫描方式：使用本次接入默认引擎的 `JavaDangerousApiDetector` 对浅克隆仓库内 `.java` 文件做离线抽样。

| 仓库 | Java 文件数 | 命中结果 |
|---|---:|---|
| java-sec-code | 80 | `COMMAND_INJECTION=1`，样例 `src/main/java/org/joychou/controller/CommandInject.java:45` |
| dvja | 21 | 0 |
| VulnerableApp | 161 | 0 |
| vulnerable-spring-boot-application | 7 | 0 |
| WebGoat | 405 | 0 |

追加对账阶段复核靶场公开/内置说明和危险 sink 后，发现上述 0 命中里存在 3 类可确认不一致：

| 靶场 | 真实漏洞证据 | 修复前扫描结果 | 根因 | 修复后结果 |
|---|---|---:|---|---|
| dvja | `docs/solution/a1-injection.md` 指向 `PingAction.java`，`address` 经 Struts setter/getter 进入 `runtime.exec(command)` | 0 | 未把 Struts/Action JavaBean setter 参数建模为外部输入，且 `this.field = param` 同名赋值会先清理污点 | `COMMAND_INJECTION=1`，`PingAction.java:46` |
| VulnerableApp | `CommandInjection` 的 `@RequestParam ipAddress` 经 helper 进入 `new ProcessBuilder(...)`；`PreflightController` 的 `@PathVariable fileName` 进入 `new FileInputStream(...)` | 0 | 未把 Spring MVC 注解参数建模为 source；多行方法签名和全限定文件 API sink 未覆盖 | `COMMAND_INJECTION=2`，`PATH_TRAVERSAL=1` |
| WebGoat | `InsecureDeserializationTask` 的 `@RequestParam token` 解码后进入 `ObjectInputStream.readObject()` | 0 | 跨行 `ObjectInputStream ois = new ObjectInputStream(...)` 未把 `ois` 标记为反序列化 sink 对象 | `UNSAFE_DESERIALIZATION=1`，`InsecureDeserializationTask.java:45` |

修复后再次扫描 5 个本地靶场的结果：

| 仓库 | Java 文件数 | 修复后命中结果 |
|---|---:|---|
| java-sec-code | 80 | `COMMAND_INJECTION=1`；`ARBITRARY_FILE_WRITE=3` |
| dvja | 21 | `COMMAND_INJECTION=1` |
| VulnerableApp | 161 | `COMMAND_INJECTION=2`；`PATH_TRAVERSAL=1` |
| vulnerable-spring-boot-application | 7 | 0 |
| WebGoat | 405 | `UNSAFE_DESERIALIZATION=1` |

外部靶场仍未大量命中，原因不是本次源码基线里的那条链路断开，而是入口/框架模型仍不足：

- 新 detector 只覆盖显式 `HttpServletRequest` source、局部变量/集合传播和危险 API sink。
- 追加阶段已补齐 Spring 注解参数、多行方法签名、Struts setter 字段传播、JavaBean getter、全限定文件 API sink 和跨行 `ObjectInputStream` 构造。
- 尚未覆盖的真实靶场问题主要集中在 SQL/ORM/模板、XML/XXE、服务层跨文件对象语义、教学框架自定义注解和更复杂的框架模型，仍依赖后续 JavaDeep/调用图/框架模型增强。
- WebGoat、VulnerableApp 等靶场的漏洞大量体现为教学代码、框架入口或特定 lesson 流程，单文件轻量 detector 不会把未证明的数据流直接报成高置信漏洞。

## 4. 本次修复

- 新增 `JavaDangerousApiDetector`，接入默认附加检测器链路。
- 覆盖 Java 源码中显式 request source 到以下 sink 的轻量污点传播：
  - `Runtime.exec` / `ProcessBuilder`
  - `Files.readAllBytes` 等文件读取
  - `Files.write` 等文件写入
  - `ObjectInputStream.readObject`
- 继续阶段补齐方法摘要式传播，覆盖跨方法参数、重载、多态接口调用、字段传播、异常分支和链式反序列化。
- 追加对账阶段补齐 Spring MVC 注解参数、Struts/Action setter 入口、字段 getter 读取、全限定文件 API sink，以及跨行 `ObjectInputStream` 反序列化对象识别。
- 为 `COMMAND_INJECTION`、`PATH_TRAVERSAL`、`ARBITRARY_FILE_WRITE`、`UNSAFE_DESERIALIZATION` 添加默认类型声明。
- 新增/更新单元测试覆盖 14 个历史漏报/未覆盖正例能力和关键负例。

## 5. 剩余断链

v1 基线内已无剩余断链。本次追加对账已消除 3 类可确认的靶场扫描不一致：Spring MVC 注解参数、Struts setter 字段传播、跨行 ObjectInputStream 反序列化。外部靶场抽样仍显示模板/XML、SQL/ORM、服务层跨文件流、真实字节码/嵌套制品和复杂对象语义需要后续 JavaDeep/调用图/框架模型增强，不能仅靠轻量 detector 覆盖。

## 6. 增补：多框架靶场与系统性兼容（TODO-175~180，2026-10-26）

上节"剩余断链"中的 Struts/XML 方向已部分收口，并把当时依赖外部 /tmp 浅克隆的靶场
固化为入库语料：

- **入口识别层泛化**：JAX-RS（@Path/动词/参数绑定注解 + 资源方法请求体隐式绑定）、
  Servlet 3.0 注解（@WebServlet/@WebFilter）、Struts2（动作类约定 + setter 参数
  绑定 + ActionContext 取参 + struts.xml 显式 method）、JAX-WS（@WebService）。
  dvja 形态（setter→字段→getter→execute→sink）进入收集器与 JAVA_DEEP worker
  两条路径；`JavaSpringAccessControlDetector` 泛化为 `JavaWebAccessControlDetector`
  （规则 slug 不变），非 Spring 项目的越权/IDOR 不再整类跳过。
- **配置解析**：`WebXmlEntryParser` / `StrutsXmlEntryParser`（`scan/config/`），
  随 `ProjectGlobalContextService` 采集为 `frameworkConfigEntries`（含 URL 路由），
  供 AI 复核可达性；web.xml/struts.xml 进增量语义配置名单。
- **JSP**：`.jsp` 进扫描面（脚本级行检测，内建 request 污点）；不做 JSP→Servlet
  编译建模（边界，深检由 AI 审计承担）。
- **靶场语料入库**：`backend-scan-orch/src/test/resources/benchmark/java-frameworks/`
  （7 例正反例 + `JavaFrameworkCompatGateTest` CI 门禁）与 `eval/framework-labs/`
  三个端到端工程（spring-mvc-war / struts2-lab / jaxrs-jersey，各含
  expected-findings 清单）——此前 dvja 只能靠 /tmp 浅克隆复测的问题就此消除。
- **仍开放**：模板（Freemarker/Velocity 注入面）、XML 配置式老 Spring MVC 控制器、
  Netty/Solon/JFinal/Quarkus、JSP EL/自定义标签解析。
