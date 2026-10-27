# struts2-lab（Struts2 靶场）

Struts2 传统工程：`struts.xml` 声明动作（约定式 execute 与显式 method）+ ActionSupport 约定动作。依赖仅声明（struts2-core 2.3.37），SCA 会照常识别组件版本。

## 结构

| 文件 | 形态 | 期望 |
|---|---|---|
| `resources/struts.xml` | 3 个 action（/lab/ping、/lab/orders method=run、/lab/echo） | 全局上下文 `frameworkConfigEntries` 含 struts2 路由 |
| `action/PingAction.java` | ActionSupport + setter 绑定 → execute exec | **COMMAND_INJECTION 命中**（dvja 形态） |
| `action/OrderAction.java` | struts.xml method="run"，ActionContext 取参拼接 SQL | **SQL_INJECTION 命中** |
| `action/EchoAction.java` | 白名单映射 | 反例：不报 |

## 使用

打源码 zip 上传扫描（语言 JAVA 源码，默认 INTERNAL 引擎），核对 `expected-findings.md`。
