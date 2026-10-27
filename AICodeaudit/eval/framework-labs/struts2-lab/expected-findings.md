# struts2-lab 期望发现清单

扫描引擎：INTERNAL（默认）。

| # | 文件 | 类型 | 严重度 | 说明 |
|---|---|---|---|---|
| 1 | `src/main/java/com/lab/struts/action/PingAction.java` | COMMAND_INJECTION | high | params 拦截器 setter 注入 ip → getter 拼接 exec（dvja 形态） |
| 2 | `src/main/java/com/lab/struts/action/OrderAction.java` | SQL_INJECTION | critical/high | ActionContext 取 keyword 拼接 Statement.executeQuery |

不期望发现（反例）：
- `EchoAction`（白名单映射，无 sink）

组件（SCA 口径）：
- struts2-core 2.3.37 声明依赖（历史高危版本段，SCA 依赖清单应出现）

部署事实（非漏洞，供复核）：
- struts.xml 解析应产出 /lab/ping、/lab/orders(method=run)、/lab/echo 动作路由
