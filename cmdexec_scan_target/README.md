# cmdexec_scan_target（命令执行漏洞测试靶标）

用于平台扫描链路测试的最小化 Spring Boot 靶标项目。**整个项目只有一个接口、一个漏洞：**
`GET /api/tools/ping?host=...` 的 `host` 参数被拼接进 shell 命令执行（命令注入，CWE-78）。

除命令注入外，项目不含其他已知弱点：接口有鉴权层（两版相同），修复版无参数注入面。

## 目录结构

```
cmdexec_scan_target/
├── README.md
├── vuln/    # 漏洞版本：应检出 1 条命令执行
├── fixed/   # 修复版本：同一接口，已修复，应检出 0 条
├── ops-toolkit.vuln.zip    # 可直接上传的漏洞版压缩包（当前版 r2）
├── ops-toolkit.fixed.zip   # 可直接上传的修复版压缩包（当前版 r2）
└── archive/                # 初版 r1 压缩包（见文末「修订记录」）
```

两个版本是同一工程，**仅 `src/main/java/com/example/opstoolkit/web/ToolsController.java` 一个文件存在差异**，
路由、方法名、响应结构、鉴权配置完全一致，适合测试发现项 diff / 修复闭环 / 增量扫描。

| 压缩包 | sha256 |
| --- | --- |
| `ops-toolkit.vuln.zip`（r2） | `5d6e99f0…182c4104` |
| `ops-toolkit.fixed.zip`（r2） | `cd169d13…1af259279` |

## 鉴权层（两版相同）

`pom.xml` 引入 `spring-boot-starter-security`，`config/SecurityConfig.java` 声明
`anyRequest().authenticated()` + HTTP Basic；账号沿用 Spring Boot 默认用户 `user`，
密码为启动时生成并打印在启动日志里的随机值（`Using generated security password: …`），项目内不保存任何口令。

作用：让入口巡检的「鉴权控制存在于哪一层」有明确证据，避免靶标因缺鉴权而产出与测试目标无关的发现。

## 漏洞版本（vuln）

位置：`src/main/java/com/example/opstoolkit/web/ToolsController.java:24-25`

```java
Process process = Runtime.getRuntime()
        .exec(new String[]{"sh", "-c", "ping -c 2 " + host});
```

根因：`@RequestParam("host")` 绑定的用户输入未经校验，直接字符串拼接后交给 `sh -c` 执行，
分号、反引号、`$(...)` 等 shell 元字符均可注入额外命令。

PoC（启动服务后，`<password>` 取启动日志）：

```bash
# 未认证：401
curl --noproxy '*' -i 'http://127.0.0.1:8080/api/tools/ping?host=127.0.0.1'

# 认证后命令注入：响应 output 末尾出现 id 命令的执行结果（uid=…）
curl --noproxy '*' -u 'user:<password>' 'http://127.0.0.1:8080/api/tools/ping?host=127.0.0.1;id'
```

## 修复版本（fixed）

同一文件、同一方法，两层修复：

1. **输入白名单**（`ToolsController.java:24` 定义，`:38` 以 `matches()` 全串校验，不通过直接返回）：
   `^(?!-)[A-Za-z0-9.:-]{1,253}$` 仅放行主机名/IPv4/IPv6 合法字符并限制长度，排除 shell 元字符；
   **禁止前导连字符**，避免 `host` 被 `ping` 自身解析为命令行选项（参数注入）。
2. **ProcessBuilder 参数数组**（`ToolsController.java:43`）：`new ProcessBuilder("ping", "-c", "2", host)`
   不经过 shell 解释，`host` 只能作为 `ping` 的单个参数存在，即使绕过校验也无法注入命令。

## 预期扫描结果

| 版本 | 预期 |
| --- | --- |
| vuln | 恰好 1 条命令执行类发现，定位到 `ToolsController.java` 的 `ping` 方法（SAST 命中 + LLM 确认） |
| fixed | 0 条确认漏洞（SAST 会对 `ProcessBuilder` 给出候选，预期 LLM 判「不是漏洞」） |

r2 已在本地完成构建与运行时验证（JDK 21，`--release 17`）：

- vuln：未认证 401；认证后 `host=127.0.0.1;id` → 注入的 `id` 被执行。
- fixed：未认证 401；`-f`、`--help`、`;id`、`` `id` ``、`$(id)`、`|id`、换行 均 → `{"error":"invalid host"}`；合法主机名正常返回 ping 结果。

**r2 尚未在平台上跑过**。上表是预期，不是平台实测结果——巡检由 LLM 执行，结论需上传后确认。

## 本地运行

```bash
cd vuln   # 或 fixed
JAVA_HOME=<JDK 17+> mvn spring-boot:run
```

本机两个注意点：① 宿主机 `18082` 是平台后端容器映射的端口，本地起靶标请避开（可用 `--server.port=19082`）；
② shell 里设了 `HTTP_PROXY=127.0.0.1:7890` 且无 `NO_PROXY`，curl 访问本机端口须加 `--noproxy '*'`。

## 修订记录

**r1 → r2（2026-11-27）**。r1（`archive/`，对应平台项目 239=vuln、240=fixed）在修复版上被入口巡检报出 2 条确认漏洞：

- `AUTH_BYPASS`：接口无任何鉴权层（全库无 Security 配置/过滤器/拦截器）；
- `INFORMATION_LEAK`：白名单放行前导 `-`，`host` 可作为 ping 选项注入。

两条都是 r1 靶标的真实属性，与命令注入修复无关，但使「修复版应 0 条」的预期不成立。r2 的改动：
两版同加 `SecurityConfig` + `spring-boot-starter-security`；修复版白名单改为禁止前导连字符。
命令注入的漏洞代码与修复代码本身未变。
