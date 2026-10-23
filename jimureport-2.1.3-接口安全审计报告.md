# JimuReport 2.1.3 集成项目接口安全审计报告

**审计对象**：`/Users/ayahaoe/Downloads/github源码/jimureport-master/jimureport-example`  
**核心依赖**：`jimureport-spring-boot3-starter:2.1.3`、`jimubi-spring-boot3-starter:2.1.3.1`、`jimureport-nosql-starter:2.1.0`、`jimureport-echarts-starter:2.1.1`  
**审计时间**：2026-10-19  
**审计方法**：Maven 依赖树分析 + 本地 `~/.m2` jar 反编译（CFR 0.152）+ 关键 Controller/Interceptor/Service 代码走查 + NVD / OSV / GitHub Issue 交叉验证 + H2 1.4.197 本地驱动验证  
**审计结论**：**确认 14 项问题：🔴 严重 2 · 🟠 高危 7 · 🟡 中危 4 · ⚪ 低危/信息 1**。其中至少 5 个高危接口无需登录即可访问（`auto/export`、`query/report/folder/template`、`excelQueryByTemplate`、`download/image`、`img`），2 条 JDBC URL 注入链可导致远程代码执行，1 个硬编码签名密钥可绕过 `dataSourceSafe` 保护，样例工程的鉴权模型实际上把所有登录用户都当成管理员。**建议立即升级到 2.5.4 / JmReportBI 2.5.4.1，并在升级前先按第六节的网关封禁清单做临时缓解。**

---

## 一、风险总览

| ID | 级别 | 接口 | 漏洞类型 | 关键依据 | 状态 |
|---|---|---|---|---|---|
| F1 | 🔴 严重 (9.8) | `POST /jmreport/testConnection` | JDBC URL 注入 → H2/HSQLDB/SQLite 等驱动 RCE | [CVE-2025-66913](https://nvd.nist.gov/vuln/detail/CVE-2025-66913)、H2 1.4.197 在 pom 中 | 已确认 |
| F2 | 🔴 严重 (RCE) | `POST /drag/onlDragDataSource/testConnection` | JDBC URL 注入 → RCE | [CVE-2026-5848](https://nvd.nist.gov/vuln/detail/CVE-2026-5848)、Issue [#4587](https://github.com/jeecgboot/JimuReport/issues/4587) | 已确认 |
| F3 | 🟠 高危 (7.5) | `POST /jmreport/auto/export` | 未授权导出任意报表 | [CVE-2026-58375](https://nvd.nist.gov/vuln/detail/CVE-2026-58375)、Issue [#4694](https://github.com/jeecgboot/JimuReport/issues/4694) | 已确认 |
| F4 | 🟠 高危 (7.5) | `GET /jmreport/query/report/folder/template`、`/jmreport/excelQueryByTemplate` | 未授权报表枚举 + 分享 Token 泄露 | [CVE-2026-75479](https://nvd.nist.gov/vuln/detail/CVE-2026-75479)、Issue [#4695](https://github.com/jeecgboot/JimuReport/issues/4695) | 已确认 |
| F5 | 🟠 高危 (7.2) | `GET /jmreport/download/image` | 未授权 SSRF + 任意图片文件写入 | 代码走查、CVE-2023-6307 残余风险 | 已确认 |
| F6 | 🟠 高危 (8.1) | `/jmreport/loadTableData`、`/jmreport/queryFieldBySql`、`/jmreport/qurestSql` | SQL 注入 / 任意 SQL 查询平台库 | `SqlInjectionUtil` 黑名单、dev 配置 | 已确认 |
| F7 | 🟠 高危 (7.5) | 签名保护接口（`queryFieldBySql` 等 6 个） | 硬编码签名密钥，`X-Sign` 可伪造 | `JimuReportSignatureInterceptor` | 已确认 |
| F8 | 🟠 高危 (8.8) | 全部 `/jmreport/**`、`/drag/**` | 鉴权/授权模型失效，所有登录用户获得 admin 角色与全部权限 | 样例 `JimuReportTokenServiceImpl`、库默认实现 | 已确认 |
| F9 | 🟠 高危 (8.1) | 登录与部署配置 | 默认口令、默认 dev 配置、凭据泄露 | `application*.yml`、`Dockerfile`、`LoginController` | 已确认 |
| F10 | 🟡 中危 (7.5) | `POST /jmreport/executeSelectApi` | SSRF + Aviator 表达式风险 | [CVE-2026-36418](https://nvd.nist.gov/vuln/detail/CVE-2026-36418)、代码走查 | 部分确认 |
| F11 | 🟡 中危 (6.5) | `POST /jmreport/queryFieldByBean` | 任意类/Spring Bean 实例化 | `Class.forName().newInstance()`、`getBean()` | 已确认 |
| F12 | 🟡 中危 (6.5) | `/jmreport/getQueryInfo`、`/jmreport/show`、`/jmreport/qurestSql` | IDOR：任意登录用户按 ID 读取任意报表定义/数据 | 无报表级 ACL、`saasMode` 为空 | 已确认 |
| F13 | 🟡 中危 (5.3) | `POST /jmreport/upload`、`GET /jmreport/img/**` | 上传黑名单绕过 / 未授权文件读取 | 黑名单缺少 `jspx`/`ftl`/`phtml` 等 | 已确认 |
| F14 | ⚪ 低危/信息 | `/jmreport/test/*`、`/jmreport/form/getDictList`、`/jmreport/link/queryByIds`、ECharts 原生库 | 未授权演示数据、供应链风险 | 代码与 jar 清单 | 已确认 |

> 说明：严重度按“可利用性 × 影响”综合评估；带 CVE 的条目参考 NVD CVSS，未带 CVE 的条目为代码审计评级。

### 1.1 高危接口鉴权速查（基于 2.1.3 注解实测）

| 接口 | 方法 | 是否需要登录 | 角色/权限 | 关联发现 |
|---|---|---|---|---|
| `/jmreport/testConnection` | POST | 是（prod 另需签名） | 无 | F1 |
| `/drag/onlDragDataSource/testConnection` | POST | 是 | `drag:datasource:testConnection`（样例全员拥有） | F2 |
| `/jmreport/auto/export` | POST | **否**（`@JimuNoLoginRequired`） | `@RequiresRoles` 被跳过 | F3 |
| `/jmreport/query/report/folder/template` | GET | **否** | 无 | F4 |
| `/jmreport/excelQueryByTemplate` | GET | **否** | 无 | F4 |
| `/jmreport/download/image` | GET | **否**（prod 签名可伪造） | 无 | F5 |
| `/jmreport/loadTableData` | POST | 是 | admin / lowdeveloper / dbadeveloper（样例全员拥有） | F6 |
| `/jmreport/queryFieldBySql` | POST | 是 | 无 | F6、F7 |
| `/jmreport/qurestSql` | POST | 是 | 无 | F6、F12 |
| `/jmreport/getQueryInfo` | POST/GET | 是 | 无 | F12 |
| `/jmreport/executeSelectApi` | POST | 是 | 无 | F10 |
| `/jmreport/queryFieldByBean` | POST | 是 | 无 | F11 |
| `/jmreport/upload` | POST | 是 | 无 | F13 |
| `/jmreport/img/**` | GET | **否** | 无 | F13 |
| `/jmreport/show` | POST | 是或分享 Token | 无 | F12 |
| `/jmreport/save` | POST | 是 | 无 | 设计器风险 |
| `/jmreport/print` | ANY | 是 | 无 | 设计器风险 |
| `/jmreport/test/*` | GET | **否** | 无 | F14 |
| `/jmreport/form/getDictList` | GET | **否** | 无 | F14 |
| `/jmreport/link/queryByIds` | GET | **否** | 无 | F14 |

**关键结论**：`/jmreport/*` 下真正带 `@RequiresRoles` 的只有 `loadTableData`、`generateTestData`、分类管理、地图管理等少数接口；`save`、`show`、`export*`、`print`、`queryFieldBySql`、`qurestSql`、`getQueryInfo`、`upload` 等均**只校验登录**，没有报表级/租户级授权。

---

## 二、致命/高危发现详情

### F1 🔴 `/jmreport/testConnection` JDBC URL 注入导致 RCE（CVE-2025-66913）

**接口**：`POST /jmreport/testConnection`  
**请求体**：`JmreportDynamicDataSourceVo`（`dbType`、`dbDriver`、`dbUrl`、`dbUsername`、`dbPassword`）

**代码路径**（`jimureport-spring-boot3-starter-2.1.3.jar` 反编译）：

- `org.jeecg.modules.jmreport.desreport.a.a#testConnection`
- 关键逻辑：

```java
Class.forName(dbSource.getDbDriver());
DriverManager.setLoginTimeout(60);
String dbUrl = org.jeecg.modules.jmreport.dyndb.util.b.h(dbSource.getDbUrl());
conn = DriverManager.getConnection(dbUrl, dbSource.getDbUsername(), dbSource.getDbPassword());
```

`dyndb.util.b.h()` 只做了一件事：如果 URL 里包含 `mysql`，把 `allowLoadLocalInfile=true` 替换成 `false`。**对 H2 / HSQLDB / SQLite / PostgreSQL / DB2 的 JDBC URL 参数没有任何过滤**。

**利用条件**：

1. 能访问 `/jmreport/testConnection`；
2. 能通过登录校验（样例默认 `admin/123456`，见 F9）；
3. 应用 classpath 中存在可利用的 JDBC 驱动。本项目的 `pom.xml` 明确引入了：
   - `com.h2database:h2:1.4.197`
   - `org.hsqldb:hsqldb:2.2.8`
   - `org.xerial:sqlite-jdbc:3.34.0`
   - `org.postgresql:postgresql:42.2.6`
   - `mysql:mysql-connector-java:8.0.27`
   - `com.ibm.db2:jcc:11.5.0.0`
   - 以及 Oracle、SQL Server、达梦、人大金仓等驱动

**影响**：远程代码执行（RCE）、内网 SSRF/端口扫描、数据库凭据窃取。H2 的 `INIT=RUNSCRIPT FROM ...`、`CREATE ALIAS`/`TRIGGER` 可在 `DriverManager.getConnection()` 阶段执行 Java 代码；HSQLDB 2.2.8、SQLite 3.34.0 也存在同类 JDBC URL RCE。NVD 对本条评分为 **9.8 Critical**。

**本地验证**：使用项目同版本 `h2-1.4.197.jar`，在 `DriverManager.getConnection("jdbc:h2:mem:exploit;INIT=RUNSCRIPT FROM '<本地 sql>'")` 时成功执行了 `touch` 命令，确认“连接阶段执行代码”成立（未对运行中的示例服务发起真实攻击）。

**修复**：

- 升级到 `jimureport-spring-boot3-starter:2.5.4`（该 CVE 影响至 2.1.3）；
- 移除不需要的 JDBC 驱动（尤其 H2、HSQLDB、SQLite、DB2），只保留业务实际使用的驱动；
- 对 `dbUrl` 做驱动白名单 + 参数白名单，禁止 `INIT`、`RUNSCRIPT`、`CREATE ALIAS`、`TRIGGER`、`socketFactory`、`socketFactoryArg`、`autoDeserialize`、`queryInterceptors`、`clientRerouteServerListJNDIName` 等关键字；
- 把连接测试放到隔离进程/容器中执行，限制其网络与文件系统权限。

---

### F2 🔴 `/drag/onlDragDataSource/testConnection` JDBC URL 注入导致 RCE（CVE-2026-5848）

**接口**：`POST /drag/onlDragDataSource/testConnection`  
**权限注解**：`@RequiresPermissions("drag:datasource:testConnection")`

**代码路径**（`jimubi-spring-boot3-starter-2.1.3.1.jar` 反编译）：

- `org.jeecg.modules.drag.b.h#testConnection`
- 关键逻辑：

```java
Result result = org.jeecg.modules.drag.util.h.g(dbSource.getDbUrl());
if (!result.isSuccess()) return result;
Class.forName(dbSource.getDbDriver());
String dbUrl = org.jeecg.modules.drag.util.a.a.g(dbSource.getDbUrl());
conn = DriverManager.getConnection(dbUrl, dbSource.getDbUsername(), dbSource.getDbPassword());
```

`drag.util.h.g()` 的黑名单只覆盖 `factory|plugin|handler|interceptor|deserialize|infile` 以及一组参数名，**没有覆盖 H2 的 `INIT`**。Issue [#4587](https://github.com/jeecgboot/JimuReport/issues/4587) 明确说明“前一次修复只处理了 DB2 注入，H2 JDBC 注入仍未修复”，影响版本 ≤ 2.3.0；本项目 2.1.3.1 在受影响区间内。

**权限绕过**：样例 `JimuReportTokenServiceImpl#getPermissions()` 对**所有登录用户**返回：

```java
return new String[]{
  "drag:datasource:testConnection",
  "onl:drag:clear:recovery",
  "drag:analysis:sql",
  "drag:design:getTotalData",
  "onl:drag:page:delete"
};
```

因此 `@RequiresPermissions` 对任意登录用户都放行（见 F8）。

**修复**：升级到 2.5.4 / JmReportBI 2.5.4.1；把该权限只授予管理员；在网关层禁止非管理员访问该路径；移除 H2/HSQLDB/SQLite 驱动或加驱动白名单。

---

### F3 🟠 `/jmreport/auto/export` 未授权导出任意报表（CVE-2026-58375）

**接口**：`POST /jmreport/auto/export`

**代码证据**：

- `org.jeecg.modules.jmreport.automate.b.a`：

```java
@JimuNoLoginRequired
@RequestMapping(value = {"/export"}, method = {RequestMethod.POST})
@RequiresRoles(value = {"admin", "lowdeveloper"}, logical = Logical.OR)
public Result<?> a(@RequestBody JimuReportAutoExportVO vo) {
    ...
    return this.jimuReportAutoService.autoExport(vo);
}
```

- `JimuReportTokenInterceptor#preHandle`：

```java
JimuNoLoginRequired anno = method.getAnnotation(JimuNoLoginRequired.class);
if (OkConvertUtils.isNotEmpty(anno)) {
    return true;   // 直接跳过登录、角色、权限全部校验
}
```

`@JimuNoLoginRequired` 的优先级高于 `@RequiresRoles`，因此**未登录攻击者可以导出任意报表**。Issue [#4694](https://github.com/jeecgboot/JimuReport/issues/4694) 给出的请求体（已在其 2.3.4 环境实测）：

```http
POST /jmreport/auto/export HTTP/1.1
Host: <target>:8085
Content-Type: application/json

{"reportParams":[{"id":"<reportId>","exportType":"excel"}]}
```

响应为 ZIP 压缩包，内含报表渲染结果和查询数据。

**影响**：任意报表数据泄露（业务数据、PII、数据源查询结果），且可枚举 Snowflake 报表 ID 批量导出。

**修复**：升级到 > 2.5.0（建议 2.5.4）；在网关层直接封禁 `POST /jmreport/auto/export`，除非确有自动化导出需求并为该接口单独配置 API Key/HMAC。

---

### F4 🟠 未授权报表枚举与分享 Token 泄露（CVE-2026-75479）

**接口**：

- `GET /jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100`
- `GET /jmreport/excelQueryByTemplate?name=`

两者均标注 `@JimuNoLoginRequired`。`JimuReportDao_pageList.sql` 返回：

```sql
SELECT jr.ID, jr.NAME, jr.CODE, jr.TYPE, jr.template, jr.thumb,
       jrs.preview_url AS shareViewUrl
FROM jimu_report jr
LEFT JOIN jimu_report_share jrs ON jrs.report_id = jr.id
...
```

当报表启用了“分享需 Token”时，`shareViewUrl` 形如：

```
/jmreport/shareView/<reportId>?shareToken=<32位hex>
```

攻击者拿到该 Token 后，可请求 `/jmreport/show` 等分享接口，返回完整 `jsonStr`（报表定义、SQL、数据源、查询数据）。Issue [#4695](https://github.com/jeecgboot/JimuReport/issues/4695) 提供了完整利用链。

**影响**：未授权枚举全部报表；泄露分享 Token；进一步读取报表 SQL 与实时查询数据，并为 F6 的 SQL 注入提供数据源/表结构信息。

**修复**：升级；网关封禁这两个路径；轮换所有已泄露的 `jimu_report_share.share_token`；如无分享需求，直接关闭分享功能。

---

### F5 🟠 `/jmreport/download/image` 未授权 SSRF + 图片写入

**接口**：`GET /jmreport/download/image?imageUrl=<url>`

**代码证据**：

- `org.jeecg.modules.jmreport.desreport.a.a#f` 标注 `@JimuNoLoginRequired`；
- 调用 `org.jeecg.modules.jmreport.desreport.util.i#c(imageUrl)` 做“安全校验”，再调用 `i#a(imageUrl, imageFile)` 发起请求并写文件；
- `i.c()` 的逻辑：

```java
if (firewall == null || "dev".equals(firewall.getLowCodeMode())) {
    return;   // dev 模式完全跳过校验
}
boolean isPrivate = addressArr[0] == 127 || addressArr[0] == 10
    || addressArr[0] == -84 && addressArr[1] >= 16 && addressArr[1] <= 31
    || addressArr[0] == -64 && addressArr[1] == -88;
```

缺陷：

1. **dev 模式直接跳过**；本项目 `application-dev.yml` 的 `lowCodeMode: dev`，且 `application.yml` 默认激活 dev（见 F9）；
2. 只判断 IPv4 的 `127/8`、`10/8`、`172.16/12`、`192.168/16`，**没有拦截 `169.254.169.254`（云元数据）、`0.0.0.0`、`100.64/10`、IPv6、IPv4-mapped IPv6**；
3. 只做 DNS 解析时校验，`RestTemplate` 默认跟随 302 跳转，可用公网域名 302 到内网绕过；
4. 存在 DNS rebinding 窗口。

**影响**：未授权 SSRF（可探测内网、访问云元数据、攻击内网 HTTP 服务）；下载内容若为合法图片会写入 `upload/designreport/images/`，并可通过未授权的 `/jmreport/img/**` 再读取。Windows 下 `fileName` 在 `imageUrl.replace("..","")` 之前计算，`..\` 可跨目录写图片/文档文件（受 ImageIO 校验限制），属于 CVE-2023-6307 的残余风险。

**修复**：升级；网关封禁该接口或对 `imageUrl` 做域名白名单；把 `lowCodeMode` 设为 `prod`；禁止访问链路本地/元数据地址；限制 302 跳转；把上传目录移出 Web 根目录。

---

### F6 🟠 SQL 注入 / 任意 SQL 查询平台库

**接口**：

| 接口 | 说明 | 角色校验 |
|---|---|---|
| `POST /jmreport/loadTableData` | 按 `sql` 查询并**回显数据** | `@RequiresRoles(admin/lowdeveloper/dbadeveloper)`，样例全部放行 |
| `POST /jmreport/queryFieldBySql` | 解析 SQL，返回字段列表（可盲注/报错注入） | 无 |
| `POST /jmreport/qurestSql` | 按数据集 ID 执行 SQL，回显数据 | 无 |
| `POST /jmreport/getQueryInfo` | 返回报表 `jsonStr`（含 SQL） | 无 |

**过滤器缺陷**（`org.jeecg.modules.jmreport.common.util.SqlInjectionUtil`）：

- 采用黑名单，而不是 AST 白名单/参数化；
- `basic` 模式只拦截 `exec|extractvalue|updatexml|insert|alter|delete|grant|update|drop|truncate|declare|--`；
- **未拦截** `union select`、`#` 注释、`benchmark()`、`pg_sleep()`、`load_file()`、`into outfile`、`information_schema`（basic 模式）、`mysql.user` 等；
- 虽然统一拦截 `--` 和 `/* */`，但 MySQL 的 `#` 注释仍可用；
- `application-dev.yml` 的 `sqlInjectionLevel: basic`，且 `dataSourceSafe: false`。

**利用条件**：

- dev 配置（默认）：`loadTableData` 传 `dbSource=""`，`sql` 直接落到平台数据源；
- prod 配置：`dataSourceSafe=true` 时要求非空 `dbKey`，但 F7 的签名伪造可绕过；且样例把所有角色授予所有用户。

**PoC（只读，验证用）**：

```json
POST /jmreport/loadTableData
{"dbSource":"","tableName":"","pageNo":1,"pageSize":10,
 "sql":"select * from jimu_report_data_source","paramArray":""}
```

在 dev 配置下，该请求会返回平台库 `jimu_report_data_source` 的全部数据源配置（含加密后的数据库口令），可用于进一步横向。

**修复**：升级；强制 `dataSourceSafe=true` + `sqlInjectionLevel=strict`；把 SQL 解析改为 JSqlParser AST 白名单（只允许单条 SELECT，禁止系统表/文件函数/联合查询）；参数化查询；把 `loadTableData/qurestSql/queryFieldBySql` 限制为 `dbadeveloper/admin`，并做报表级授权。

---

### F7 🟠 硬编码签名密钥，`dataSourceSafe` 可被绕过

**类**：`org.jeecg.modules.jmreport.common.interceptor.JimuReportSignatureInterceptor`

**代码证据**：

```java
public static final String DEFAULT_SECRET = "aa05f1c54d63749eda95f9fa6d49v442a";

String signValue = DigestUtils.md5DigestAsHex(
    (paramsJsonStr + DEFAULT_SECRET).getBytes()).toUpperCase();
if (!signValue.equals(headerSign)) { ... }
```

同时类里存在 `getSignatureSecret(JmReportBaseConfig)` 方法，但 **`preHandle()` 从未调用它**；也就是说，即使配置了 `jeecg.jmreport.signatureSecret` / `jeecg.signatureSecret`，实际仍使用硬编码的 `DEFAULT_SECRET`。

**受影响的签名保护接口**（仅在 `dataSourceSafe=true` 时校验）：

```
/jmreport/queryFieldBySql
/jmreport/loadTableData
/jmreport/dictCodeSearch
/jmreport/testConnection
/jmreport/executeSelectApi
/jmreport/download/image
```

**影响**：攻击者可从 jar 中提取 `DEFAULT_SECRET`，按 `MD5(JSON(sorted(params)) + secret)` 伪造 `X-Sign` 和 `X-TIMESTAMP`，从而在 prod 模式下绕过 `dataSourceSafe` 对 SQL/数据源/SSRF 的保护。签名还没有 nonce，5 分钟内可重放。

**修复**：升级到已修复版本；在网关层对上述路径强制管理员身份；如必须留在 2.1.3，给这些接口加自定义过滤器（不要依赖 jar 内签名）；不要把 `dataSourceSafe` 当作唯一防线。

---

### F8 🟠 鉴权/授权模型失效：所有登录用户 = 管理员

**代码证据**（样例工程 `src/main/java/com/jeecg/modules/jmreport/extend/JimuReportTokenServiceImpl.java`）：

```java
@Override
public String[] getRoles(String token) {
    // 积木内置三个角色 "admin","lowdeveloper","dbadeveloper"
    return new String[]{"admin","lowdeveloper","dbadeveloper"};
}

@Override
public String[] getPermissions(String token) {
    return new String[]{
      "drag:datasource:testConnection",
      "onl:drag:clear:recovery",
      "drag:analysis:sql",
      "drag:design:getTotalData",
      "onl:drag:page:delete"
    };
}
```

`verifyToken()` 只校验“是否登录”，不校验“是谁、属于哪个租户、能看哪些报表”。因此：

- 任意登录用户都能调用 `testConnection`、`loadTableData`、`drag/onlDragDataSource/testConnection` 等管理接口；
- 绝大多数 `/jmreport/*` 设计、保存、导出、查询接口**没有** `@RequiresRoles`/`@RequiresPermissions`，只依赖登录校验；
- 库的默认实现更危险：`JmReportTokenClient#verifyToken()` 在没有 `JmReportTokenServiceI` Bean 时直接返回 `true`；`JmReportTokenServiceI#getRoles()` 默认返回 `{"admin","lowdeveloper","dbadeveloper"}`，`getPermissions()` 默认返回上述全部权限。样例注释也写明：“如果不进行自定义，则所有请求不做权限控制”。

**影响**：纵向越权（普通用户 → 管理员）和横向越权（跨报表/跨租户）同时存在；F1/F2/F6/F10/F11 的“需登录”前置条件在样例中形同虚设。

**修复**：

- 在 `JimuReportTokenServiceI` 中按真实用户查询角色/权限/租户，禁止返回固定 admin；
- 对敏感接口增加 `@RequiresRoles`/`@RequiresPermissions`（或网关策略）；
- 强制实现 `JmReportTokenServiceI`，并在启动时检查 `isTokenServiceImplemented()`，未实现则拒绝启动/拒绝 `/jmreport/**`；
- 开启 `saasMode: created` 或 `tenant`，并做报表级 ACL。

---

### F9 🟠 默认口令、默认 dev 配置与凭据泄露

**证据**：

1. **默认账号**：`application-dev.yml` 与 `application-prod.yml` 都是 `admin / 123456`；README 也写明“默认账号：admin 密码：123456”。
2. **默认 dev 配置**：`application.yml` 设置 `spring.profiles.active: dev`；`Dockerfile` 的 `CMD` 没有指定 `--spring.profiles.active=prod`。因此 Docker 部署默认使用 dev：
   - `dataSourceSafe: false`
   - `lowCodeMode: dev`
   - `sqlInjectionLevel: basic`
3. **数据库弱口令**：`docker-compose.yml` 的 `MYSQL_ROOT_PASSWORD: root`；应用 datasource 也是 `root/root`。
4. **登录凭据泄露**：
   - `LoginController#login` 使用 `@GetMapping("/doLogin")`，用户名/密码放在 URL 查询串；
   - `logger.info("登录请求，用户名：" + username + "，密码：" + password);` 明文打印密码；
   - `JimuReportTokenServiceImpl#getToken` 接受 URL 参数 `token`，并以 `info` 级别打印 Token；
   - `SaTokenConfigure#setError` 把异常消息返回给客户端，可能泄露内部信息。
5. **默认密钥/占位符**：`apiBasePath`、MinIO/阿里云 OSS 配置仍为 `??` 或内网地址；签名密钥硬编码（F7）。

**影响**：攻击者可用默认口令直接登录；若部署未切 prod，则 F5/F6 的“未授权/低权限”条件全部成立；日志和 URL 中的凭据可被运维人员、日志采集系统、Referer 泄露。

**修复**：

- 首次启动强制修改 `admin` 密码，删除 yml 中的默认口令；
- Docker/K8s 显式设置 `SPRING_PROFILES_ACTIVE=prod`；
- 数据库使用独立强口令，禁止 root 连接业务库；
- 登录改为 POST + CSRF Token + 速率限制；日志脱敏；禁止 URL 传 Token；
- 把 `security.enable` 默认值改为“未显式配置则拒绝启动”，避免误关鉴权。

---

## 三、中危发现详情

### F10 🟡 `/jmreport/executeSelectApi`：SSRF + Aviator 表达式风险（CVE-2026-36418）

**接口**：`POST /jmreport/executeSelectApi?api=<url>&method=<0|1>`

**代码证据**：

- `org.jeecg.modules.jmreport.desreport.a.a#executeSelectApi` 无角色注解；
- `api` 参数直接进入 `reportDbService.executeSelectApi()`，由 `k#a(api, method, token)` 发起 HTTP 请求；
- `apiConvert` 参数通过 `JimuSpringContextUtils.getBean(apiConvert)` 取任意 Spring Bean，并要求其实现 `ApiDataConvertAdapter`；
- SSRF 校验复用 `i.c(url)`，与 F5 相同的缺陷（dev 跳过、不拦截元数据地址、可跳转）。

NVD 对 [CVE-2026-36418](https://nvd.nist.gov/vuln/detail/CVE-2026-36418) 的描述是：≤ 2.3.4 的 `/jmreport/executeSelectApi` 将用户输入传入 Aviator 表达式引擎，导致 RCE（CVSS 9.1）。本次对 2.1.3 的走查中，`apiConvert` 是 Bean 名而非表达式，**未直接复现该 Aviator 调用链**；但版本区间覆盖 2.1.3，且报表表达式引擎确实使用 Aviator 5.2.6，建议按受影响处理。

**修复**：升级；网关限制 `api` 只允许白名单域名；移除 `apiConvert` 任意 Bean 查找；禁止普通用户调用；对 Aviator 使用沙箱（禁用反射/类加载/`new`）。

---

### F11 🟡 `/jmreport/queryFieldByBean`：任意类/Bean 实例化

**接口**：`POST /jmreport/queryFieldByBean`

**代码证据**（`org.jeecg.modules.jmreport.desreport.util.i#c`）：

```java
if ("java-class".equals(javaType)) {
    obj = Class.forName(javaValue).newInstance();
} else if ("spring-key".equals(javaType)) {
    obj = JimuSpringContextUtils.getBean(javaValue);
}
```

随后如果对象实现 `IDataSetFactory`，会调用 `createData(param)` / `createPageData(param)`。

**影响**：任意登录用户可实例化 classpath 上的任意无参类（构造器副作用）、按名称获取任意 Spring Bean，并调用 `IDataSetFactory` 方法。虽然需要目标类实现接口才能继续调用，但“任意 Bean 查找 + 任意类实例化”本身已超出报表查询所需权限，存在 gadget 利用面。

**修复**：升级；禁用 `java-class`/`spring-key` 模式，或改为服务端白名单（只允许 `testDataJavaBean` 等明确 Bean）；要求管理员权限。

---

### F12 🟡 报表/数据集 IDOR：任意登录用户按 ID 读取任意报表

**接口**：

- `POST/GET /jmreport/getQueryInfo`：按 `reportId` 返回 `jsonStr`、`jsStr`、`cssStr`、`rpName`；
- `POST /jmreport/show`：按 `id` 返回完整报表定义并渲染；
- `POST /jmreport/qurestSql`：按数据集 ID 执行任意已保存数据集的 SQL；
- `POST /jmreport/qurestApi`：按数据集 ID 调用任意已保存 API。

**问题**：这些接口只校验“已登录”，没有校验当前用户是否是报表创建者、是否属于同一租户、是否有该报表的查看/设计权限。样例 `saasMode` 为空，未启用创建人/租户隔离。

**影响**：横向越权读取其他部门/其他租户的报表定义、SQL、数据源和查询结果；Snowflake ID 虽不易枚举，但 F4 的未授权列表可直接拿到全部 ID。

**修复**：开启 `saasMode: created`/`tenant`；在 Service 层增加 `create_by`/`tenant_id` 校验；对 `show`/`getQueryInfo`/`qurestSql` 增加报表级 ACL；升级。

---

### F13 🟡 上传黑名单绕过 + 未授权文件读取

**接口**：

- `POST /jmreport/upload`（`file`、`bizType`）
- `GET /jmreport/img/**`

**上传校验**（`org.jeecg.modules.jmreport.desreport.util.c#a(MultipartFile)`）：

```java
private static String[] c = new String[]{"jsp","php","html","bat","xml","sql","java","sh","ini","cmd"};
...
String suffix = c.b(file);          // 先按魔数识别，识别不出再用原始扩展名
for (String type : c) {
    if (type.contains(suffix)) throw ...;
}
```

问题：

1. 黑名单缺少 `jspx`、`jspf`、`phtml`、`ftl`、`vm`、`js`、`svg` 等；`type.contains(suffix)` 对 `jspx` 不成立（`"jsp".contains("jspx")` 为 false），因此直接放行；
2. 魔数识别只映射了 10 类危险文件，未命中时回退到原始扩展名；它**不是图片白名单**，也不校验图片内容。因此 `shell.jspx`（任意内容）会以 `jspx` 后缀直接放行；`shell.jsp` 即使带 `GIF89a` 头，因为 `gif` 不在映射表中，仍会按原始扩展名 `jsp` 被拦截——真正的绕过点是扩展名黑名单缺失，而不是 polyglot；
3. 上传文件保留原始文件名；上传目录默认为 `/opt/upload`，如果部署时把该目录映射到 Web 根目录或由 Nginx/Tomcat 以 JSP 解析 `.jspx`，即可 RCE。

`/jmreport/img/**` 标注 `@JimuNoLoginRequired`，从上传目录读取文件；虽然扩展名白名单包含 `jpg/png/gif/bmp/svg/ico/doc/docx/ppt/pptx/xls/xlsx`，且 `..` 被简单替换，但仍可未授权读取上传目录内符合扩展名的文件；Windows 下路径处理存在残余风险。

**修复**：升级；上传改为“扩展名白名单 + Content-Type + 图片重编码（去掉元数据/尾随内容）”；文件名使用服务端生成 UUID；上传目录移出 Web 根；`/jmreport/img/**` 增加鉴权或签名 URL。

---

## 四、已知 CVE 对照表

| CVE | CVSS | 影响版本 | 接口/组件 | 本项目 2.1.3 是否受影响 | 说明 |
|---|---|---|---|---|---|
| [CVE-2023-4450](https://nvd.nist.gov/vuln/detail/CVE-2023-4450) | 🟡 6.3 | ≤ 1.6.0 | Template Handler（SSTI） | ❌ 否 | 1.6.1 已修复；2.1.3 使用 `SAFER_RESOLVER` |
| [CVE-2023-6307](https://nvd.nist.gov/vuln/detail/CVE-2023-6307) | 🟡 6.3 | ≤ 1.6.1 | `/download/image` 路径遍历 | ⚠️ 残余 | 当前代码已做 `..` 替换与图片校验，但 Windows 反斜杠路径仍可疑，见 F5 |
| [CVE-2024-44893](https://nvd.nist.gov/vuln/detail/CVE-2024-44893) | 🔴 9.8 | 1.7.8 | `/jmreport/dict/list` 权限提升 | ⚠️ 待验证 | 2.1.3 的 `/jmreport/dict/list` 已纳入登录拦截，未复现 |
| [CVE-2025-8963](https://nvd.nist.gov/vuln/detail/CVE-2025-8963) | 🟡 6.3 | ≤ 2.1.1 | `/drag/onlDragDataSource/testConnection` 反序列化 | ⚠️ 部分 | 2.1.3.1 增加参数黑名单，但 H2 仍未覆盖（F2） |
| [CVE-2025-10770](https://nvd.nist.gov/vuln/detail/CVE-2025-10770) | 🟡 6.3 | ≤ 2.1.2 | 同上，MySQL JDBC 反序列化 | ⚠️ 待验证 | 建议按受影响处理 |
| [CVE-2025-10771](https://nvd.nist.gov/vuln/detail/CVE-2025-10771) | 🟡 6.3 | ≤ 2.1.2 | 同上，DB2 `clientRerouteServerListJNDIName` | ⚠️ 待验证 | 2.1.3.1 黑名单未直接覆盖该参数 |
| [CVE-2025-66913](https://nvd.nist.gov/vuln/detail/CVE-2025-66913) | 🔴 9.8 | ≤ 2.1.3 | `/jmreport/testConnection` H2 JDBC RCE | ✅ 是 | 本项目正好 2.1.3，H2 1.4.197 在 pom 中；见 F1 |
| [CVE-2026-5848](https://nvd.nist.gov/vuln/detail/CVE-2026-5848) | 🟡 4.7 | ≤ 2.3.0 | `/drag/onlDragDataSource/testConnection` 代码注入 | ✅ 是 | H2 `INIT` 未被黑名单覆盖；见 F2 |
| [CVE-2026-11457](https://nvd.nist.gov/vuln/detail/CVE-2026-11457) | 🟠 7.3 | JeeWMS | `/base-boot/jmreport/testConnection` | ❌ 不适用 | 第三方系统集成问题，不是 JimuReport 库本身 |
| [CVE-2026-36418](https://nvd.nist.gov/vuln/detail/CVE-2026-36418) | 🔴 9.1 | ≤ 2.3.4 | `/jmreport/executeSelectApi` Aviator RCE | ⚠️ 版本覆盖 | 2.1.3 代码路径未直接确认，建议按受影响处理；见 F10 |
| [CVE-2026-58375](https://nvd.nist.gov/vuln/detail/CVE-2026-58375) | 🟠 7.5 | ≤ 2.5.0 | `/jmreport/auto/export` 未授权导出 | ✅ 是 | 2.1.3 控制器同样注解；见 F3 |
| [CVE-2026-75479](https://nvd.nist.gov/vuln/detail/CVE-2026-75479) | 🟠 7.5 | 未标注（代码确认 2.1.3 受影响） | `/jmreport/query/report/folder/template` 未授权枚举 | ✅ 是 | 2.1.3 控制器同样注解；见 F4 |

> 结论：**至少 4 个 CVE 可直接确认影响本项目**（CVE-2025-66913、CVE-2026-5848、CVE-2026-58375、CVE-2026-75479），另有 F5 对应的 CVE-2023-6307 路径遍历残余风险，以及 4 个 CVE 处于“版本区间覆盖/待验证”状态。

---

## 五、依赖组件风险（SCA）

使用 OSV.dev 对 `jimureport-example/pom.xml` 的直接依赖扫描，命中 14 条（仅直接依赖，传递依赖未展开）。与本审计最相关的是 JDBC 驱动：

| 依赖 | 当前版本 | 漏洞 | CVSS | 修复版本 | 与本项目关系 |
|---|---|---|---|---|---|
| `com.h2database:h2` | 1.4.197 | [CVE-2022-23221](https://osv.dev/vulnerability/GHSA-45hx-wfhj-473x)、[CVE-2021-42392](https://osv.dev/vulnerability/GHSA-h376-j262-vhq6) | 🔴 9.8 | 2.1.210 / 2.0.206 | F1/F2 的 RCE 利用链 |
| `org.hsqldb:hsqldb` | 2.2.8 | [CVE-2022-41853](https://osv.dev/vulnerability/GHSA-77xx-rxvh-q682) | 🔴 9.8 | 2.7.1 | `testConnection` 可选驱动 |
| `org.xerial:sqlite-jdbc` | 3.34.0 | [CVE-2023-32697](https://osv.dev/vulnerability/GHSA-6phf-6h5g-97j2) | 🔴 8.8 | 3.41.2.2 | `testConnection` 可选驱动 |
| `org.postgresql:postgresql` | 42.2.6 | [CVE-2024-1597](https://osv.dev/vulnerability/GHSA-24rp-q3w6-vc56) | 🔴 10.0 | 42.7.2+ | `testConnection` 可选驱动 |
| `org.postgresql:postgresql` | 42.2.6 | [CVE-2022-21724](https://osv.dev/vulnerability/GHSA-v7wg-cpwc-24m4) | 🟠 7.0 | 42.2.25 / 42.3.2 | 任意类实例化，JDBC 参数注入链 |
| `mysql:mysql-connector-java` | 8.0.27 | [CVE-2023-22102](https://osv.dev/vulnerability/GHSA-m6vm-37g8-gqvh) | 🟠 8.3 | 建议 8.1.0+ | MySQL Connectors takeover |
| `io.minio:minio` | 8.0.3 | [CVE-2025-59952](https://osv.dev/vulnerability/GHSA-h7rh-xfpj-hpcm) | ⚪ 未评分 | 8.6.0 | 文件上传/OSS 场景 |
| `org.postgresql:postgresql` | 42.2.6 | CVE-2022-31197 | 🟠 7.1 | 42.2.26 | SQL 注入 |
| `org.postgresql:postgresql` | 42.2.6 | CVE-2020-13692 | 🟠 7.7 | 42.2.13 | XXE |
| `org.postgresql:postgresql` | 42.2.6 | CVE-2026-42198 | 🟠 7.5 | 42.7.11 | SCRAM CPU 耗尽 |

**建议**：

1. 只保留业务实际需要的驱动，删除 H2、HSQLDB、SQLite、DB2、Derby、达梦、人大金仓等未使用驱动；
2. 必须保留的驱动升级到修复版本（H2 2.1.210+、HSQLDB 2.7.1+、SQLite 3.41.2.2+、PostgreSQL 42.7.11、MySQL 8.1.0+）；
3. 若 JimuReport 对 H2 2.x 兼容性有问题，至少不要在生产环境暴露 `testConnection`，并把 H2 仅用于测试。

---

## 六、修复方案与优先级

### 6.1 立即（24 小时内，先止血）

按以下顺序处理，可在不升级的情况下显著降低风险：

1. **网关/WAF 封禁**（未授权接口）：
   - `POST /jmreport/auto/export`
   - `GET /jmreport/query/report/folder/template`
   - `GET /jmreport/excelQueryByTemplate`
   - `GET /jmreport/download/image`
   - `GET /jmreport/img/**`（如非必要）
2. **敏感接口仅允许管理员**：
   - `POST /jmreport/testConnection`
   - `POST /drag/onlDragDataSource/testConnection`
   - `POST /jmreport/queryFieldBySql`
   - `POST /jmreport/loadTableData`
   - `POST /jmreport/qurestSql`
   - `POST /jmreport/executeSelectApi`
   - `POST /jmreport/queryFieldByBean`
3. **切换生产配置**：`SPRING_PROFILES_ACTIVE=prod`，确认：
   - `jeecg.jmreport.firewall.dataSourceSafe=true`
   - `lowCodeMode=prod`
   - `sqlInjectionLevel=strict`
4. **改口令**：admin 密码、MySQL root 密码、数据源口令；轮换 `jimu_report_share.share_token`。
5. **收缩网络**：JimuReport 端口只对办公网/反向代理开放；禁止应用服务器主动访问互联网和云元数据地址。

### 6.2 短期（1 周内）

1. **升级依赖**：
   - `jimureport-spring-boot3-starter` 2.1.3 → **2.5.4**
   - `jimubi-spring-boot3-starter` 2.1.3.1 → **2.5.4.1**
   - `jimureport-echarts-starter` 2.1.1 → **2.3.0**（或移除）
   - `jimureport-nosql-starter` 2.1.0（当前最新，保持）
2. 升级 JDBC 驱动（见第五节），删除未使用驱动；
3. 回归测试：报表设计、预览、导出、分享、数据源、BI 大屏、打印、填报。

### 6.3 中期（2 周内）

1. **重写鉴权**：`JimuReportTokenServiceImpl` 按真实用户返回角色/权限/租户，禁止固定 admin；实现报表级 ACL；开启 `saasMode`。
2. **登录安全**：改为 POST 登录 + CSRF Token + 失败锁定/速率限制；移除 URL 传 Token；日志脱敏；删除默认口令。
3. **上传安全**：扩展名白名单 + 图片重编码 + 服务端随机文件名 + 上传目录移出 Web 根。
4. **SQL 安全**：把 `SqlInjectionUtil` 黑名单改为 JSqlParser AST 白名单；只允许单条 SELECT；禁止 `information_schema`、`mysql.*`、`load_file`、`into outfile`、`benchmark`、`pg_sleep` 等；参数化查询。
5. **SSRF 防护**：统一出站代理/域名白名单；禁止私网、链路本地、元数据地址；禁止 302 跳转；DNS 解析与连接使用同一 IP。

### 6.4 无法升级时的临时缓解（网关规则示例）

> 以下为路径级策略，具体语法按网关调整；核心是“默认拒绝，按需放行”。

```text
# 未授权接口，直接拒绝
POST /jmreport/auto/export                          -> deny
GET  /jmreport/query/report/folder/template         -> deny
GET  /jmreport/excelQueryByTemplate                 -> deny
GET  /jmreport/download/image                       -> deny
GET  /jmreport/img/*                                -> deny（或仅允许静态图片目录）

# 高危接口，仅管理员/内网运维网段
POST /jmreport/testConnection                       -> allow admin_ip
POST /drag/onlDragDataSource/testConnection         -> allow admin_ip
POST /jmreport/queryFieldBySql                      -> allow admin_ip
POST /jmreport/loadTableData                        -> allow admin_ip
POST /jmreport/qurestSql                            -> allow admin_ip
POST /jmreport/executeSelectApi                     -> allow admin_ip
POST /jmreport/queryFieldByBean                     -> deny

# 请求体关键字拦截（JDBC/SQL 注入）
request.body 包含 "INIT=" / "RUNSCRIPT" / "CREATE ALIAS" / "TRIGGER"
             / "socketFactory" / "autoDeserialize" / "queryInterceptors"
             / "clientRerouteServerListJNDIName"      -> deny
```

---

## 七、复测清单

升级/加固后，建议按以下用例复测：

- [ ] 未登录请求 `POST /jmreport/auto/export`，返回 401/403，不返回 ZIP；
- [ ] 未登录请求 `GET /jmreport/query/report/folder/template?name=&pageNo=1&pageSize=100`，返回 401/403，响应不含 `shareViewUrl`/`shareToken`；
- [ ] 未登录请求 `GET /jmreport/download/image?imageUrl=http://169.254.169.254/latest/meta-data/`，被拒绝或超时，不产生出站请求；
- [ ] 普通用户登录后调用 `POST /jmreport/testConnection`（H2 `INIT` 测试串），返回 403；
- [ ] 普通用户登录后调用 `POST /drag/onlDragDataSource/testConnection`，返回 403；
- [ ] 普通用户登录后调用 `POST /jmreport/loadTableData` 查询 `jimu_report_data_source`，返回 403；
- [ ] 普通用户伪造 `X-Sign` 调用 `POST /jmreport/queryFieldBySql`，返回签名失败/403；
- [ ] 普通用户调用 `POST /jmreport/queryFieldByBean`，返回 403；
- [ ] 普通用户按他人 `reportId` 调用 `/jmreport/getQueryInfo`，返回 403 或空；
- [ ] 上传 `shell.jspx`、`shell.ftl` 被拒绝；上传目录不在 Web 根；
- [ ] `spring.profiles.active=prod`，确认 `dataSourceSafe=true`、`lowCodeMode=prod`、`sqlInjectionLevel=strict`；
- [ ] 默认 `admin/123456` 已失效；日志中不再出现明文密码/Token。

---

## 八、审计限制

1. JimuReport 为闭源/混淆发布，本次审计基于 `~/.m2` 中 2.1.3/2.1.3.1 jar 的 CFR 反编译结果；反编译代码的方法名、行号与官方源码可能存在差异，但调用链与注解语义已交叉验证。
2. 未对运行中的示例服务进行动态渗透；F1 的 H2 RCE 仅在本地用同版本 H2 驱动验证“连接阶段执行代码”，未对目标服务发起真实攻击。
3. NVD/OSV 数据截至 2026-10-19；CVE 的“影响版本/修复版本”可能随厂商更新变化，升级前请再次核对官方 Release Notes 与 NVD。
4. `jimureport-echarts-starter` 内含 `charming2jni.dll` / `libcharming2jni.so` / `libcharming2jni.dylib` 等原生库（jar 解压后约 160 MB），本次未对其做逆向/漏洞挖掘，仅作为供应链风险提示。
5. 本报告中的 PoC 仅用于授权范围内的验证，请勿用于未授权系统。

---

**参考链接**

- NVD：<https://nvd.nist.gov/vuln/detail/CVE-2025-66913>、<https://nvd.nist.gov/vuln/detail/CVE-2026-58375>、<https://nvd.nist.gov/vuln/detail/CVE-2026-75479>、<https://nvd.nist.gov/vuln/detail/CVE-2026-5848>、<https://nvd.nist.gov/vuln/detail/CVE-2026-36418>
- GitHub Issue：#4306（H2 testConnection）、#4587（drag H2）、#4694（auto/export）、#4695（folder/template）
- OSV：<https://osv.dev/vulnerability/GHSA-45hx-wfhj-473x>、<https://osv.dev/vulnerability/GHSA-24rp-q3w6-vc56>、<https://osv.dev/vulnerability/GHSA-m6vm-37g8-gqvh>
- JimuReport Releases：<https://github.com/jeecgboot/JimuReport/releases>
