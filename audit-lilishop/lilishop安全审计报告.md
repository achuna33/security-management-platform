## READ-ONLY SECURITY AUDIT — lilishop

**Target:** `/Users/ayahaoe/Downloads/github源码/lilishop` · HEAD `818b7cca` (master) · origin `https://github.com/lilishop/lilishop.git` — **public repository**
**Scope:** secrets, config, infra exposure, crypto, data protection, logging. **No files modified. No credential use attempted.**

**Summary:** 4 Critical · 11 High · 11 Medium · 8 Low.

---

# 🔴 CRITICAL

### C-01 — SMS code `"0"` is a universal authentication bypass → full account takeover
**CWE-287 / CWE-330 · CONFIRMED**

`framework/src/main/java/cn/lili/modules/sms/impl/SmsUtilAliImplService.java:126`
```java
if (code.equals(result) || code.equals("0")) {   // <-- any code "0" passes
```
The only `SmsUtil` implementation (`:38`) accepts the literal string `0` for **any** mobile/uuid, without a prior SMS request, and the code is never bound to a challenge.

Reachable unauthenticated because these paths are in `ignored.urls` (`permitAll`):
- `buyer-api/src/main/resources/application.yml:139` → `/buyer/passport/member/**`
- `seller-api/src/main/resources/application.yml:122` → `/store/passport/login/**`

Exploit chain (buyer):
1. `POST /buyer/passport/member/smsLogin?mobile=<victim>&code=0` with header `uuid: x` → `MemberBuyerController.java:157-165` → `mobilePhoneLogin(mobile)` → **valid token for the victim**.
2. Or password reset: `.../resetByMobile?mobile=<victim>&code=0` (`:233-236`, caches mobile under attacker uuid) → `.../resetPassword?password=<new>` (`:246-250` → `MemberServiceImpl.java:450-462`) → **victim password changed**.

Store-side identical: `StorePassportController.java:71-78` (login) and `:99-104` (reset). No attempt counter, no lockout; code is 6 digits (`CommonUtil.java:28-35`), TTL 300 s (`SmsUtilAliImplService.java:120`).

**Remediation:** delete `|| code.equals("0")`; use `MessageDigest.isEqual`; invalidate on 5 failures; per-mobile rate limit; bind code to `uuid+mobile+scene`; remove `isTestModel` branch from prod.

---

### C-02 — Actuator fully exposed **and** unauthenticated (`heapdump`, `env`, `threaddump`)
**CWE-284 / CWE-200 · CONFIRMED**

Evidence chain:
- `include: '*'` — `config/application.yml:20-21`, `buyer-api/.../application.yml:30`, `manager-api:23`, `seller-api:23`, `common-api:23`, `consumer:26`, `im-api:23`, `deploy-api.yml:131-132`.
- `/actuator/**` is in `ignored.urls` — `config/application.yml:126-127`, `buyer:126-127`, `manager:117-118`, `seller:117-118`, `common:117-118`, `consumer:120-121`, `im:117-118`, and every ignored URL is `permitAll()`:
  `BuyerSecurityConfig.java:51-53`, `ManagerSecurityConfig.java:55-57`, `StoreSecurityConfig.java:62-64`.
- Actuator is on the classpath transitively: `framework/pom.xml:377-381` → `spring-boot-admin-starter-client 2.6.6` → `spring-boot-admin-client` → `spring-boot-starter-actuator` (verified in the local Maven POM). No `management.server.port` → same ports **8885–8890**.

Boot 2.4.10 defaults: `env`, `heapdump`, `threaddump`, `configprops`, `beans`, `loggers`, `mappings`, `metrics` are enabled; `shutdown` is disabled (no override anywhere — grep for `management.endpoint` returns only admin props).

**Impact:** unauthenticated `GET /actuator/heapdump` = full heap dump containing DB/Redis/Jasypt/JWT/LBS secrets and live tokens; `/actuator/env` discloses datasource URLs/usernames and non-standard keys (only password/secret/key-named keys are sanitized); `/actuator/configprops` exposes the whole config tree. `POST /actuator/env` property override is **SUSPECTED** on this version.

**Remediation:** `exposure.include: health`; permit only `/actuator/health`; move management to an internal port/network policy, or drop the SBA client.

---

### C-03 — Static JWT HMAC key hardcoded in a public repo
**CWE-798 / CWE-321 · CONFIRMED**

`framework/src/main/java/cn/lili/common/security/token/SecretKeyUtil.java:19` (and `:25`)
```java
Base64.decodeBase64("cuAi…iQ=")   // 44 chars, identical for every deployment
```
Used at `TokenUtil.java:69,133`, `UserContext.java:96`, `BuyerAuthenticationFilter.java:95`, `StoreAuthenticationFilter.java:102`.

Anyone can mint a correctly signed JWT carrying arbitrary `AuthUser` JSON (`role`, `isSuper`, `id`). Full exploitation also needs the matching `ACCESS_TOKEN` Redis key (`ManagerAuthenticationFilter.java:161-163`), which is feasible because the Redis password is also repo-default (**H-09**).

**Remediation:** 256-bit key from KMS/Vault per environment, key-id rotation support, rotate now, purge git history.

---

### C-04 — Live SMTP authorization code committed to the public repo
**CWE-798 · CONFIRMED**

`config/application.yml:26-27`
```yaml
username: lifenlong@foxmail.com
password: dirp…            # 16 chars, QQ/Foxmail auth code
```
Also present in git history (introduced `131d4eb1`, never removed). Validity not tested; treat as compromised — mail send-as, phishing, and password-reset abuse from a trusted mailbox.

**Remediation:** revoke the auth code immediately, inject via env/secret store, scrub history.

---

# 🟠 HIGH

### H-01 — Jasypt key hardcoded **and** encryption never actually used
**CWE-798 / CWE-312 · CONFIRMED**

`jasypt.encryptor.password: lili` at `config/application.yml:211`, `buyer:202`, `manager:180`, `seller:178`, `common:180`, `consumer:197`, `im:180`, test ymls `buyer:189` / `manager:189`, `deploy-api.yml:308`.
Grep count for `ENC(` in the whole repository: **0**. The encryptor is inert, so the hardcoded key protects nothing; any future `ENC()` would be trivially decryptable.

**Remediation:** remove Jasypt or adopt `ENC()` with the key supplied via env; rotate any value that was ever encrypted.

---

### H-02 — Settings API returns payment / OSS / SMS secrets in plaintext
**CWE-200 / CWE-522 · CONFIRMED**

`manager-api/src/main/java/cn/lili/controller/setting/SettingManagerController.java:85-87` (`GET /manager/setting/setting/get/{key}`) → `createSetting()` (`:119-170`) returns raw DTOs:
- `AlipayPaymentSetting.java:24` `privateKey`
- `WechatPaymentSetting.java:47,73` `apiclientKey`, `apiKey3`
- `UnionPaymentSetting.java:22` `unionPayKey`
- `OssSetting.java:45,66` `aliyunOSSAccessKeySecret`, `m_secretKey`
- `SmsSetting.java:49,53` `accessKeyId`, `accessSecret`

Only `@DemoSite` guards it; no field masking. Any manager with settings-read permission can exfiltrate all gateway/cloud credentials.

**Remediation:** write-only secret fields, return `****`, separate audited reveal endpoint with MFA.

---

### H-03 — Password hashes returned by API
**CWE-200 / CWE-522 · CONFIRMED**

`Member.java:37-38` — `private String password` in a `@Data` class with **no `@JsonIgnore`**; returned by `MemberServiceImpl.getUserInfo():118-128` → `GET /buyer/passport/member`. `AdminUser.java:28-29` has the same pattern.

**Impact:** BCrypt hashes leak to every authenticated caller (own account) and to any endpoint returning these entities; offline cracking.

**Remediation:** `@JsonProperty(access = WRITE_ONLY)` / `@JsonIgnore`, DTO projections.

---

### H-04 — Default password stored in plaintext at rest
**CWE-256 / CWE-916 · CONFIRMED**

`framework/src/main/java/cn/lili/modules/member/service/MemberService.java:32` — `DEFAULT_PASSWORD = "111111"`.
`MemberServiceImpl.java:257` — `member.setPassword(DEFAULT_PASSWORD)` in OAuth `autoRegister`, i.e. the literal string `111111` is written to `li_member.password` instead of a BCrypt hash; compared with `.equals()` at `:363,374`.

**Remediation:** generate a random unusable BCrypt hash on auto-register, force the init flow, migrate existing rows.

---

### H-05 — Swagger / Knife4j enabled unconditionally in production
**CWE-489 / CWE-200 · CONFIRMED**

`framework/src/main/java/cn/lili/common/swagger/Swagger2Config.java:24` `@EnableSwagger2WebMvc`, `:71-181` nine Dockets — no `@Profile` or `@ConditionalOnProperty`.
Docs paths are permitAll: `config/application.yml:158-164`, `buyer:150-156`, `manager:127-134`, `seller:124-132`, `common:127-133`, `consumer:144-151`, `im:126-134`.

**Impact:** complete admin/seller/buyer API inventory and models disclosed to anonymous users.

**Remediation:** `@Profile("!prod")` or `knife4j.production=true`; remove the ignored paths in prod.

---

### H-06 — PII + live OTP logged at INFO
**CWE-532 · CONFIRMED**

`framework/.../SmsUtilAliImplService.java:113` and `:115`
```java
log.info("接收手机：{},验证码：{}", mobile, code);
```
Phone number **and the valid OTP** go to console/file/Logstash. Also `MemberBuyerController.java:71` logs the QR session key, `WechatAccessTokenUtil.java:74` logs the WeChat access token.

**Remediation:** remove these statements, mask phone (`138****1234`), forbid logging codes/tokens (logback filter).

---

### H-07 — Order export dumps full PII and bypasses desensitization
**CWE-200 / CWE-359 · CONFIRMED**

`framework/.../order/serviceimpl/OrderServiceImpl.java:1234-1278` builds an XLSX with headers including **收件人 / 收件人手机号 / 详细地址** (`:1276-1278`) and writes raw consignee values.
Endpoints: `manager-api/.../OrderManagerController.java:66-69`, `seller-api/.../OrderStoreController.java:214-217` (store scoped at `OrderSearchParams.java:129`).

Jackson `@Sensitive` never applies to file export, so a manager with `sensitiveLevel=1` (masked in the UI) still exports every customer's real phone and address.

**Remediation:** apply the desensitizer to `OrderExportDetailDTO` for non-super roles; audit and rate-limit exports.

---

### H-08 — Desensitization is bypassable and has major coverage gaps
**CWE-200 / CWE-693 · CONFIRMED**

`framework/.../security/sensitive/SensitiveJsonSerializer.java:69-92`:
- `:74-76` — returns `false` when `authUser == null` → **any unauthenticated response is unmasked**.
- `:79-82` — STORE masked only when `sensitiveLevel == 2`; deployment sets `1` (`config/application.yml:231`, `deploy-api.yml:341`) → merchants see full customer PII.
- `:91` — BUYER always unmasked.

Coverage is only 15 annotations; `Order.java:98,101` (`consigneeName`, `consigneeMobile`) are **not** annotated; `AdminUser` is not covered. Regexes are no-ops on non-11-digit values (`SensitiveStrategy.java:26`).

**Remediation:** default-deny (mask unless explicitly privileged), annotate consignee fields, role-based field filters instead of request-context conditionals.

---

### H-09 — Weak shared DB/Redis/Druid credentials, no DB TLS
**CWE-521 / CWE-319 · CONFIRMED**

| Secret | Locations | Fingerprint |
|---|---|---|
| Redis password | `config:47`, `buyer:57`, `manager:38`, `seller:38`, `common:38`, `consumer:41`, `im:38` | `lili…` 8 |
| MySQL `root` | `config:77-78`, `buyer:77-78`, `manager:68-69`, `seller:68-69`, `common:68-69`, `consumer:71-72`, `im:68-69`, `deploy-api.yml:174-176` | `lili…` 8 |
| Druid console | `config:99-100`, `buyer:99-100`, `manager:90-91`, `seller:90-91`, `common:90-91`, `consumer:93-94`, `im:90-91`, `deploy:197-198` | `drui…` 5 |

Plus `useSSL=false&allowPublicKeyRetrieval=true` in every JDBC URL (e.g. `config/application.yml:76`) and plaintext ConfigMap (`deploy-api.yml:140-210`).

**Remediation:** unique high-entropy secrets per env (Vault/External Secrets), least-privilege DB users, `sslMode=VERIFY_IDENTITY`, remove `allowPublicKeyRetrieval`.

---

### H-10 — Spring Boot Admin: `admin/admin`, unauthenticated `/instances`, verbose health
**CWE-798 / CWE-306 · CONFIRMED**

`admin/src/main/resources/application.properties:8-9` `admin` / `admin`; `:5` exposure `*`; `:6` `health.show-details=always`.
`admin/src/main/java/cn/lili/admin/AdminApplication.java:44` `/instances**` `permitAll` (registration **and** listing), `:51` CSRF disabled. Client instances register to `http://127.0.0.1:8000` (`config:40`, `buyer:38`, `manager:31`, `seller:31`, `common:31`, `consumer:34`, `im:31`) without client credentials.

**Impact:** anonymous listing of every service instance and actuator URLs; unauthenticated instance registration can turn the admin server into an SSRF/polling pivot.

**Remediation:** strong unique password, authenticate + IP-restrict `/instances`, enable CSRF, `show-details: when-authorized`.

---

### H-11 — Tencent QQ LBS key/secret committed
**CWE-798 · CONFIRMED**

`config/application.yml:240-241` — key `4BYB…` (36), sk `zhNK…` (29); duplicated at `buyer:214-215`, `manager:197-198`, `seller:190-191`, `common:202-203`, `consumer:209-210`, `im:197-198`, test ymls `buyer:201-202` / `manager:239-240`. Used in the MD5 signature at `IpHelper.java:48`.

**Impact:** quota theft and geocoding/location abuse billed to the key owner.

**Remediation:** rotate in the Tencent console, restrict by IP/domain, inject via secret store.

---

# 🟡 MEDIUM

| ID | Finding | CWE | Evidence | Status |
|---|---|---|---|---|
| M-01 | Druid StatViewServlet `druid/druid` + `/druid/**` permitAll | 798/284 | `config:157`, `buyer:149`, `manager:126`, `seller:124`, `common:126`, `consumer:143`, `im:126`; no `StatViewServlet`/`ServletRegistrationBean` in code | **SUSPECTED** (console not registered by this code; if ops adds it → exposed) |
| M-02 | SQL statement logging enabled | 209/532 | `config/application.yml:117-120` `sql.show: true`; `buyer test:107-110`, `manager test:104-107` | CONFIRMED |
| M-03 | CSRF/frameOptions disabled, no HSTS/CSP, CORS `*` + credentials | 352/1021/693 | `Buyer:57,71`, `Manager:61,72`, `Store:67,81`, `Common:39,50`, `Im:39,50`; `SecurityBean.java:36-37` | CONFIRMED |
| M-04 | XXL-Job default `admin/111111` (MD5), empty access token, DB creds | 798/306 | `xxl-job/db/xxl_job.sql:233` `96e7…` = MD5("111111") (verified); `xxl-job/application.properties:55` empty token; `:26-28` `192.168.0.106` root/`lili…` | CONFIRMED |
| M-05 | Logs shipped over plaintext TCP to a public IP | 319 | `admin/.../application.properties:19` `106.124.130.167:4560`; `logback-spring.xml:41-53` | CONFIRMED |
| M-06 | SMS test mode on in deployment/DB → code always `111111` | 1188 | `deploy-api.yml:336`; `DB/version4.3to4.4.sql:167`; `SmsUtilAliImplService.java:111-113`; `README.md:38` | CONFIRMED |
| M-07 | Crypto misuse: MD5 password pre-hash, AES/ECB, `java.util.Random` | 327/330/338 | `StringUtils.java:30-48,56-64`; `MemberServiceImpl.java:168`; `AdminUserServiceImpl.java:208`; `PayKit.java:68-81` (Hutool default = AES/ECB/PKCS5); `Base64DecodeMultipartFile.java:28,33` | CONFIRMED |
| M-08 | Weak OTP controls: 6 digits, 300 s, no attempt limit, per-IP-only send cap | 330/307 | `CommonUtil.java:28-35`; `SmsUtilAliImplService.java:120`; `SmsController.java:33` | CONFIRMED |
| M-09 | Internal topology + test credentials committed | 200/798 | `buyer test:27,35,66-68,211-214` (192.168.0.116, `new-lili`); `manager test:32-34,63-65` (192.168.0.108:30306/30379); `deploy-api.yml:456` image `192.168.0.108:31320`; `config:244-253` | CONFIRMED |
| M-10 | Exception handler reflects raw message | 209 | `GlobalControllerExceptionHandler.java:80-84`, `:188` | CONFIRMED (limited reach) |
| M-11 | `anyRequest().permitAll()` on IM and common APIs | 306 | `ImSecurityConfig.java:43-45` (no JWT filter at all); `CommonSecurityConfig.java:41-45` | CONFIRMED |

---

# 🟢 LOW

| ID | Finding | CWE | Evidence |
|---|---|---|---|
| L-01 | `fail-on-empty-beans: false` serializes uninitialized beans as `{}` | 200 | `config:63-67`, `buyer:47-51`, `manager:54-58`, `seller:54-58`, `consumer:57-61`, `im:54-58`, `deploy:166-170` |
| L-02 | `JasyptUtil` demo `main` uses the literal string `"jasypt.encryptor.password"`; `decryptPwd` decrypts twice | 1188 | `JasyptUtil.java:33-34`, `:55-60` |
| L-03 | `Math.random()` used for uploaded-file names | 330 | `Base64DecodeMultipartFile.java:28,33` |
| L-04 | Public demo creds `admin/123456`, `13011111111/111111`; `isDemoSite` is not an auth control | 798/1188 | `README.md:40-45`; `DemoInterceptor.java:27-32`; `buyer:206`, `manager:184`, `seller:182`, `consumer:201`, `im:184` (external config overrides to `false` at `config:226`, `deploy:335`) |
| L-05 | No TLS at edge: no `server.ssl`, NodePorts 30887–30890, no Ingress/TLS | 319 | `deploy-api.yml:23,46,69,92` |
| L-06 | Secret files world-readable `0644`; `.git` present/public. `.idea/` is gitignored (`.gitignore:1,28`), **not tracked**, no passwords in `workspace.xml` | 732/538 | `ls -l config/application.yml deploy-api.yml` |
| L-07 | SBA client 2.6.6 vs Boot 2.4.10 version skew | — | `framework/pom.xml:380` vs `pom.xml:10` |
| L-08 | Duplicate `/actuator**` + `/actuator/**` entries | — | `config:126-127`, `buyer:126-127` |

---

## Secret inventory (redacted: first 4 chars + length)

| Secret | file:line | Fingerprint |
|---|---|---|
| SMTP auth code | `config/application.yml:27` | `dirp…` 16 (user `lifenlong@foxmail.com` `:26`) |
| SMTP (admin app) | `admin/.../application.properties:16` | `abcd…` 19 (placeholder-looking, still committed) |
| Redis | `config:47`, `buyer:57`, `manager:38`, `seller:38`, `common:38`, `consumer:41`, `im:38` | `lili…` 8 |
| MySQL root | `config:78`, `buyer:78`, `manager:69`, `seller:69`, `common:69`, `consumer:72`, `im:69`, `deploy:176` | `lili…` 8 |
| Druid console | `config:100`, `buyer:100`, `manager:91`, `seller:91`, `common:91`, `consumer:94`, `im:91`, `deploy:198` | `drui…` 5 |
| Jasypt key | `config:211`, `buyer:202`, `manager:180`, `seller:178`, `common:180`, `consumer:197`, `im:180`, `deploy:308` | `lili…` 4 |
| JWT HMAC key | `SecretKeyUtil.java:19,25` | `cuAi…` 44 (base64) |
| QQ LBS key / sk | `config:240-241` + 6 modules | `4BYB…` 36 / `zhNK…` 29 |
| SBA server creds | `admin/.../application.properties:8-9` | `admi…` 5 / `admi…` 5 |
| XXL-Job token | `xxl-job/application.properties:55` | **empty** |
| XXL-Job admin hash | `xxl-job/db/xxl_job.sql:233` | `96e7…` 32 = MD5("111111") |
| Aliyun SMS | `DB/version4.3to4.4.sql:167` | `test` / `test` (placeholder) |

**Not present in the repo** (no hardcoded values found): Alipay/WeChat/UnionPay private keys and certs, OSS/MinIO/COS/OBS access keys, generic map keys, kuaidi100 key (only DTO fields `LogisticsSetting.java:42,46`). They are stored plaintext in `li_setting` and exposed via **H-02**.

## Git history
`git log -p --all` shows **no private keys or certificates** ever committed (no `BEGIN PRIVATE KEY`, no `MIIE…`). The SMTP auth code was introduced in `131d4eb1` and remains in HEAD; the JWT key and `admin/admin` came in `bf8f8d93`. **No secret was ever removed**, so rotation must be followed by a history purge.

## Limitations
- Actuator coverage/shutdown reachability is inferred from Boot 2.4.10 defaults (no override in repo); live confirmation needs a running instance.
- Druid console presence is deployment-dependent (**M-01**).
- SMTP/Redis/LBS credential validity was **not** tested (read-only, no auth attempts).
- No dynamic scanning performed.

**Top 3 actions:** (1) remove `code.equals("0")` and disable test mode; (2) lock down `/actuator/**`; (3) revoke the SMTP code, rotate JWT/LBS/infra secrets, and purge the public history.
## READ-ONLY SECURITY AUDIT — lilishop

**Target:** `/Users/ayahaoe/Downloads/github源码/lilishop` · HEAD `818b7cca` (master) · origin `https://github.com/lilishop/lilishop.git` — **public repository**
**Scope:** secrets, config, infra exposure, crypto, data protection, logging. **No files modified. No credential use attempted.**

**Summary:** 4 Critical · 11 High · 11 Medium · 8 Low.

---

# 🔴 CRITICAL

### C-01 — SMS code `"0"` is a universal authentication bypass → full account takeover
**CWE-287 / CWE-330 · CONFIRMED**

`framework/src/main/java/cn/lili/modules/sms/impl/SmsUtilAliImplService.java:126`
```java
if (code.equals(result) || code.equals("0")) {   // <-- any code "0" passes
```
The only `SmsUtil` implementation (`:38`) accepts the literal string `0` for **any** mobile/uuid, without a prior SMS request, and the code is never bound to a challenge.

Reachable unauthenticated because these paths are in `ignored.urls` (`permitAll`):
- `buyer-api/src/main/resources/application.yml:139` → `/buyer/passport/member/**`
- `seller-api/src/main/resources/application.yml:122` → `/store/passport/login/**`

Exploit chain (buyer):
1. `POST /buyer/passport/member/smsLogin?mobile=<victim>&code=0` with header `uuid: x` → `MemberBuyerController.java:157-165` → `mobilePhoneLogin(mobile)` → **valid token for the victim**.
2. Or password reset: `.../resetByMobile?mobile=<victim>&code=0` (`:233-236`, caches mobile under attacker uuid) → `.../resetPassword?password=<new>` (`:246-250` → `MemberServiceImpl.java:450-462`) → **victim password changed**.

Store-side identical: `StorePassportController.java:71-78` (login) and `:99-104` (reset). No attempt counter, no lockout; code is 6 digits (`CommonUtil.java:28-35`), TTL 300 s (`SmsUtilAliImplService.java:120`).

**Remediation:** delete `|| code.equals("0")`; use `MessageDigest.isEqual`; invalidate on 5 failures; per-mobile rate limit; bind code to `uuid+mobile+scene`; remove `isTestModel` branch from prod.

---

### C-02 — Actuator fully exposed **and** unauthenticated (`heapdump`, `env`, `threaddump`)
**CWE-284 / CWE-200 · CONFIRMED**

Evidence chain:
- `include: '*'` — `config/application.yml:20-21`, `buyer-api/.../application.yml:30`, `manager-api:23`, `seller-api:23`, `common-api:23`, `consumer:26`, `im-api:23`, `deploy-api.yml:131-132`.
- `/actuator/**` is in `ignored.urls` — `config/application.yml:126-127`, `buyer:126-127`, `manager:117-118`, `seller:117-118`, `common:117-118`, `consumer:120-121`, `im:117-118`, and every ignored URL is `permitAll()`:
  `BuyerSecurityConfig.java:51-53`, `ManagerSecurityConfig.java:55-57`, `StoreSecurityConfig.java:62-64`.
- Actuator is on the classpath transitively: `framework/pom.xml:377-381` → `spring-boot-admin-starter-client 2.6.6` → `spring-boot-admin-client` → `spring-boot-starter-actuator` (verified in the local Maven POM). No `management.server.port` → same ports **8885–8890**.

Boot 2.4.10 defaults: `env`, `heapdump`, `threaddump`, `configprops`, `beans`, `loggers`, `mappings`, `metrics` are enabled; `shutdown` is disabled (no override anywhere — grep for `management.endpoint` returns only admin props).

**Impact:** unauthenticated `GET /actuator/heapdump` = full heap dump containing DB/Redis/Jasypt/JWT/LBS secrets and live tokens; `/actuator/env` discloses datasource URLs/usernames and non-standard keys (only password/secret/key-named keys are sanitized); `/actuator/configprops` exposes the whole config tree. `POST /actuator/env` property override is **SUSPECTED** on this version.

**Remediation:** `exposure.include: health`; permit only `/actuator/health`; move management to an internal port/network policy, or drop the SBA client.

---

### C-03 — Static JWT HMAC key hardcoded in a public repo
**CWE-798 / CWE-321 · CONFIRMED**

`framework/src/main/java/cn/lili/common/security/token/SecretKeyUtil.java:19` (and `:25`)
```java
Base64.decodeBase64("cuAi…iQ=")   // 44 chars, identical for every deployment
```
Used at `TokenUtil.java:69,133`, `UserContext.java:96`, `BuyerAuthenticationFilter.java:95`, `StoreAuthenticationFilter.java:102`.

Anyone can mint a correctly signed JWT carrying arbitrary `AuthUser` JSON (`role`, `isSuper`, `id`). Full exploitation also needs the matching `ACCESS_TOKEN` Redis key (`ManagerAuthenticationFilter.java:161-163`), which is feasible because the Redis password is also repo-default (**H-09**).

**Remediation:** 256-bit key from KMS/Vault per environment, key-id rotation support, rotate now, purge git history.

---

### C-04 — Live SMTP authorization code committed to the public repo
**CWE-798 · CONFIRMED**

`config/application.yml:26-27`
```yaml
username: lifenlong@foxmail.com
password: dirp…            # 16 chars, QQ/Foxmail auth code
```
Also present in git history (introduced `131d4eb1`, never removed). Validity not tested; treat as compromised — mail send-as, phishing, and password-reset abuse from a trusted mailbox.

**Remediation:** revoke the auth code immediately, inject via env/secret store, scrub history.

---

# 🟠 HIGH

### H-01 — Jasypt key hardcoded **and** encryption never actually used
**CWE-798 / CWE-312 · CONFIRMED**

`jasypt.encryptor.password: lili` at `config/application.yml:211`, `buyer:202`, `manager:180`, `seller:178`, `common:180`, `consumer:197`, `im:180`, test ymls `buyer:189` / `manager:189`, `deploy-api.yml:308`.
Grep count for `ENC(` in the whole repository: **0**. The encryptor is inert, so the hardcoded key protects nothing; any future `ENC()` would be trivially decryptable.

**Remediation:** remove Jasypt or adopt `ENC()` with the key supplied via env; rotate any value that was ever encrypted.

---

### H-02 — Settings API returns payment / OSS / SMS secrets in plaintext
**CWE-200 / CWE-522 · CONFIRMED**

`manager-api/src/main/java/cn/lili/controller/setting/SettingManagerController.java:85-87` (`GET /manager/setting/setting/get/{key}`) → `createSetting()` (`:119-170`) returns raw DTOs:
- `AlipayPaymentSetting.java:24` `privateKey`
- `WechatPaymentSetting.java:47,73` `apiclientKey`, `apiKey3`
- `UnionPaymentSetting.java:22` `unionPayKey`
- `OssSetting.java:45,66` `aliyunOSSAccessKeySecret`, `m_secretKey`
- `SmsSetting.java:49,53` `accessKeyId`, `accessSecret`

Only `@DemoSite` guards it; no field masking. Any manager with settings-read permission can exfiltrate all gateway/cloud credentials.

**Remediation:** write-only secret fields, return `****`, separate audited reveal endpoint with MFA.

---

### H-03 — Password hashes returned by API
**CWE-200 / CWE-522 · CONFIRMED**

`Member.java:37-38` — `private String password` in a `@Data` class with **no `@JsonIgnore`**; returned by `MemberServiceImpl.getUserInfo():118-128` → `GET /buyer/passport/member`. `AdminUser.java:28-29` has the same pattern.

**Impact:** BCrypt hashes leak to every authenticated caller (own account) and to any endpoint returning these entities; offline cracking.

**Remediation:** `@JsonProperty(access = WRITE_ONLY)` / `@JsonIgnore`, DTO projections.

---

### H-04 — Default password stored in plaintext at rest
**CWE-256 / CWE-916 · CONFIRMED**

`framework/src/main/java/cn/lili/modules/member/service/MemberService.java:32` — `DEFAULT_PASSWORD = "111111"`.
`MemberServiceImpl.java:257` — `member.setPassword(DEFAULT_PASSWORD)` in OAuth `autoRegister`, i.e. the literal string `111111` is written to `li_member.password` instead of a BCrypt hash; compared with `.equals()` at `:363,374`.

**Remediation:** generate a random unusable BCrypt hash on auto-register, force the init flow, migrate existing rows.

---

### H-05 — Swagger / Knife4j enabled unconditionally in production
**CWE-489 / CWE-200 · CONFIRMED**

`framework/src/main/java/cn/lili/common/swagger/Swagger2Config.java:24` `@EnableSwagger2WebMvc`, `:71-181` nine Dockets — no `@Profile` or `@ConditionalOnProperty`.
Docs paths are permitAll: `config/application.yml:158-164`, `buyer:150-156`, `manager:127-134`, `seller:124-132`, `common:127-133`, `consumer:144-151`, `im:126-134`.

**Impact:** complete admin/seller/buyer API inventory and models disclosed to anonymous users.

**Remediation:** `@Profile("!prod")` or `knife4j.production=true`; remove the ignored paths in prod.

---

### H-06 — PII + live OTP logged at INFO
**CWE-532 · CONFIRMED**

`framework/.../SmsUtilAliImplService.java:113` and `:115`
```java
log.info("接收手机：{},验证码：{}", mobile, code);
```
Phone number **and the valid OTP** go to console/file/Logstash. Also `MemberBuyerController.java:71` logs the QR session key, `WechatAccessTokenUtil.java:74` logs the WeChat access token.

**Remediation:** remove these statements, mask phone (`138****1234`), forbid logging codes/tokens (logback filter).

---

### H-07 — Order export dumps full PII and bypasses desensitization
**CWE-200 / CWE-359 · CONFIRMED**

`framework/.../order/serviceimpl/OrderServiceImpl.java:1234-1278` builds an XLSX with headers including **收件人 / 收件人手机号 / 详细地址** (`:1276-1278`) and writes raw consignee values.
Endpoints: `manager-api/.../OrderManagerController.java:66-69`, `seller-api/.../OrderStoreController.java:214-217` (store scoped at `OrderSearchParams.java:129`).

Jackson `@Sensitive` never applies to file export, so a manager with `sensitiveLevel=1` (masked in the UI) still exports every customer's real phone and address.

**Remediation:** apply the desensitizer to `OrderExportDetailDTO` for non-super roles; audit and rate-limit exports.

---

### H-08 — Desensitization is bypassable and has major coverage gaps
**CWE-200 / CWE-693 · CONFIRMED**

`framework/.../security/sensitive/SensitiveJsonSerializer.java:69-92`:
- `:74-76` — returns `false` when `authUser == null` → **any unauthenticated response is unmasked**.
- `:79-82` — STORE masked only when `sensitiveLevel == 2`; deployment sets `1` (`config/application.yml:231`, `deploy-api.yml:341`) → merchants see full customer PII.
- `:91` — BUYER always unmasked.

Coverage is only 15 annotations; `Order.java:98,101` (`consigneeName`, `consigneeMobile`) are **not** annotated; `AdminUser` is not covered. Regexes are no-ops on non-11-digit values (`SensitiveStrategy.java:26`).

**Remediation:** default-deny (mask unless explicitly privileged), annotate consignee fields, role-based field filters instead of request-context conditionals.

---

### H-09 — Weak shared DB/Redis/Druid credentials, no DB TLS
**CWE-521 / CWE-319 · CONFIRMED**

| Secret | Locations | Fingerprint |
|---|---|---|
| Redis password | `config:47`, `buyer:57`, `manager:38`, `seller:38`, `common:38`, `consumer:41`, `im:38` | `lili…` 8 |
| MySQL `root` | `config:77-78`, `buyer:77-78`, `manager:68-69`, `seller:68-69`, `common:68-69`, `consumer:71-72`, `im:68-69`, `deploy-api.yml:174-176` | `lili…` 8 |
| Druid console | `config:99-100`, `buyer:99-100`, `manager:90-91`, `seller:90-91`, `common:90-91`, `consumer:93-94`, `im:90-91`, `deploy:197-198` | `drui…` 5 |

Plus `useSSL=false&allowPublicKeyRetrieval=true` in every JDBC URL (e.g. `config/application.yml:76`) and plaintext ConfigMap (`deploy-api.yml:140-210`).

**Remediation:** unique high-entropy secrets per env (Vault/External Secrets), least-privilege DB users, `sslMode=VERIFY_IDENTITY`, remove `allowPublicKeyRetrieval`.

---

### H-10 — Spring Boot Admin: `admin/admin`, unauthenticated `/instances`, verbose health
**CWE-798 / CWE-306 · CONFIRMED**

`admin/src/main/resources/application.properties:8-9` `admin` / `admin`; `:5` exposure `*`; `:6` `health.show-details=always`.
`admin/src/main/java/cn/lili/admin/AdminApplication.java:44` `/instances**` `permitAll` (registration **and** listing), `:51` CSRF disabled. Client instances register to `http://127.0.0.1:8000` (`config:40`, `buyer:38`, `manager:31`, `seller:31`, `common:31`, `consumer:34`, `im:31`) without client credentials.

**Impact:** anonymous listing of every service instance and actuator URLs; unauthenticated instance registration can turn the admin server into an SSRF/polling pivot.

**Remediation:** strong unique password, authenticate + IP-restrict `/instances`, enable CSRF, `show-details: when-authorized`.

---

### H-11 — Tencent QQ LBS key/secret committed
**CWE-798 · CONFIRMED**

`config/application.yml:240-241` — key `4BYB…` (36), sk `zhNK…` (29); duplicated at `buyer:214-215`, `manager:197-198`, `seller:190-191`, `common:202-203`, `consumer:209-210`, `im:197-198`, test ymls `buyer:201-202` / `manager:239-240`. Used in the MD5 signature at `IpHelper.java:48`.

**Impact:** quota theft and geocoding/location abuse billed to the key owner.

**Remediation:** rotate in the Tencent console, restrict by IP/domain, inject via secret store.

---

# 🟡 MEDIUM

| ID | Finding | CWE | Evidence | Status |
|---|---|---|---|---|
| M-01 | Druid StatViewServlet `druid/druid` + `/druid/**` permitAll | 798/284 | `config:157`, `buyer:149`, `manager:126`, `seller:124`, `common:126`, `consumer:143`, `im:126`; no `StatViewServlet`/`ServletRegistrationBean` in code | **SUSPECTED** (console not registered by this code; if ops adds it → exposed) |
| M-02 | SQL statement logging enabled | 209/532 | `config/application.yml:117-120` `sql.show: true`; `buyer test:107-110`, `manager test:104-107` | CONFIRMED |
| M-03 | CSRF/frameOptions disabled, no HSTS/CSP, CORS `*` + credentials | 352/1021/693 | `Buyer:57,71`, `Manager:61,72`, `Store:67,81`, `Common:39,50`, `Im:39,50`; `SecurityBean.java:36-37` | CONFIRMED |
| M-04 | XXL-Job default `admin/111111` (MD5), empty access token, DB creds | 798/306 | `xxl-job/db/xxl_job.sql:233` `96e7…` = MD5("111111") (verified); `xxl-job/application.properties:55` empty token; `:26-28` `192.168.0.106` root/`lili…` | CONFIRMED |
| M-05 | Logs shipped over plaintext TCP to a public IP | 319 | `admin/.../application.properties:19` `106.124.130.167:4560`; `logback-spring.xml:41-53` | CONFIRMED |
| M-06 | SMS test mode on in deployment/DB → code always `111111` | 1188 | `deploy-api.yml:336`; `DB/version4.3to4.4.sql:167`; `SmsUtilAliImplService.java:111-113`; `README.md:38` | CONFIRMED |
| M-07 | Crypto misuse: MD5 password pre-hash, AES/ECB, `java.util.Random` | 327/330/338 | `StringUtils.java:30-48,56-64`; `MemberServiceImpl.java:168`; `AdminUserServiceImpl.java:208`; `PayKit.java:68-81` (Hutool default = AES/ECB/PKCS5); `Base64DecodeMultipartFile.java:28,33` | CONFIRMED |
| M-08 | Weak OTP controls: 6 digits, 300 s, no attempt limit, per-IP-only send cap | 330/307 | `CommonUtil.java:28-35`; `SmsUtilAliImplService.java:120`; `SmsController.java:33` | CONFIRMED |
| M-09 | Internal topology + test credentials committed | 200/798 | `buyer test:27,35,66-68,211-214` (192.168.0.116, `new-lili`); `manager test:32-34,63-65` (192.168.0.108:30306/30379); `deploy-api.yml:456` image `192.168.0.108:31320`; `config:244-253` | CONFIRMED |
| M-10 | Exception handler reflects raw message | 209 | `GlobalControllerExceptionHandler.java:80-84`, `:188` | CONFIRMED (limited reach) |
| M-11 | `anyRequest().permitAll()` on IM and common APIs | 306 | `ImSecurityConfig.java:43-45` (no JWT filter at all); `CommonSecurityConfig.java:41-45` | CONFIRMED |

---

# 🟢 LOW

| ID | Finding | CWE | Evidence |
|---|---|---|---|
| L-01 | `fail-on-empty-beans: false` serializes uninitialized beans as `{}` | 200 | `config:63-67`, `buyer:47-51`, `manager:54-58`, `seller:54-58`, `consumer:57-61`, `im:54-58`, `deploy:166-170` |
| L-02 | `JasyptUtil` demo `main` uses the literal string `"jasypt.encryptor.password"`; `decryptPwd` decrypts twice | 1188 | `JasyptUtil.java:33-34`, `:55-60` |
| L-03 | `Math.random()` used for uploaded-file names | 330 | `Base64DecodeMultipartFile.java:28,33` |
| L-04 | Public demo creds `admin/123456`, `13011111111/111111`; `isDemoSite` is not an auth control | 798/1188 | `README.md:40-45`; `DemoInterceptor.java:27-32`; `buyer:206`, `manager:184`, `seller:182`, `consumer:201`, `im:184` (external config overrides to `false` at `config:226`, `deploy:335`) |
| L-05 | No TLS at edge: no `server.ssl`, NodePorts 30887–30890, no Ingress/TLS | 319 | `deploy-api.yml:23,46,69,92` |
| L-06 | Secret files world-readable `0644`; `.git` present/public. `.idea/` is gitignored (`.gitignore:1,28`), **not tracked**, no passwords in `workspace.xml` | 732/538 | `ls -l config/application.yml deploy-api.yml` |
| L-07 | SBA client 2.6.6 vs Boot 2.4.10 version skew | — | `framework/pom.xml:380` vs `pom.xml:10` |
| L-08 | Duplicate `/actuator**` + `/actuator/**` entries | — | `config:126-127`, `buyer:126-127` |

---

## Secret inventory (redacted: first 4 chars + length)

| Secret | file:line | Fingerprint |
|---|---|---|
| SMTP auth code | `config/application.yml:27` | `dirp…` 16 (user `lifenlong@foxmail.com` `:26`) |
| SMTP (admin app) | `admin/.../application.properties:16` | `abcd…` 19 (placeholder-looking, still committed) |
| Redis | `config:47`, `buyer:57`, `manager:38`, `seller:38`, `common:38`, `consumer:41`, `im:38` | `lili…` 8 |
| MySQL root | `config:78`, `buyer:78`, `manager:69`, `seller:69`, `common:69`, `consumer:72`, `im:69`, `deploy:176` | `lili…` 8 |
| Druid console | `config:100`, `buyer:100`, `manager:91`, `seller:91`, `common:91`, `consumer:94`, `im:91`, `deploy:198` | `drui…` 5 |
| Jasypt key | `config:211`, `buyer:202`, `manager:180`, `seller:178`, `common:180`, `consumer:197`, `im:180`, `deploy:308` | `lili…` 4 |
| JWT HMAC key | `SecretKeyUtil.java:19,25` | `cuAi…` 44 (base64) |
| QQ LBS key / sk | `config:240-241` + 6 modules | `4BYB…` 36 / `zhNK…` 29 |
| SBA server creds | `admin/.../application.properties:8-9` | `admi…` 5 / `admi…` 5 |
| XXL-Job token | `xxl-job/application.properties:55` | **empty** |
| XXL-Job admin hash | `xxl-job/db/xxl_job.sql:233` | `96e7…` 32 = MD5("111111") |
| Aliyun SMS | `DB/version4.3to4.4.sql:167` | `test` / `test` (placeholder) |

**Not present in the repo** (no hardcoded values found): Alipay/WeChat/UnionPay private keys and certs, OSS/MinIO/COS/OBS access keys, generic map keys, kuaidi100 key (only DTO fields `LogisticsSetting.java:42,46`). They are stored plaintext in `li_setting` and exposed via **H-02**.

## Git history
`git log -p --all` shows **no private keys or certificates** ever committed (no `BEGIN PRIVATE KEY`, no `MIIE…`). The SMTP auth code was introduced in `131d4eb1` and remains in HEAD; the JWT key and `admin/admin` came in `bf8f8d93`. **No secret was ever removed**, so rotation must be followed by a history purge.

## Limitations
- Actuator coverage/shutdown reachability is inferred from Boot 2.4.10 defaults (no override in repo); live confirmation needs a running instance.
- Druid console presence is deployment-dependent (**M-01**).
- SMTP/Redis/LBS credential validity was **not** tested (read-only, no auth attempts).
- No dynamic scanning performed.

**Top 3 actions:** (1) remove `code.equals("0")` and disable test mode; (2) lock down `/actuator/**`; (3) revoke the SMTP code, rotate JWT/LBS/infra secrets, and purge the public history.