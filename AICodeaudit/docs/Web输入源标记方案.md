# SAST 发现的 Web 输入源标记方案（TODO-138）

## 1. 背景与问题

SAST 扫出大量 finding，漏洞识别（AI 审计/人工确认/PoC）未对全量执行，无法决定先审哪一批。
本方案给 finding 增加「外部输入可达性」标记维度：污点数据源自 Web 输入（攻击者可控）的漏洞优先捞出。

**口径修正（需求源头）**：Web 输入源不只是 GET 参数与 POST body——**HTTP Header、Cookie、路径变量、文件上传同样是攻击者可控输入源**，必须一等对待。

### 各语言引擎现状诊断（2026-10-15 实测核验）

| 语言 | header 类是否识别为污点源 | 细档标签 | 问题 |
|---|---|---|---|
| Java（scan-orch INTERNAL_FAST） | 是（`@RequestHeader`/`getHeader(s)`/`getCookies` 等在 `WebFrameworkTaintSourceCollector` 目录内，命中 webSources ⇒ `SourceKind.WEB_REQUEST`） | 无（压平为变量名→类型） | 无 header/param 区分标签；`TaintSource.SourceType` 枚举（含 HTTP_HEADER/COOKIE）是零消费者死代码 |
| PHP（php-analysis-worker） | 部分（`$_SERVER` 整体粗粒度、Symfony `->headers` bag 命中源表） | 无 | **`taxonomyFromOrigin` 只认 `_get/_post/_request/_cookie/->query(/->input(`——`$_SERVER`、`->headers`、`->cookies` 落 UNKNOWN（base 20，比 WEB_REQUEST 的 50 低 30 分）**；`getallheaders()`/`apache_request_headers()` 完全未识别为源 |
| Go | 是（`.header.get(`/`.getheader(`） | 无 | 裸 `io.ReadAll(r.Body)` 不是源 |
| JS/Node | 是（`req.headers` 命中正则） | 无 | Koa 裸 `ctx.headers`/`ctx.header` 不在正则（弱覆盖）；multer `req.file(s)` 不在源表 |
| C# | 是（`Request.Headers`/`[FromHeader]`/Headers 属性名/classic ASP ServerVariables） | 无 | 无 sourceKind 概念（标记无数据） |

标记的数据基础大多已在（Java chains[].sourceKind、Go evidence attributes.sourceKind、Node scoring.sourceKind、PHP entryReach），缺的是：PHP taxonomy bug（会把 header 类 finding 标错档）、各语言细档类别、finding 级聚合字段与列表筛选/徽标。

## 2. 口径定义

**Web 输入源** = 攻击者可控的 HTTP 请求面：查询参数、路径变量、请求体、Header、Cookie、文件上传（multipart）。文件上传归 WEB 档（细档 FILE_UPLOAD）。

**finding 级标记五态**（用户「发现输入源/非发现输入源」两分类的工程化展开）：

| 标记 | 判定 | 展示 |
|---|---|---|
| `WEB` | 任一链 sourceKind ∈ {WEB_REQUEST, FILE_UPLOAD} | 蓝「Web 输入源」 |
| `OTHER_SOURCE` | 链闭合但源非 web（RPC/MQ/SCHEDULED/DESERIALIZATION/ENV_CONFIG） | 青「其他输入源」 |
| `UNKNOWN` | sourceKind ∈ {UNKNOWN, ASSUMED_ALL_PARAMS} 或无链/截断 | 灰「未发现输入源」（**未发现 ≠ 不存在**） |
| `NOT_APPLICABLE` | 非污点型规则（弱加密、硬编码等） | 不显示徽标 |

Java INTERNAL_FAST 兜底：chains 无 sourceKind 时读 scoreBreakdown.basePercent（50→WEB、45→WEB）。
PHP 交叉佐证：entryReach.entryType ∈ {controller, route}。

## 3. 设计

### 3.1 统一细档词表（S2 前置）

复活扩展 `TaintSource.SourceType`（backend-scan-orch `audit/taint/TaintSource.java`，现零消费者）：补 `PATH_VARIABLE`、`FILE_UPLOAD`、`SERVER_META` 三值。终值集：HTTP_PARAMETER / HTTP_BODY / HTTP_HEADER / COOKIE / PATH_VARIABLE / FILE_UPLOAD / SERVER_META / ENVIRONMENT_VARIABLE / CONFIG_FILE / DATABASE_INPUT / EXTERNAL_API_INPUT / FILE_INPUT / OTHER。
sourceKind（WEB_REQUEST 等粗档）保留不动，sourceCategory 为正交细档。

### 3.2 S1：PHP worker 修复（先做，独立可验）

1. `TaintRules.php`：源表新增 `getallheaders`、`apache_request_headers`；`$_SERVER` 保持数组级粗粒度（HTTP_* 前缀细化留 P1，避免漏报）。
2. `TaintEngine.php` `taxonomyFromOrigin`：`_server`、`->headers`、`->cookies`（bag）、`getallheaders` → WEB_REQUEST(base 50)。
3. `taxonomyFromOrigin` 输出新增 `category` 细档（header/cookie/param/body/upload/server），随 finding.scoring 透出 envelope。

### 3.3 S2：Java sourceCategory 透传

1. `WebFrameworkTaintSourceCollector` 返回结构升级为带 category（保留旧签名重载兼容）。映射表：
   - @RequestParam/@MatrixVariable→HTTP_PARAMETER；@PathVariable→PATH_VARIABLE；@RequestBody/getInputStream/getReader→HTTP_BODY
   - @RequestHeader/getHeader(s)/getDateHeader/getIntHeader/getHeaderValues→HTTP_HEADER；@CookieValue/getCookies→COOKIE
   - @RequestPart/getPart(s)/MultipartFile.getOriginalFilename→FILE_UPLOAD；getQueryString→SERVER_META；隐式 handler 简单类型形参→HTTP_PARAMETER
2. 透传链：`DefaultCodeParser.collectWebInputTaintSources` → `CPGFlowService`（V1/V2）→ `V2TaintSourceInitializer` → `CPGGraph.sourceCategories` → `StainTrackingEngineV2` → `ChainTrace` → `TaintConfidencePolicy.ChainSnapshot.toMap` 新增 `chains[i].sourceCategories`（向后兼容新增字段）。
3. `SourceClassifier` 的 WEB_REQUEST 判定不动。

### 3.4 S3：Go / Node / C# 补齐

- **Go** `analyzer.go`：webSourceIndicators 补裸 body 读取（`readall(`+`.body` 组合）；sourceOrigin 输出 category 映射（.header.get→HEADER、.cookie→COOKIE、query/param/path/form→PARAM、bind/readall-body→BODY、formfile/multipart→UPLOAD）。
- **Node** `pipeline.js`：正则扩 `ctx.headers`/`ctx.header`；REQ_SOURCE_PROPS 补 `req.file`/`req.files`；输出 category。
- **C#** `TaintEngine.cs`/`CompilationTaintEngine.cs`：输出 scoring.sourceKind（aspnet_request 命中→WEB_REQUEST）+ sourceCategory。Specs yml 不改。

### 3.5 S4：finding 级标记（查询侧聚合 + API + 前端）

1. 聚合落点：`VulnerabilityServiceImpl` 逐行解析 evidence 处按 §2 五态计算。
2. `VulnerabilityDTO` 新增 `inputSourceMark` + `inputSourceDetail`（细档类别集合 + 代表源签名）。
3. 列表 API：filter 参数 `inputSourceMark`；默认排序 severity 主序、同级内 WEB 优先，提供「输入源优先」切换；仅筛选激活时计算聚合（性能护栏），P1 持久化。
4. 前端：`defectFilters.ts` 加 `inputSourceMark` 维度 + 快捷 chip「有 Web 输入源」；列表徽标复用 TODO-135 色板；详情「输入源判定」卡（档位+细档 chips+数据来源+「未发现 ≠ 不存在」注记）；导出加标记列与口径脚注。

## 4. 测试计划

| 层 | 用例 |
|---|---|
| PHP | `getallheaders()` 产源；`$_SERVER['HTTP_X']`→WEB_REQUEST（bug 回归）；`->headers->get()`→WEB_REQUEST；`$_FILES[...]['tmp_name']` 仍判净 |
| Java | collector 类别映射全表；ChainSnapshot.toMap 含 sourceCategories；聚合规则（任一 WEB→WEB；全 DESERIALIZATION→OTHER_SOURCE；ASSUMED→UNKNOWN；非污点规则→NA）；762 例基线回归 |
| Go | `.Header.Get` 回归；`io.ReadAll(r.Body)` 新增源 |
| Node | `req.headers`→WEB+HEADER；`ctx.headers` 新增 |
| C# | `[FromHeader]`→WEB_REQUEST+HEADER |
| 前端 | tsc + E2E：徽标渲染、筛选、详情卡、导出列 |

## 5. 分期实施

S0 方案文档+台账 → S1 PHP → S2 Java ∥ S3 Go/Node/C# → S4 聚合/前端 → S5 回归+台账回写。

## 6. 风险与依赖

- worker 侧改动需重部署+重扫才惠及存量 finding；存量按旧证据计算标记（PHP 修复前 UNKNOWN 档保留）。
- Java collector 返回结构升级触碰 CPGFlowService V1/V2 两条路径——保留旧重载防回归。
- 工作区有 158 文件无关在途改动，提交沿用 TODO-137 的 git 底层命令外科手术式暂存（只含本任务 hunks）。

## 7. P1 遗留（本批不做）

类别直接可筛、扫描期持久化标记列、`$_SERVER` HTTP_* 前缀细化、建图期 entryType 标注（搭 TODO-135 P1 重扫窗口）。

## 8. 实施记录（2026-10-15）

**S1 PHP**（php-analysis-worker）：`TaintRules.php` SOURCE_FUNCTIONS 增 `getallheaders`/`apache_request_headers`；`TaintEngine.php` `taxonomyFromOrigin` 重写——header 族（getallheaders/`->headers`/user_agent/`$_SERVER`+`http_`）判 WEB_REQUEST+HTTP_HEADER，新增 COOKIE/HTTP_BODY/SERVER_META/HTTP_PARAMETER 细档输出，ThinkPHP `param()` 先于 `->request` 接收者模式判参数档；`scoreWithHops` 落 `sourceCategory`。
验证：`HeaderSourceTaxonomyTest` 4 用例（$_SERVER HTTP_*/getallheaders/Symfony headers bag → WEB_REQUEST+HTTP_HEADER；$_GET → HTTP_PARAMETER）+ 全量 225 例全绿。

**S2 Java**（backend-scan-orch）：`TaintSource.SourceType` 补 PATH_VARIABLE/FILE_UPLOAD/SERVER_META；`WebFrameworkTaintSourceCollector` 新增 `collectCategories` 双重载 + 注解/读方法类别映射表 + `categoryOfWebRead`（旧 `collect` 签名不变，内部经 `collectInto` 统一）；透传链 `CodeParser#collectWebInputTaintSourceCategories`（default 方法）→ `DefaultCodeParser`（复用解析上下文缓存）→ `V2TaintSourceInitializer.InitialSourceResult.sourceCategories` → `CPGGraph.sourceCategories` → `StainTrackingEngineV2`（多跳链首/单方法链/诊断三镜像点）→ `ChainTrace` → `TaintConfidencePolicy.ChainSnapshot.toMap` 落 `chains[i].sourceCategories`；`SingleMethodTaintAnalyzer.Result` 带 sourceCategories。
验证：`WebFrameworkTaintSourceCollectorCategoriesTest` 4 用例（注解全表/Servlet API 读/旧 collect 行为不变/DefaultCodeParser 覆盖）+ 污点相关既有 29 例绿。

**S3 Go/Node/C#**：
- Go：`analyzer.go` 新增 `bodyReadSourceCall`（`readall(`+`.body` 组合，裸 `io.ReadAll(r.Body)` 补源）+ `classifySourceCategory`（header/cookie/path/upload/body/param 映射）+ `classifySource` 归 WEB_REQUEST + evidence attributes 落 `sourceCategory`。`source_category_test.go` 4 用例绿，`internal/analyzer` 全量绿。
- Node：`pipeline.js` 正则扩 `ctx.headers|ctx.header` 与 `req.cookies`；multer `req.file(s)` 经 handler `nativeUpload` 别名覆盖（**项目中间件自定义同名属性时以项目证据优先**——保住 `req.file = path.basename(...)` 的 SANITIZED 语义，该语义被首轮实现破坏后修正）；`propToCategory`/`exprSourceCategory`/`sourceCategoryOf` 细档推导（声明扫描记录变量别名 category）；finding 与 scoreBreakdown 落 `sourceCategory`。fixture `header-source` + 测试（HTTP_HEADER/COOKIE/FILE_UPLOAD 三路）绿，npm test 全量绿。
- C#：`FactsDocument.cs` `InferSourceCategory`（headers/cookies/frombody/fromroute/upload/servervariables/query 模式）+ finding/breakdown 落 `sourceCategory`；`TaintEngine.cs` 传 `src.Expr`、`CompilationTaintEngine.cs` 传 sink 语句文本作推断输入。dotnet build 0 错（测试运行器环境不可用，存量限制）。

**S4 标记聚合 + 前端**：
- `VulnerabilityServiceImpl.enrichTaintPathStats` 聚合 `resolveInputSourceMark`：链级 sourceKind > breakdown.sourceKind（PHP/Node/C#/JavaDeep）> basePercent 档位兜底（50/45）> PHP entryReach.entryType∈{controller,route} 交叉佐证；非污点型规则标 NOT_APPLICABLE；`VulnerabilityDTO` 增 `inputSourceMark`/`inputSourceCategories`；链级 brief 透传 sourceKind/sourceCategories。聚合单测 7 用例绿。
- 前端：`defectFilters.ts` 增 `inputSourceMark` 筛选维度 + `INPUT_SOURCE_MARK_META`/类别中文标签共享口径；`defectListPreferences.ts` 登记列/高级筛选/快捷筛选（「有 Web 输入源」）三键（v2 隐藏式偏好，存量用户自动浮出）；列表「输入源」列徽标（含类别明细 tooltip + 口径 Popover）；默认排序 severity 降序、同级内 WEB 优先；展开行「输入源判定」卡（含「未发现 ≠ 不存在」注记）；DefectAudit 列表同款徽标列；CSV 导出增「输入源」列（xlsx 走后端导出不带）。tsc 零错 + vite build 过。

**回归**：scan-orch 全量 776 例仅 4 例红（chain 黄金×2、C#/Node worker 门禁×2——与 TODO-137 台账登记的存量基线完全一致，零新增红）；PHP 225 绿；Node npm test 绿；Go analyzer 绿（`internal/model` 契约漂移为 contracts fixture 与 Go model 的存量不同步，与本任务无关，另流在途）。

**残留**：①worker 侧改动需重部署+重扫才惠及存量 finding（存量按旧证据聚合，PHP 修复前 UNKNOWN 档保留）；②浏览器 E2E 截图留档待验证环境；③「输入源优先」排序为默认值、无独立切换开关（排序偏好另立项）。
