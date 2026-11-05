# 各语言 Web 输入源(source)判定:调研记录

> 本文是**调研记录**,不含任何行为变更。范围:六语言轨(Java/PHP/Node/Python/Go/C#)的
> web 输入源判定机制 + EntryPatrol 平行入口体系,聚焦误报/漏报机理与跨语言不一致。
> 与《Source分类过宽-前期调研.md》(Java 轨 M1/M2 机理)衔接:该文是本议题的 Java 子集。
> 所有行号以 2026-11-03 工作区为准;路径缩写:`SO`=backend-scan-orch,`JW`=java-analysis-worker,
> `PW`=php-analysis-worker,`NW`=node-analysis-worker,`PY`=python-analysis-worker,
> `GW`=go-analysis-worker,`CS`=csharp-analysis-worker,`BK`=backend(相对 AICodeaudit/)。

## 0. 结论速览

- **四种判定范式并存**:AST 注解/类型收集(Java)、超全局+方法名白名单(PHP)、属性链前缀文本匹配
  (Python)、调用文本指示器子串(Go)、文本正则+首参播种(Node)、yml 子串+特性种子(C#)。
  精度大致 Java > PHP ≈ Go > C# > Node ≈ Python,但**漏报最重的是 Python(Node 解构/别名次之)**。
- **同型误报横跨四语言**:"名字撞车即源"(Node req/ctx 命名、PHP `$request` 接收者、C# `Item`
  索引器、Go `.query(` 子串、Python 任意 `request` 对象)。
- **同型漏报横跨全部语言**:模型绑定对象整体不标污(Go ShouldBind/ C# 无特性 action 参数 /
  Python FastAPI 参数注入 / Node Nest 装饰器);WebSocket/GraphQL/gRPC 各语言均零覆盖。
- **档位/语义契约缺失**:basePercent 与 ASSUMED_ALL_PARAMS 封顶语义只有 Java/Go 对齐;PHP 有
  base 仅展示;Node/C#/Python 无 base 或事后推断。
- **EntryPatrol 语言断崖**:PHP 归一器未接线、Python 无提取器——两种语言入口清单恒空。

## 1. 总体格局:六轨四范式

| 语言/轨道 | 判定范式 | 核心实现 | 成熟度一句话 |
|---|---|---|---|
| Java(SO) | AST 注解/类型/读方法三路收集 + 链首 8 档分类 | `SO/.../audit/parser/parser/WebFrameworkTaintSourceCollector.java:326-364`;`SO/.../audit/cpg/taintv2/SourceClassifier.java:139-186` | 最完备(Spring/JAX-RS/Struts/Netty/Vert.x/Solon/JFinal);但 JW 行级是独立第二口径 |
| PHP(PW) | AST + 超全局数组粗粒度 + 框架"接收者名×字面方法名"白名单 | `PW/src/Taint/TaintRules.php:19-47`;`PW/src/Taint/TaintEngine.php:3287-3361` | 中;Laravel/ThinkPHP/CI3/CI4/Symfony/Yii 可命中,靠名字巧合 |
| Node(NW) | 文本正则 + handler 首参整体播种 + 项目级 req 属性表 | `NW/src/pipeline.js:920-961`、`:1058-1061` | 弱;非 TS 项目整条链是正则,任何 `req.query` 字样即源 |
| Python(PY) | 属性链前缀纯文本匹配(链首必须字面 `request`) | `PY/src/rules/sinks.py:179-203`;`PY/src/taint/engine.py:505-519` | 弱;函数参数完全不播种,FastAPI 参数注入整体缺失 |
| Go(GW) | 调用文本指示器(去空格小写子串)+ 签名兜底 | `GW/internal/analyzer/analyzer.go:2899-2905`;`GW/internal/analyzer/confidence.go:40-50` | 中;分档体系最完整(与 Java taxonomy 对齐有 `taxonomy_test.go`) |
| C#(CS) | yml 子串 pattern + From\* 特性/类型子串/Razor 约定种子 + 属性名白名单 | `CS/Specs/sources-sinks-sanitizers.yml:1-21`;`CS/Taint/CompilationTaintEngine.cs:288-329` | 中偏弱;IL 行级路径退化为"文件内出现过 `Request.` 字样即 CANDIDATE"(`CS/Taint/TaintEngine.cs:199-226`) |

平行体系 EntryPatrol:入口判定**不在 prompt 里**,在扫描期静态提取器(§8)。

## 2. Java 轨

### 2.1 机制(三层 + worker 行级第二口径)

- `WebFrameworkTaintSourceCollector.collectInto`(SO,行 326-364)按序跑 5 类收集器:
  1. 注解形参(462-484):`WEB_BINDING_PARAM_ANNOTATIONS`(45-62)= Spring 8 个 + JAX-RS 7 个
     (javax/jakarta 双包);Solon `@Param/@Body` 靠 import 表 FQN 判定(491-506,防 MyBatis/Retrofit 撞名)。
  2. 隐式 handler 参数(537-561):守卫 = handler 注解 / Solon `@Mapping` / **Servlet 签名兜底**
     (`hasServletStyleParameter` 564-571);通过后无注解参数按"简单可绑定类型或非框架载体类型"
     记 HTTP_PARAMETER——含无注解 POJO binding(注释 525-535);框架注入/上下文型排除(139-174)。
  3. Struts2(583-630):`*Action` 后缀 / extends ActionSupport / 实现 Aware 接口即动作类(633-656);
     setter 记源 + 非 setter 方法播种 getter 伪源(592-613)。
  4. Netty(672-694):`channelRead/messageReceived` 且首参 `ChannelHandlerContext`,其余形参 HTTP_BODY。
  5. 方法体内 Web 读(781-893):`WEB_INPUT_READ_METHODS`(179-206)含 Servlet/Vert.x/JFinal 读方法;
     实参递归穿透(H12:`readValue(request.getInputStream(), Dto.class)`,1007-1018);
     请求包装器构造吞入(949-978)与内联实参接收者(370-394)两套启发。
  - 细档映射(TODO-138):绑定注解→`WEB_BINDING_ANNOTATION_CATEGORIES`(212-234),
    读方法→`WEB_READ_METHOD_CATEGORIES`(239-265)。
- `SourceClassifier.classify`(SO/taintv2,139-186)分档优先级:webSources→WEB_REQUEST;
  MultipartFile/Part/FileItem 形参→FILE_UPLOAD;请求载体形参→WEB_REQUEST(221-237);
  框架包 marker(MQ→RPC→SCHEDULED→DESERIALIZATION→WEB_REQUEST,189-206);
  否则**类源码文本 contains 内置 marker**(59-69,@WebServlet/@Path/Struts/Netty/…)。
- 全参回退触发点:`SourceClassifier` 182-185(assumed/ASSUMED);
  `SingleMethodTaintAnalyzer.analyzeCore`(SO/taint,96-128)——识别型入口(RPC/MQ/SCHEDULED/
  DESERIALIZATION)全参污点**不降信可 PROVEN**(109-114),Web 场景全参污点置 assumed;
  `V2TaintSourceInitializer.applyChainEntrySources`(SO/taintv2,200-241)链首回退;
  V1 `CPGFlowService`(SO,200-222)首跳 `incoming==null` 全参标污。
- PROVEN 门:`TaintEvidenceVerdictPolicy.resolveFinal`(SO/taint,35-54)——assumed 只能
  CANDIDATE/INCONCLUSIVE,不能 PROVEN 也不能权威否定。基础分 `TaintConfidencePolicy.entryBasePercent`
  (281-295):WEB 50/FILE_UPLOAD 45/RPC/MQ/SCHEDULED/DESER 35/ASSUMED 30/UNKNOWN 20。
- JW 行级独立口径:`isMappingAnnotation`(5283-5300)+ `isWebEntryAnnotation`(5308-5329)+
  `classifySourceParameter`(1497-1519,含 FRAMEWORK_HANDLER_BINDING 全参档)+
  `defaultSourcePatterns`(6779-6809)。

### 2.2 误报(FP)

1. **类级文本 marker 误伤**:类内任一处出现 `ObjectInputStream` → 该类所有链首方法判
   DESERIALIZATION,全参权威污点可 PROVEN(SourceClassifier 159-181);JW `line.contains("@Request")`
   同病(5312-5314),且类级 `@RequestMapping` 注解行被**下一个任意方法声明消费**(909-929)。
2. **Servlet 签名兜底过宽**:任何带 `HttpServletRequest` 形参的 util/private helper 的无注解
   参数也被记 HTTP_PARAMETER(收集器 539-543,混淆构建刻意放宽的代价)。
3. **Struts 类名约定**:`XxxAction` 非 Struts 类的 public setter 记源、类内所有非 setter 方法
   播种 getter 伪源(616-629、598-613)。
4. **内联实参接收者整对象标污**:`dao.query(request.getParameter("id"))` 把 `dao` 字段本身记源
   (370-394),叠加 key 正则 `.*\bdao\b.*`(SingleMethodTaintAnalyzer 519-528)。
5. 收集器 `findMatchingMethod` 按名+参数个数 loose 匹配,重载可能记错目标(396-431)。

### 2.3 漏报(FN)

1. **WebSocket/STOMP/GraphQL 零覆盖**(SO+JW grep 无 `ServerEndpoint|MessageMapping|graphql`)。
2. `getAttribute` 不在读方法表(179-206)——filter/interceptor 注入 attribute 链路漏。
3. 自定义 `HandlerMethodArgumentResolver`(`@LoginUser UserVO`)、HttpServletRequestWrapper
   继承链注入形态无通用机制(仅"构造吞入"启发 949-978)。
4. 未注解 `MultipartFile` 形参被 `org.springframework.` 前缀排除(729-737),收集器不记;
   仅链首/单方法路径有 FILE_UPLOAD 档补救,V1 非首跳无兜底。
5. 跨跳下标传递不可靠:docs/bug-taint-source-first-hop-only.md §0.1/§5.1;
   V2 中段空 crossHopState 回退链首(docs/taint-tracking-v2-defects.md D2/D3,已修但只到 CANDIDATE)。

## 3. PHP 轨

### 3.1 机制

- 超全局 6 种全覆盖(`TaintRules.php:19`):`_get/_post/_request/_cookie/_files/_server`
  任意下标即污点(数组粗粒度);唯一例外 `$_FILES[x]['tmp_name']` 判净(TaintEngine 3863-3871)。
- 框架 Request 封装:`REQUEST_VAR_METHODS`(TaintRules 28-32)按**接收者变量名后缀**
  `$request/->request/request()` 三形态 × 字面方法名族(Laravel/ThinkPHP/CI 合并);
  Symfony bag 后缀 × 方法(TaintRules 38-41);全局函数(TaintRules 47)带**文件级遮蔽防护**
  (项目自定义同名函数且非框架 helper 文件时降级,TaintEngine 3904-3913)。
- php://input 只认 `file_get_contents('php://input')` 字面量首参(TaintEngine 2316-2322)。
- header 分类学(TODO-138,`taxonomyFromOrigin` 3237-3283):按 origin 文本关键词顺序分
  HTTP_HEADER/COOKIE/HTTP_PARAMETER/HTTP_BODY/SERVER_META/FILE_UPLOAD/DESERIALIZATION;
  `$_SERVER['HTTP_*']` 才分 HTTP_HEADER 档,但污点本身全量(召回优先取舍,3266-3270)。

### 3.2 误报

1. 任何名为 `$request` 的变量(自建 DTO)调 `->get()/->input()/->all()` 判源——无类型校验
   (TaintRules 28-32 + TaintEngine 3342-3351)。
2. `$_SERVER` 全键污点:DOCUMENT_ROOT 等服务端控制键按 WEB_REQUEST(50)计(3266-3270)。

### 3.3 漏报

1. **CLI 输入全缺**:无 STDIN/`fgets(STDIN)`/`$argv`/`filter_input`/`$HTTP_RAW_POST_DATA`。
2. 变量名不匹配即漏:`$req->input()`;Laravel `$request->json('k')` 直接调用形态不在表
   (只有 `->json` bag 后缀形态);动态方法名非字面量不解析(3302-3310)。
3. Swoole `onRequest`、微服务 RPC handler 入参无专门档(落 UNKNOWN base 20)。

## 4. Node 轨

### 4.1 机制(全部在 `NW/src/pipeline.js`,文本/正则 + TS AST 双路径)

- handler 首参**整体播种**为 9 档污点源,不看参数名(920-961);multer `req.file(s)` 默认播种
  (933-941);TS 路径认 `app|router.(get|post|…|use|all)` + 匿名回调(547-580);
  **文本兜底 `markHandlersFromText`(582-590):首参名 `req|ctx|request` + 文件文本含框架字样即 handler**。
- 正则兜底(1058-1061):任何表达式文本命中 `\b(req|request).(query|body|params|headers|cookie|cookies)`
  或 `\bctx.(…)` 即注入全部 HTTP 档——不限 handler、不限语境。
- req 透传:文本兜底 + 跨函数 PARAM 链(1473-1477)+ 中间件 req 属性**项目级全局表**
  (`collectReqPropertyTaint` 1101-1124,三遍注入,带 SANITIZED 跟踪)+ 闭包捕获种子(287-312)。
- ASSUMED_ALL_PARAMS:跨函数链第 0 跳实参无 HTTP 档时 verdict 封顶 CANDIDATE(1475-1477、1511-1513)。

### 4.2 误报

1. `markHandlersFromText` 参数名撞车即 handler 即源(582-590)——与 Java M2 同型但更宽。
2. 正则兜底不限语境:测试代码、mock、任何叫 req/ctx 的变量成员访问即污点(1058-1061)。
3. **Koa `ctx.body` 是响应体却被播种为源键**(928,handler 首参是 ctx)。
4. 中间件属性表项目级全局:`req.cmd = req.query.q` 出现一次,全项目所有函数的 `req.cmd` 都污。

### 4.3 漏报

1. **解构赋值不支持**:`const {a} = req.query` 不匹配单标识符正则(1008)——PHP 反而支持解构
   (TaintEngine 2654-2662)。
2. 参数改名 `r` 后 `r.query.q` 不命中正则;调用边可解析时靠 PARAM 链补,边断即漏。
3. `req.signedCookies` 不命中(正则要求 `.` 后紧跟 cookie,1058)。
4. gRPC/Nest 装饰器参数无源机制;Fastify `request.raw` 不覆盖。

## 5. Python 轨

### 5.1 机制

- 属性链前缀表(`sinks.py:179-203`):Flask `request.args/form/values/json/data/get_data/
  get_json/files/cookies/headers`;Django `request.GET/POST/body/COOKIES/META`;
  FastAPI 仅 `query_params/path_params/query` 三链;`sys.argv`(CLI_ARG)。
- 匹配为**纯文本链 equals/startswith**(engine 505-519),不解析 import 别名。
- handler 识别:装饰器路由(engine 265-301,框架名按对象名含 app/flask/router/api 猜)+ Django
  首参**字面名 `request`**(303-315)。
- **round2 真实分析对每个函数传空参数污点**(engine 1084-1087,已核)——函数参数注入零种子。

### 5.2 误报

1. 任何名为 `request` 的对象(非 HTTP)命中前缀即记源(engine 184-195)。
2. 非 handler/非入口函数内 `request.*` 链同样记源出 PROVEN(引擎不校验入口,1083-1088)。

### 5.3 漏报(全语言最重)

1. **FastAPI/Django 函数参数注入整体缺失**:`def read_item(q: str)`、Pydantic 模型、`Request`
   形参、dataclass body 均不种子(1084-1087)。
2. import 别名(`from flask import request as req`)、形参名非 `request`、`flask.request.args`
   全限定形式全漏(184-195、307)。
3. FastAPI Request 对象的 headers/cookies/body 链未列(仅 3 链,sinks.py 198-200)。
4. 自定义 wrapper、middleware、grpc/graphql 无处理。

## 6. Go 轨

### 6.1 机制

- 调用文本指示器(`analyzer.go:2899-2905`):`.query(`、`.formvalue(`、`.postformvalue(`、
  `.pathvalue(`、`.header.get(`、`.cookie(`、`.param(`、`.postform(`、`.bind(`、`.shouldbind`、
  echo `.queryparam(`、beego `.getstring(` 等,去空格小写子串匹配(1870-1878);echo/beego 为
  TODO-187 后补(2897-2898 注释)。
- `r.Body` 裸读:`readall(` 与 `.body` 同现才算(2931-2935,TODO-138 补齐)。
- 其它源目录:文件上传/ENV/RPC/MQ/SCHEDULED/DESERIALIZATION(2907-2929)。
- 分档最完整(`confidence.go:6-33`):8 档 + basePercent,与 Java taxonomy 对齐
  (`taxonomy_test.go:5/28/74`);ASSUMED_ALL_PARAMS 封顶 CANDIDATE 永不 PROVEN
  (`verdict.go:36-42`,回归 taint_v2_test.go:119-165)。
- 签名兜底 `hasWebHandlerSignature`(3015-3026):签名含 `http.Request/gin.Context/echo.Context/
  fiber.Ctx` 时函数内不可归类源升 WEB_REQUEST(3009-3011)——不含 `context.Context`、beego、fasthttp。

### 6.2 误报

1. 指示器子串:任何 receiver 上名为 `.Query(/.Param(/.Bind(` 的方法(ORM/DB 查询包装)当 Web 源。
2. 签名兜底把含 `http.Request` 形参的任意内部工具函数内的源升为 WEB 50 档(3009-3011)。
3. 未解析调用"任一实参污→返回值污"+接收者透传偏保守(1698-1712)。

### 6.3 漏报

1. **binding 模型对象整体漏**:`c.ShouldBindJSON(&payload)` 是源但污点挂返回值 `err`,
   `payload.Name` 流到 sink 漏判(赋值只污 LHS,1330-1376)。
2. `r.Form/r.PostForm` 字段直读不识别(只有 `.FormValue(` 方法形态)。
3. gRPC handler 参数不种子;middleware 解析后放 context 的输入无 `context.Context` 值追踪。
4. echo/beego 无回归 fixture(TODO-187 只补了指示器)。

## 7. C# 轨

### 7.1 机制

- Spec(`sources-sinks-sanitizers.yml:1-21`):两组**纯子串** pattern(`"Request."`、
  `"[FromQuery]"` 等);**无 `[FromForm]`、IFormFile**;frameworkEntries 只声明未消费。
- 编译期引擎(唯一 PROVEN 来源,`AnalysisPipeline.cs:41-50`)参数种子三类
  (`CompilationTaintEngine.cs:288-329`):① 形参类型名含子串 `HttpRequest/HttpContext`;
  ② `[From*]` 特性(按特性类名子串);③ Razor `OnGet/OnPost*` 命名约定的**全部简单类型形参**
  (317-321)。
- 属性源 `IsSource`(786-805):yml pattern 或**属性名白名单
  `Query/Form/Headers/Cookies/Item/QueryString`**(802,已核)。
- 行级 IL 路径:文件级 sourceHits 兜底——sink 行无数据流但文件内此前任意行出现过源 pattern
  即报 CANDIDATE(`TaintEngine.cs:199-226`)。
- sourceKind/细档是**事后文本推断**(`FactsDocument.cs:106-151`),非跟踪。

### 7.2 误报

1. **属性名 `Item`**:C# 任意索引器访问(`dict["k"]`、`Configuration["k"]`、`ViewData["x"]`)
   的属性名都是 `Item`,全部当 Web 源(802;接收者传播 712-717 放大)。
2. 子串 `"Request."` 命中 `myRequest.Foo`、`service.Request.xxx`;类型子串
   `Contains("HttpContext")` 命中自定义 `MyHttpContext`(299-304)。
3. Razor 约定全参种子:非页面的 `OnGet...` 命名函数也全参记源(318-321)。
4. 行级引擎文件级 sourceHits 兜底(仅 IL 路径,封顶 CANDIDATE)。

### 7.3 漏报

1. **无 `[From*]` 特性的普通 action 参数不种子**(`public IActionResult Index(string q)`)——
   对照 Go/Java 有签名兜底,C# 仅 Razor 有约定。
2. **IFormFile 无任何处理**(仅 FactsDocument 细档关键词);yml 缺 `[FromForm]` pattern
   (代码硬编码 311,但行级/语法级路径看不见)。
3. 自定义 wrapper 类型名不含子串且无特性时漏;grpc/graphql/middleware 无覆盖。
4. top-level statements/构造函数/lambda 主体不在方法枚举内(66),minimal API lambda 参数不种子。

## 8. EntryPatrol 平行入口体系

- 定位:LLM 只对**已判定入口**做访问控制论证,不产污点源;入口清单与污点引擎 source 定义
  **三套各自维护、无交叉校验、互不回灌**(`SO/.../scan/inventory/EntryRecord.java:11-14`)。
- 各语言入口提取器深度:

| 语言 | 机制 | 位置 | 断点 |
|---|---|---|---|
| Java | AST(javaparser),8 框架 + import 门控 | `AnnotationRouteEntryExtractor.java:29-46` | 覆盖最好 |
| Go | 纯文本正则,只认 gin/echo/net-http 形参形态 | `GoSourceEntryExtractor.java:10-37` | beego 明确不在覆盖 |
| JS/TS | 逐行正则,仅 Express;**入口名取路由末段而非 handler 函数名** | `NodeSourceEntryExtractor.java:10-35` | 无 Koa/Fastify/Nest;合并键失真 |
| C# | 正则 `[Http*]`+`[Route]`+`*Controller`;**文件首个 `[Authorize]` 视为类级** | `CsharpSourceEntryExtractor.java:10-104` | 简化假设 |
| PHP | `FactsRouteEntryNormalizer` 已写但**未接线**;collectZip 无 `.php` 分支 | `EntryInventoryService.java:161-189`(已核) | 入口清单恒空(**✅ 2026-11-03 已修:`PHPSourceEntryExtractor` 接线,见 §10-4**) |
| Python | 无提取器,collectZip 无 `.py` 分支 | 同上 | 入口清单恒空(**✅ 2026-11-03 已修:`PythonSourceEntryExtractor` 接线,见 §10-4**) |

- 其它薄弱点:Go/JS/C# 入口一律打 `EntryKind.ANNOTATION_ROUTE`(枚举语义挪用);
  prompt 词汇表 Java 中心(`SERVLET_CONFIG`/`@PreAuthorize`/`HttpSession`,
  `BK/.../audit/patrol/EntryPatrolPrompts.java:21-47`);无置信度字段,落库硬编码 0.6
  (`EntryPatrolOrchestrator.java:673`);类目解析未知兜底 AUTH_BYPASS
  (`EntryPatrolAnswerParser.java:308`);Service 预加载 Java 专属(463-487)。

## 9. 跨语言共性问题汇总

### 9.1 误报同型机理

| 机理 | Java | PHP | Node | Python | Go | C# |
|---|---|---|---|---|---|---|
| 名字撞车即源 | Servlet 签名兜底 | `$request` 接收者 | req/ctx 命名即 handler/源 | 任意 `request` 对象 | `.query(` 子串 | `"Request."` 子串 + `Item` 索引器 |
| 类/文件级文本 marker | 类源码 contains | — | 正则不限语境 | — | — | 行级文件级 sourceHits |
| 全参回退 | ASSUMED(已封顶 CANDIDATE) | —(无此档) | ASSUMED(封顶) | —(无种子) | ASSUMED(封顶) | Razor On\* 全简单参数 |
| 响应体/服务端键当源 | — | `$_SERVER` 全键 | Koa `ctx.body` | — | — | — |

### 9.2 漏报同型机理

| 机理 | Java | PHP | Node | Python | Go | C# |
|---|---|---|---|---|---|---|
| 模型绑定对象整体 | 未注解 MultipartFile(V1 非首跳) | — | Nest 装饰器 | **FastAPI/Django 参数注入整体缺** | **ShouldBind 挂 err 不挂 payload** | **无特性 action 参数** |
| 别名/解构/中转变名 | — | `$req` 变量名、动态方法名 | 解构赋值、参数改名 `r` | **import 别名、形参名非 request** | — | — |
| WebSocket/GraphQL/gRPC | 全缺 | RPC handler 档缺 | gRPC 缺 | 全缺 | gRPC 参数、context 透传 | 全缺 |
| 文件上传 | 部分补 | tmp_name 例外(正确) | multer 支持 | files 支持 | formfile 支持 | **IFormFile 缺** |

### 9.3 档位/语义契约不一致

| 维度 | Java | Go | PHP | Node | C# | Python |
|---|---|---|---|---|---|---|
| sourceKind 档数 | 8 | 8(对齐) | 4 | 3 | 事后推断 2 值 | 粗细双轨 |
| basePercent | ✅ | ✅ | ✅(仅展示) | ❌ | ❌ | ❌ |
| ASSUMED 封顶 CANDIDATE | ✅ | ✅ | —(无档) | ✅ | —(无档) | —(无种子) |
| PROVEN 钉死 1.0 | 分层 | 分层 | ✅ 钉死 | 静态刻度 | 静态刻度 | 静态刻度 |
| category 输出位置 | 全链 | 全链 | 仅 scoreBreakdown | 顶层+breakdown | 事后文本推断 | 顶层 |

同型漂移还存在于 EntryPatrol:入口清单(EntryKind 九形态)与 `WebFrameworkTaintSourceCollector`/
`FrameworkConfigEntryRegistry` 三套平行;参数画像四布尔各语言判定口径不一(Java 看绑定注解、
Go 看函数体 30 行窗口字面量、Node 看 20 行窗口)。

## 10. 改进方向建议(全部待 benchmark 双指标回归裁决,与前期调研原则一致)

按性价比排序:

1. **先修确定性误报**(precision 直接受益、改动小)——**✅ 2026-11-03 已落地(第一批)**:
   - ✅ C# 属性名 `Item` 收窄为"索引器声明类型为请求集合/请求对象才计源",并补 `Items`(HttpContext.Items)属性名档(CompilationTaintEngine.cs IsSource;回归 PlainIndexerAccessIsNotAWebRequestSource);
   - ✅ Node `markHandlersFromText` 加路由挂载强证据(ROUTE_MOUNT_TEXT:文件须有真实 `app.get(` 类挂载调用,而非框架字样),并修复 **functions 跨文件累积导致的串标**(B 文件挂载给 A 文件 req 命名函数误标 handler;回归 handler-collision fixture);
   - ✅ Java `SourceClassifier` 类级 marker 拆类域/方法域两轨:方法注解(@KafkaListener/@Scheduled/JAX-RS 动词与参数注解)与用法 marker(ObjectInputStream/channelRead/getPara( 等)只对链首方法文本块(`entryMethodBlock`)匹配,类注解/继承声明/import 保留类域;4 个调用点(V2TaintSourceInitializer×2、SingleMethodTaintAnalyzer×3)已接线,方法文本缺失回落旧行为(回归 methodScopedMarkersDoNotLeakFromSiblingMethods)。
2. **补结构性漏报**(recall 主增量)——**✅ 2026-11-03 已落地(第二批)**:
   - ✅ Python FastAPI 参数注入(Python 最大洞):round2 对 handler 按框架语义播种——路由模板变量(Flask `<var>`/FastAPI `{var}` 双形态)、FastAPI 简单类型 query 形参、自定义模型 body 整对象、Request 载体形参(engine.py `handler_param_taints`;框架判定用**文件级 import fastapi 强信号**,装饰器对象名猜测只作辅助);import 别名/`flask.request` 全限定/Request 形参别名统一经 `normalize_source_chain` 归一为 request 单例;Django 视图首参也接受 Request 别名(回归 fixtures param_injection/alias_source);
   - ✅ Go `ShouldBind*`:binding 调用(`.bind(`/`.shouldbind`/新增 `.bindjson(` 指示器)把源 origin 写入 `&x` 指针实参目标变量——`payload.Name` 到 sink 的链路不再断(analyzer.go `inspectCallEffects`;回归 TestAnalyzeBindPointerArgumentCarriesSourceTaint);
   - ✅ C# 无特性 action 参数:Controller/ControllerBase 派生(基类链)或 `*Controller` 命名约定(兼容 error-type)的公共 action 简单类型形参按约定模型绑定种子(与 RoslynAnalyzer 约定路由提取同口径);IFormFile(含集合)形参种子;Specs yml 补 `[FromForm]`/`IFormFile` pattern(回归 ConventionalControllerActionParamsAreSeeded);
   - ✅ Node 解构赋值:`const {a} / {a: alias} / {a = 1} / [a, b] = req.query` 一层解构逐名播种(pipeline.js `destructureNames`;回归 fixtures/destructuring 三路)。
3. **统一 source 分类契约**——**✅ 2026-11-03 契约与闸门落地(第三批)**:
   `contracts/source-taxonomy-v1/`(taxonomy.json + README)为唯一权威定义:8 档 kind
   (basePercent/allParameterTaint 权威语义/identifiedUntrustedEntry/ASSUMED 封顶 CANDIDATE)
   + 9 类细档 + 6 worker 支持矩阵;Java 侧新增 `SourceTaxonomyContractTest` 解析契约文件
   断言 `SourceClassifier.SourceKind` 枚举名/基础分/全参污点语义一致(任一漂移即失败),
   Go 侧沿用 taxonomy_test.go 双侧对齐。**后续批次**:PHP basePercent 从仅展示接入计分、
   Node/C#/Python 补 basePercent 与封顶对齐。
4. **入口清单补齐**——**✅ 2026-11-03 已落地(第三批,方式调整:worker facts 无项目级
   路由存储,按 Node/Go/C# 同款模式做自足源码提取器,`FactsRouteEntryNormalizer` 留作
   facts 接线后的补充通道)**:
   - ✅ 新增 `PHPSourceEntryExtractor`(Route:: 定义路由[Laravel/ThinkPHP facade 同形] +
     ThinkPHP 控制器约定路由 `/snake(controller)/action`,Laravel 布局显式跳过防噪声)与
     `PythonSourceEntryExtractor`(装饰器路由 + Flask methods= 关键字 + Django path() 注册);
     logicalId 分别对齐两 worker 的 `短类名@方法` / `python:<rel>#<fn>` 形态(跨流合并键);
   - ✅ `EntryInventoryService` collectZip 补 `.php`/`.py` 分支,collectDirectory 从
     仅 .java/.go 补全为六语言(js/ts/cs/php/py 目录形态此前整体缺失);
   - ✅ Node 提取器 methodName 优先取具名回调真实函数名(`app.get('/x', handler)` → handler,
     lookingAt 锚定防误捕 `(req,res)` 内层参数),匿名回调保持路由末段回落。
   **遗留**:Go beego controller 形态、C# 首个 `[Authorize]` 视为类级的简化——设计登记边界,待基准驱动。
5. **暂缓项**(面大样本少,等 benchmark 有对应靶点再动):WebSocket/GraphQL/gRPC 入口、
   Go context 透传、EntryPatrol 置信度体系——避免无度量盲调。

## 11. 测试覆盖索引(源判定相关)

- Java(SO):`SourceClassifierTest`(分档 10 例)、`WebFrameworkTaintSourceCollectorCategoriesTest`
  (25 例)、`SingleMethodTaintAnalyzer*`(Gate/Pack/Overload/Round4/Round5/GuardAndFieldFlow)、
  `V2TaintSourceInitializerTest`、`FrameworkBindingSourceDetectorTest`、
  `InputSourceMarkAggregationTest`(BK,TODO-138 口径)。
- Java(JW):`JavaDeepAnalyzerTest`、`JavaDeepProofQualityBaselineTest` 等。
- PHP:`HeaderSourceTaxonomyTest`(TODO-138)、`TaintEngineFactsTest`(框架源矩阵)、
  `TaintConfidenceCalibrationTest`、`GoldenRuleSamplesTest`、`SanitizerSemanticsTest`、
  `ReachabilitySemanticsTest`;fixtures vanilla/ci3/ci4/symfony/yii/thinkphp/laravel-demo。
- Node:`pipeline.test.js`(header-source/middleware-req/cross-file/sanitizer/jsx-tsx);
  `fixtures/header-source` 三路细档断言。
- Python:`test_pipeline.py`(django_get_source/http_parameter/file_upload/routes)。
- Go:`analyzer_test.go`、`source_category_test.go`、`taint_v2_test.go`(ASSUMED 封顶 119-165)、
  `taxonomy_test.go`(与 Java 对齐);`eval/datasets` 约 60 样本。
- C#:`SourcePathCompilationTaintTests`(SOURCE 路径不落行级噪声)、`TaintPathCollectorTests`、
  `RouteModelTests`;`eval/datasets` 约 55 样本。
- EntryPatrol:`EntryPatrolEvidenceGuardTest`(幻觉/论证不足守门)。

## 12. 关联

- 《Source分类过宽-前期调研.md》:Java 轨 M1(全参回退)/M2(Web 源过宽)机理,本文 §2 展开。
- docs/bug-taint-source-first-hop-only.md、docs/solution-taint-source-multi-hop.md:跨跳源传递
  结构性缺陷与方案。
- docs/taint-tracking-v2-defects.md:D2/D3(中段/非 Controller 链首零源)。
- TODO-138(输入源细档分类学,各语言 category 对齐)——本文 §9.3 的契约统一是它的自然延伸。
