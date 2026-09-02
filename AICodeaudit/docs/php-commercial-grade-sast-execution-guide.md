# PHP 商业级代码审计引擎可执行建设方案

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP 商业级代码审计引擎可执行建设方案 |
| 适用系统 | AICodeaudit 内置 SAST、调用图、污点追踪、规则管理、AI 缺陷审计 |
| 设计版本 | V1 |
| 编写日期 | 2026-07-27 |
| 建设目标 | 对标商业 PHP 代码审计工具，形成高准确率、可解释、可扩展、可集成的 PHP SAST 能力 |
| 一期范围 | PHP 源码包扫描、AST 解析、跨文件符号索引、基础调用图、污点分析、Laravel/ThinkPHP 语义、漏洞报告落库 |

## 2. 背景与目标

当前 AICodeaudit 内置 SAST 以 Java 为主，已经具备任务管理、规则库、Neo4j 调用图、漏洞落库、AI 复核和前端展示能力。PHP 能力建设应优先复用现有平台链路，在分析引擎侧补齐 PHP 专属语法、框架语义和污点追踪能力。

本方案的目标不是做简单正则扫描，而是实现接近商业 SAST 的核心能力：

1. 能从 PHP 项目中识别入口、路由、控制器、服务、模型和模板。
2. 能构建跨文件、跨函数、跨类的调用图。
3. 能证明不可信输入从 Source 传播到 Sink。
4. 能识别上下文相关 Sanitizer，降低误报。
5. 能输出 Source、Propagation、Sink、调用链和修复建议。
6. 能以规则配置扩展漏洞类型、框架模型和净化模型。
7. 能进入现有漏洞管理、AI 审计和报告导出流程。

## 3. 对标商业能力清单

| 能力项 | 商业工具常见表现 | 本方案实现要求 |
|---|---|---|
| 语法解析 | AST/IR 建模 | 使用 PHP Parser 或 Tree-sitter PHP 生成统一 AST |
| 调用图 | 跨函数、跨类、框架入口 | 支持 Composer、命名空间、继承、trait、静态/实例调用 |
| 污点追踪 | Source 到 Sink 路径证明 | 方法内数据流 + 跨方法参数传递 + 返回值传播 |
| 框架理解 | Laravel、Symfony、ThinkPHP 等 | 一期重点 Laravel、ThinkPHP；二期扩展 Symfony、Yii |
| 规则扩展 | 规则库、规则包、禁用启用 | YAML/JSON 规则入库，映射现有 `sast_rules` |
| 误报控制 | Sanitizer、可达性、置信度 | 引入上下文敏感 Sanitizer 和 Confidence 评分 |
| 报告解释 | 漏洞链路和修复建议 | 报告必须包含 source/sink/trace/fix |
| 工程集成 | CI/CD、增量、基线 | 复用现有扫描任务、漏洞快照和 CI 接口 |

## 4. 范围定义

### 4.1 一期必须实现

- PHP 文件发现和 Composer autoload 解析。
- PHP AST 解析和标准化节点模型。
- 函数、类、方法、trait、namespace 符号索引。
- 基础调用图构建并写入 Neo4j。
- Source/Sink/Sanitizer 规则模型。
- 单文件和跨方法污点传播。
- Laravel 和 ThinkPHP 的输入、路由、数据库、模板语义。
- SQL 注入、命令执行、代码执行、文件包含、文件读写、反序列化、XSS、SSRF、路径穿越。
- 漏洞落库、命中链路展示、AI 复核入口复用。

### 4.2 二期增强

- Symfony、Yii、CodeIgniter 语义。
- 多态和接口实现更精确解析。
- 动态调用、反射、服务容器的启发式解析。
- 路径敏感分析、白名单条件识别。
- 增量扫描适配 PHP manifest。
- 规则市场和规则测试集。

### 4.3 非目标

- 不在一期实现完整 PHP 运行时模拟。
- 不在一期实现完整指针分析和对象堆建模。
- 不将 AI 判定作为静态分析准确性的唯一依据。
- 不依赖正则作为主扫描方案。

## 5. 总体架构

```mermaid
flowchart TD
    A["扫描任务创建"] --> B["识别语言: PHP"]
    B --> C["解压源码包并构建文件清单"]
    C --> D["Composer/框架识别"]
    D --> E["PHP AST 解析"]
    E --> F["符号表与类型索引"]
    F --> G["入口识别: 路由/控制器/CLI"]
    G --> H["调用图构建"]
    H --> I["规则加载: Source/Sink/Sanitizer"]
    I --> J["候选 Sink 匹配"]
    J --> K["污点追踪验证"]
    K --> L["置信度评分与误报过滤"]
    L --> M["漏洞落库与调用链保存"]
    M --> N["AI 缺陷审计和报告展示"]
```

## 6. 模块拆分

### 6.1 语言识别模块

目标：在扫描任务开始时识别 PHP 项目，并切换到 PHP 分析链路。

输入：

- 上传源码包路径。
- 解压后的文件清单。
- 项目配置中的扫描语言。

识别规则：

| 条件 | 判定 |
|---|---|
| 存在 `composer.json` | PHP 项目 |
| `.php` 文件数量 >= 5 | PHP 项目 |
| 存在 `artisan`、`routes/web.php` | Laravel |
| 存在 `think`、`application/`、`app/` 且包含 ThinkPHP 特征 | ThinkPHP |
| 存在 `symfony.lock`、`bin/console` | Symfony |

建议新增：

```text
backend/src/main/java/com/codeaudit/code_audit_backend/audit/php/PhpProjectDetector.java
backend/src/main/java/com/codeaudit/code_audit_backend/audit/php/PhpFrameworkProfile.java
```

验收标准：

- 给定 Laravel、ThinkPHP、普通 PHP 项目，能输出正确 `language=PHP` 和 `frameworkProfile`。
- 非 PHP 项目不进入 PHP 引擎。

### 6.2 PHP AST 解析模块

目标：将 PHP 源码解析为统一 AST，并保留文件、行号、列号、源码片段。

技术选型：

| 方案 | 优点 | 缺点 | 建议 |
|---|---|---|---|
| `nikic/php-parser` | PHP 生态成熟，语义贴近 PHP | 需要 PHP 运行时或独立 Worker | 推荐一期使用 |
| Tree-sitter PHP | 多语言统一，嵌入方便 | 语义层需自建 | 可作为后续补充 |
| 自研正则解析 | 快 | 不准确 | 禁止作为主方案 |

一期推荐架构：后端 Java 调用 PHP 分析 Worker。

```text
Spring Boot
  -> PhpAnalysisWorkerClient
  -> php-analysis-worker
       -> nikic/php-parser
       -> JSON AST / Symbol / Flow facts
```

建议新增目录：

```text
AICodeaudit/php-analysis-worker/
  composer.json
  bin/php-analyze
  src/Ast/AstExtractor.php
  src/Symbol/SymbolIndexer.php
  src/Flow/FlowFactExtractor.php
  src/Framework/LaravelModel.php
  src/Framework/ThinkPhpModel.php
  tests/
```

AST 输出最小结构：

```json
{
  "file": "app/Http/Controllers/UserController.php",
  "nodes": [
    {
      "id": "n1",
      "kind": "MethodCall",
      "name": "input",
      "receiver": "$request",
      "line": 18,
      "column": 15,
      "code": "$request->input('id')"
    }
  ]
}
```

验收标准：

- 语法错误文件不阻断全局扫描，记录 parse error。
- 每个 AST 节点必须包含 `file`、`line`、`kind`。
- 解析 1 万行 PHP 项目不出现 Worker 崩溃。

### 6.3 符号表模块

目标：建立跨文件索引，为调用图、污点传播和框架建模提供基础。

索引对象：

| 类型 | 字段 |
|---|---|
| Function | name、namespace、file、startLine、endLine、params、returnHints |
| Class | fqcn、namespace、parent、interfaces、traits、file |
| Method | fqcn、method、visibility、static、params、returnHints、startLine、endLine |
| Include | fromFile、targetExpr、resolvedTarget、line |
| Composer | psr4Prefix、basePath、filesAutoload |
| Route | method、uri、controller、action、middleware、file、line |

建议 Java 模型：

```text
PhpSymbolIndex
PhpFunctionSymbol
PhpClassSymbol
PhpMethodSymbol
PhpRouteEntry
PhpComposerAutoloadMap
```

验收标准：

- 能解析 Composer PSR-4 映射。
- 能解析 namespace 下的类与方法。
- 能解析 trait 方法并映射到使用类。
- 能解析 Laravel `Route::get('/user', [UserController::class, 'show'])`。

### 6.4 调用图模块

目标：生成 PHP 方法级调用关系，并写入现有 Neo4j 图模型。

调用类型：

| 调用形式 | 示例 | 一期策略 |
|---|---|---|
| 函数调用 | `foo($a)` | 精确解析函数名 |
| 静态方法 | `User::find($id)` | 解析 FQCN + method |
| 实例方法 | `$repo->find($id)` | 基于赋值和构造点推断类型 |
| `$this` 调用 | `$this->service()` | 当前类解析 |
| trait 方法 | `$this->helper()` | trait 合并 |
| 动态调用 | `$obj->$method()` | 标记 dynamic，低置信度 |
| Laravel Facade | `DB::select()` | 框架模型映射 |
| ThinkPHP 助手 | `Db::query()` | 框架模型映射 |

Neo4j 节点建议复用现有 `:Method`，新增语言属性：

```text
language = "PHP"
framework = "LARAVEL" | "THINKPHP" | "NONE"
logicalId = "php:App\\Http\\Controllers\\UserController::show"
file = "app/Http/Controllers/UserController.php"
startLine = 12
endLine = 34
```

关系：

```text
(caller:Method)-[:CALLS {
  language: "PHP",
  callType: "STATIC|INSTANCE|FUNCTION|FACADE|DYNAMIC",
  line: 22,
  argumentMap: "[0,1]",
  confidence: "HIGH|MEDIUM|LOW"
}]->(callee:Method)
```

验收标准：

- 100 个确定性调用样例召回率 >= 90%。
- 动态调用不能误标为高置信精确调用。
- 调用图写入必须带 `taskId` 或项目隔离字段，避免跨任务污染。

### 6.5 污点分析模块

目标：证明不可信输入是否流入危险 Sink。

基础概念：

```text
Source: 不可信输入
Propagation: 变量赋值、数组传递、字符串拼接、函数参数、返回值
Sanitizer: 净化或约束
Sink: 危险函数、危险方法、敏感输出
```

一期 Source：

| 分类 | Source |
|---|---|
| 超全局变量 | `$_GET`、`$_POST`、`$_REQUEST`、`$_COOKIE`、`$_FILES`、`$_SERVER` |
| 原始输入 | `php://input` |
| Laravel | `$request->input()`、`$request->get()`、`request()`、`Route` 参数 |
| ThinkPHP | `input()`、`request()->param()`、`$this->request->param()` |
| Symfony | `Request::get()`、`$request->query->get()` |

一期 Sink：

| 漏洞类型 | Sink |
|---|---|
| SQL 注入 | `mysqli_query`、`PDO::query`、`PDO::exec`、`DB::select`、`DB::raw`、`whereRaw`、`selectRaw`、`Db::query`、`Db::execute` |
| 命令执行 | `system`、`exec`、`shell_exec`、`passthru`、`popen`、`proc_open` |
| 代码执行 | `eval`、`assert`、`create_function` |
| 文件包含 | `include`、`require`、`include_once`、`require_once` |
| 文件读写 | `file_get_contents`、`fopen`、`readfile`、`file_put_contents`、`unlink`、`move_uploaded_file` |
| 反序列化 | `unserialize` |
| XSS | `echo`、`print`、Blade `{!! !!}`、模板原样输出 |
| SSRF | `curl_setopt(CURLOPT_URL)`、`curl_exec`、`file_get_contents` URL |
| XXE | `simplexml_load_string`、`DOMDocument::loadXML` |

Sanitizer 需要区分上下文：

| Sanitizer | 对 SQL | 对 XSS | 对命令执行 | 对路径 |
|---|---|---|---|---|
| `intval` | 数字上下文有效 | 无效 | 无效 | 无效 |
| `htmlspecialchars` | 无效 | HTML 文本上下文有效 | 无效 | 无效 |
| `mysqli_real_escape_string` | 字符串 SQL 部分有效 | 无效 | 无效 | 无效 |
| PDO 参数绑定 | 有效 | 无效 | 无效 | 无效 |
| `escapeshellarg` | 无效 | 无效 | 参数上下文有效 | 无效 |
| `basename` | 无效 | 无效 | 无效 | 部分有效 |
| 白名单 `in_array(..., true)` | 依上下文有效 | 依上下文有效 | 依上下文有效 | 依上下文有效 |

传播规则：

```text
$a = $_GET['id'];              source -> $a
$b = trim($a);                 $a -> $b，trim 不是 sanitizer
$sql = "id=" . $b;             $b -> $sql
UserRepo::find($sql);          实参污染传入形参
return $sql;                   返回值污染传播到调用者
DB::select($sql);              tainted value reaches SQL sink
```

验收标准：

- Source 到 Sink 路径完整时输出 `hit=true`。
- 仅函数名匹配但无污点路径时输出 `hit=false` 或不报高危。
- 不同漏洞上下文使用不同 Sanitizer 判断。
- 报告中必须展示污点路径。

### 6.6 框架语义模块

#### Laravel 一期模型

入口：

- `routes/web.php`
- `routes/api.php`
- Controller public action
- FormRequest
- Middleware

输入：

- `$request->input()`
- `$request->get()`
- `$request->query()`
- `$request->post()`
- `request()->input()`
- 路由参数

数据库：

- `DB::raw`
- `DB::select`
- `DB::statement`
- `whereRaw`
- `orWhereRaw`
- `selectRaw`
- `orderByRaw`
- Eloquent `where` 参数绑定默认降低风险。

模板：

- `{{ $var }}` 默认视为转义输出。
- `{!! $var !!}` 视为原样输出 Sink。

权限：

- 识别 `auth` middleware。
- 权限缺失类问题二期实现。

#### ThinkPHP 一期模型

入口：

- `app/controller`
- `application/*/controller`
- 路由配置文件

输入：

- `input()`
- `request()->param()`
- `$this->request->param()`
- `Request::param()`

数据库：

- `Db::query`
- `Db::execute`
- `whereRaw`
- `whereExp`
- `table()->where()` 中原生表达式

模板：

- 原样输出标签按 XSS Sink 建模。

验收标准：

- Laravel SQL 注入样例召回率 >= 85%，高置信误报率 <= 20%。
- ThinkPHP SQL 注入样例召回率 >= 85%，高置信误报率 <= 20%。
- Blade 转义输出不应报高置信 XSS。

## 7. 规则体系设计

### 7.1 规则分类

| 类型 | 用途 |
|---|---|
| Pattern Rule | 直接匹配危险 API、弱加密、配置风险 |
| Taint Rule | Source 到 Sink 污点路径验证 |
| Framework Rule | 框架输入、ORM、模板、路由语义 |
| Config Rule | `.env`、配置文件、debug、密钥泄露 |
| Dependency Rule | `composer.lock` 依赖漏洞 |

### 7.2 规则 YAML 格式

```yaml
id: php-laravel-sql-injection-raw-query
language: php
name: Laravel Raw SQL Injection
category: SQL_INJECTION
severity: HIGH
confidence: HIGH
frameworks:
  - LARAVEL
sources:
  - kind: method
    pattern: "$request->input"
  - kind: function
    pattern: "request()->input"
sinks:
  - kind: static_method
    pattern: "Illuminate\\Support\\Facades\\DB::select"
  - kind: method
    pattern: "whereRaw"
sanitizers:
  - kind: cast
    pattern: "int"
    contexts:
      - sql_numeric
  - kind: api
    pattern: "prepared_statement"
    contexts:
      - sql
conditions:
  require_taint_flow: true
  max_call_depth: 8
message: "用户输入未经有效参数绑定进入原生 SQL 查询。"
fix: "使用参数绑定或 Query Builder 安全 API。"
```

### 7.3 首批规则清单

| 优先级 | 规则 ID | 类型 | 置信要求 |
|---|---|---|---|
| P0 | php-sql-injection-raw-query | SQL 注入 | 必须污点命中 |
| P0 | php-command-injection | 命令执行 | 必须污点命中 |
| P0 | php-code-execution | 代码执行 | Sink 命中即报，污点命中升高置信度 |
| P0 | php-file-inclusion | 文件包含 | 必须污点命中 |
| P0 | php-unserialize-tainted | 反序列化 | 必须污点命中 |
| P1 | php-xss-raw-output | XSS | 必须上下文命中 |
| P1 | php-path-traversal-read | 任意文件读取 | 必须污点命中 |
| P1 | php-path-traversal-write | 任意文件写入 | 必须污点命中 |
| P1 | php-ssrf | SSRF | 必须污点命中 |
| P2 | php-weak-crypto | 弱加密 | Pattern 即可 |
| P2 | php-hardcoded-secret | 硬编码密钥 | Pattern + 熵检测 |
| P2 | php-debug-enabled | Debug 配置 | Config Rule |

## 8. 准确性与置信度设计

### 8.1 置信度分级

| 级别 | 判定条件 |
|---|---|
| HIGH | Source 到 Sink 完整路径可证明，未发现有效 Sanitizer，调用链置信度高 |
| MEDIUM | 污点路径成立，但存在动态调用、类型推断不完整或 Sanitizer 效果不确定 |
| LOW | 仅发现危险 API 或疑似路径，缺少完整 source/sink 证明 |
| INFO | 配置建议、代码异味、弱实践 |

### 8.2 降误报策略

1. `htmlspecialchars` 只对 HTML 输出上下文降级，不对 SQL、命令、文件路径降级。
2. `intval` 只在 SQL 数字上下文、数字 ID 场景降级。
3. PDO 参数绑定和 Laravel Query Builder 安全 API 降低 SQL 注入风险。
4. `in_array($x, [...], true)`、枚举 map、正则白名单可作为强约束。
5. Sink 不可达或不在路由入口可达链路中时降低置信度。
6. 动态 include、动态方法调用保留证据，但默认不报 HIGH。

### 8.3 指标要求

| 阶段 | 高危召回率 | 高危误报率 | 说明 |
|---|---:|---:|---|
| MVP | >= 75% | <= 35% | 覆盖 P0 规则 |
| 一期完成 | >= 85% | <= 20% | Laravel/ThinkPHP 主流场景 |
| 二期完成 | >= 90% | <= 15% | 增强框架与路径敏感 |

## 9. 数据模型与接口

### 9.1 规则表扩展建议

如现有 `sast_rules` 字段不足，增加：

```sql
ALTER TABLE sast_rules
  ADD COLUMN language VARCHAR(32) DEFAULT 'JAVA',
  ADD COLUMN framework VARCHAR(64) DEFAULT NULL,
  ADD COLUMN rule_kind VARCHAR(32) DEFAULT 'PATTERN',
  ADD COLUMN taint_spec JSON NULL,
  ADD COLUMN sanitizer_spec JSON NULL,
  ADD COLUMN confidence_default VARCHAR(16) DEFAULT 'MEDIUM';
```

### 9.2 漏洞证据字段建议

建议在漏洞详情或扩展表中保存：

```json
{
  "language": "PHP",
  "framework": "LARAVEL",
  "confidence": "HIGH",
  "source": {
    "file": "app/Http/Controllers/UserController.php",
    "line": 18,
    "code": "$request->input('id')"
  },
  "sink": {
    "file": "app/Repositories/UserRepository.php",
    "line": 42,
    "code": "DB::select(\"select * from users where id = $id\")"
  },
  "trace": [
    {
      "file": "app/Http/Controllers/UserController.php",
      "line": 18,
      "expr": "$id = $request->input('id')"
    },
    {
      "file": "app/Services/UserService.php",
      "line": 27,
      "expr": "$repo->find($id)"
    }
  ],
  "sanitizersRejected": [
    {
      "name": "htmlspecialchars",
      "reason": "not valid for sql context"
    }
  ]
}
```

### 9.3 Worker 接口

Java 调用 PHP Worker 的命令行接口：

```bash
php bin/php-analyze \
  --project /tmp/task-1001/source \
  --output /tmp/task-1001/php-facts.json \
  --framework auto \
  --rules /opt/aicodeaudit/rules/php
```

输出：

```json
{
  "project": {
    "language": "PHP",
    "framework": "LARAVEL"
  },
  "symbols": [],
  "routes": [],
  "calls": [],
  "flows": [],
  "parseErrors": []
}
```

Java 侧建议新增：

```text
PhpAnalysisWorkerClient
PhpFactImportService
PhpCallGraphBuildService
PhpTaintTrackingCoordinator
PhpSastRuleEngine
```

## 10. 扫描执行流程

```text
1. AuditTaskProcessor 接收扫描任务。
2. LanguageDetector 判断是否为 PHP。
3. PHP 项目进入 PhpAuditPipeline。
4. 解压源码并构建文件清单。
5. PhpAnalysisWorkerClient 调用 Worker 生成 facts。
6. PhpFactImportService 导入符号、路由、调用边。
7. PhpCallGraphBuildService 写入 Neo4j。
8. PhpSastRuleEngine 加载 PHP 规则并匹配候选 Sink。
9. PhpTaintTrackingCoordinator 对候选链做污点验证。
10. ConfidenceScorer 输出置信度。
11. Findings 写入现有漏洞表。
12. 命中结果进入 AI 缺陷审计待审集合。
```

失败策略：

- Worker 单文件解析失败：记录 parse error，继续扫描。
- Worker 进程失败：任务失败并保存 stderr。
- Neo4j 写入失败：不生成 PHP 漏洞，任务标记失败。
- 污点分析超时：候选漏洞降级为 LOW/MEDIUM，不报 HIGH。

## 11. 里程碑与任务拆解

### 11.1 M0：技术预研，3 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| 验证 `nikic/php-parser` | PoC Worker | 能解析函数、类、方法、调用表达式 |
| 验证 Java 调用 Worker | CLI 调用 Demo | Java 能读取 facts JSON |
| 选定 facts schema | `php-facts-schema-v1.json` | schema 通过样例验证 |

### 11.2 M1：PHP 基础扫描 MVP，10 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| PHP 项目识别 | `PhpProjectDetector` | 能识别 PHP/Laravel/ThinkPHP |
| AST Worker | `php-analysis-worker` | 能输出 AST 和 parseErrors |
| 符号索引 | symbols facts | 类、方法、函数索引准确 |
| 基础 Sink 匹配 | P0 Pattern Rule | 能发现危险 API |
| 漏洞落库 | 复用现有漏洞表 | 前端可查看 PHP 漏洞 |

### 11.3 M2：调用图与跨方法污点，15 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| 调用边提取 | calls facts | 确定性调用召回率 >= 90% |
| Neo4j 写图 | PHP Method/CALLS | 前端可展示调用链 |
| 方法内污点 | flow facts | 单文件样例 P0 漏洞命中 |
| 跨方法污点 | taint coordinator | Controller -> Service -> Repository 链路命中 |
| Sanitizer 上下文 | sanitizer model | `htmlspecialchars` 不消除 SQL 风险 |

### 11.4 M3：Laravel/ThinkPHP 语义增强，15 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| Laravel 路由模型 | route facts | 能定位 route -> controller |
| Laravel DB/Blade 模型 | framework rules | Raw SQL/XSS 样例准确 |
| ThinkPHP 输入模型 | source rules | `input()`、`param()` 命中 |
| ThinkPHP DB 模型 | sink rules | `Db::query`、`whereRaw` 命中 |
| 框架测试集 | fixtures | 框架样例召回率 >= 85% |

### 11.5 M4：准确性与商业化体验，10 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| 置信度评分 | `ConfidenceScorer` | HIGH/MEDIUM/LOW 可解释 |
| 误报反馈 | suppress/baseline | 用户可忽略误报并保留原因 |
| 报告增强 | source/sink/trace/fix | 漏洞详情完整展示 |
| 性能优化 | 缓存和并发 | 10 万行 PHP 项目可接受 |
| CI 验收 | GitLab/GitHub Demo | CI 可输出失败门禁 |

## 12. 测试集建设

### 12.1 目录结构

```text
AICodeaudit/backend/src/test/resources/php-fixtures/
  vanilla/
    sql-injection/
    command-injection/
    file-include/
  laravel/
    sql-raw/
    blade-xss/
    safe-query-builder/
  thinkphp/
    db-query/
    input-param/
  false-positive/
    escaped-html-not-sql/
    pdo-prepared/
    whitelist/
```

### 12.2 必须覆盖的用例

| 用例 | 预期 |
|---|---|
| `$_GET['id']` 拼接 SQL 后 `mysqli_query` | HIGH SQL 注入 |
| `$request->input('id')` 到 `DB::select` | HIGH SQL 注入 |
| `$request->input('cmd')` 到 `system` | HIGH 命令执行 |
| `htmlspecialchars($_GET['id'])` 到 SQL 拼接 | 仍报 SQL 注入 |
| `intval($_GET['id'])` 到数字 SQL | 不报 HIGH |
| PDO prepare + bind 参数 | 不报 SQL 注入 |
| Blade `{{ $name }}` | 不报 HIGH XSS |
| Blade `{!! $name !!}` | 报 XSS |
| `input('file')` 到 `include` | HIGH 文件包含 |
| `unserialize($_POST['data'])` | HIGH 反序列化 |

### 12.3 自动化验收

建议增加测试命令：

```bash
cd AICodeaudit
./mvnw -pl backend test -Dtest=Php*Test
cd php-analysis-worker
composer test
```

验收门槛：

- P0 规则测试全部通过。
- fixtures 中 HIGH 漏洞漏报数为 0。
- false-positive fixtures 中 HIGH 误报数为 0。

## 13. 性能要求

| 项目规模 | 目标耗时 |
|---|---:|
| 1 万行 PHP | <= 60 秒 |
| 10 万行 PHP | <= 8 分钟 |
| 50 万行 PHP | <= 30 分钟 |

优化策略：

- AST Worker 按文件并发解析。
- facts JSON 支持分片输出，避免单文件过大。
- 调用图写入批量提交。
- 规则先筛 Sink，再做污点追踪。
- 污点追踪设置最大调用深度和超时。
- Composer vendor 默认不做业务漏洞扫描，只做 SCA。

## 14. 安全与稳定性要求

1. Worker 分析源码时禁止执行被审计 PHP 代码。
2. 仅解析 AST，不 include 项目文件。
3. 解压路径必须防 Zip Slip。
4. 单文件大小、总文件数、最大递归深度需要限制。
5. Worker 超时必须可配置。
6. 规则导入需要校验 schema，避免恶意正则导致 ReDoS。
7. 漏洞证据中的源码片段需要限制长度。

## 15. 前端与产品交互

### 15.1 扫描任务页

新增展示字段：

- 语言：PHP
- 框架：Laravel/ThinkPHP/None
- PHP 文件数
- 解析失败文件数
- 高置信漏洞数
- 中低置信漏洞数

### 15.2 漏洞详情页

PHP 漏洞必须展示：

```text
Source 位置
Sink 位置
污点传播路径
调用链
Sanitizer 判断
置信度原因
修复建议
```

### 15.3 规则管理页

新增筛选：

- 语言：PHP
- 框架：Laravel、ThinkPHP
- 规则类型：Pattern、Taint、Framework、Config
- 是否需要污点验证

## 16. 验收标准

### 16.1 功能验收

- 能上传 PHP ZIP 包并完成扫描。
- 能识别 Laravel 和 ThinkPHP。
- 能输出 PHP 调用图。
- 能发现 P0 漏洞类型。
- 能展示 Source -> Sink 证据链。
- 能进入 AI 缺陷审计流程。

### 16.2 准确性验收

| 指标 | 一期目标 |
|---|---:|
| P0 规则召回率 | >= 85% |
| HIGH 误报率 | <= 20% |
| Source/Sink 定位准确率 | >= 90% |
| 框架入口识别准确率 | >= 85% |
| 解析成功率 | >= 95% |

### 16.3 工程验收

- PHP Worker 有单元测试。
- Java 集成测试覆盖 PHP pipeline。
- 规则 schema 有校验。
- 失败任务有明确错误信息。
- 日志中包含 taskId、projectId、framework、parseErrorCount。

## 17. 风险与应对

| 风险 | 影响 | 应对 |
|---|---|---|
| PHP 动态特性导致调用图不准 | 漏报/误报 | 动态调用降级置信度，引入启发式和 AI 复核 |
| 框架封装多样 | 漏报 | 优先覆盖 Laravel/ThinkPHP 高频 API，持续扩展规则 |
| Worker 与 Java 集成复杂 | 稳定性风险 | CLI facts 文件解耦，失败可诊断 |
| 规则误报高 | 用户不信任 | 强制 HIGH 必须有污点路径和上下文判断 |
| 大项目性能差 | 扫描超时 | Sink 预筛、并发解析、调用深度限制、vendor 排除 |

## 18. 推荐实施顺序

1. 先建设 `php-analysis-worker`，跑通 AST 和符号提取。
2. 再接入 Java 扫描任务，让 PHP 项目能产生基础 findings。
3. 然后构建调用图和跨方法污点。
4. 接着补 Laravel/ThinkPHP 语义，优先 SQL 注入和命令执行。
5. 最后做置信度、误报反馈、报告体验和 CI 门禁。

## 19. 一期完成定义

当以下条件全部满足时，一期视为完成：

1. 真实 Laravel 项目和 ThinkPHP 项目可完整扫描。
2. P0 漏洞类型具备 Source 到 Sink 证据链。
3. 高置信漏洞可解释、可复现、可修复。
4. fixtures 自动化测试通过。
5. HIGH 误报率不超过 20%。
6. 漏洞结果进入现有漏洞管理、AI 审计和报告导出流程。
