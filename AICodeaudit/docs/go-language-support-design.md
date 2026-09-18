# Go 语言代码审计能力建设方案

> 目标读者：架构师、后端工程师、静态分析工程师、安全规则工程师、测试与运维工程师
>
> 设计路线：以 **Go 原生分析 Worker + Neo4j 调用链 + 规则匹配 + 污点验证 + AI 复核** 为主路径，CodeQL、轻量 Go detector 和外部 SARIF 作为兜底与补充输入。

---

## 0. 架构决策：按 Java 的平台闭环建设，不复用 Java 解析器

本能力采用以下已经确认的建设路线：

```text
Go 原生 Worker -> Neo4j 调用链 -> 规则/污点分析 -> FindingEvidence -> 漏洞台账 -> AI 复核
```

这里“与 Java 相似”指的是**扫描任务、调用链存储、证据模型、漏洞运营和 AI 复核共用同一条平台主链路**；并不意味着让 Java 的源码解析器或 JVM 类型模型去解析 Go 代码。

| 决策项 | 采用方案 | 原因 |
| --- | --- | --- |
| Go 语法与语义 | 独立 Go Worker，MVP 使用 AST，后续演进到 `go/types` 与 SSA | Go 的 package、interface、method set、函数值和泛型语义与 Java 不同，语言分析必须原生实现 |
| 调用链载体 | 复用 Neo4j `Method` 节点和 `CALLS` 关系 | 与 Java 使用同一套项目隔离、链路查询、页面展示与图生命周期治理能力 |
| 污点判定 | 在 Go Worker 内完成 source/sink/sanitizer 与跨函数传播 | 污点状态、参数映射和 Go 框架模型应紧贴 Go AST/类型信息，避免跨进程传递中间语义 |
| 证据与台账 | 复用 `FindingEvidence`、漏洞台账、状态流转和报表 | 让 Go 结果与 Java/PHP 在运营层可统一筛选、分派、复核和度量 |
| AI 复核 | 复用现有 AI 编排，但按 Go 调用帧提取代码并补充 Go 语境 | 保持审计体验一致，同时避免 AI 将 Go 语义误读成 Java 模式 |
| 市场工具 | CodeQL、Semgrep、gosec 作为补充输入、回归对照和故障兜底 | 用成熟工具扩大覆盖面，但不让其替代平台的可解释证据闭环 |

明确不采用以下方案：

- 把 Go 源码交给 Java 调用图解析器处理。
- 仅接入外部扫描器并把 SARIF 直接展示为最终审计结论。
- 只构建调用图、不保存 source 到 sink 的污点证据。

---

## 1. 背景与目标

当前平台的 Java 审计主链路已经形成了较完整闭环：

```mermaid
flowchart LR
  Artifact[上传源码/制品] --> Parse[调用图解析]
  Parse --> Neo4j[(Neo4j CALLS 图)]
  Neo4j --> Rules[规则匹配]
  Rules --> Taint[污点验证]
  Taint --> Findings[(漏洞/证据落库)]
  Findings --> AI[AI 缺陷复核]
```

Go 语言审计也采用同类架构，但不直接复刻 Java 解析器。当前版本由独立 Go Worker 基于 Go 标准库 AST 构建函数级调用图，并执行轻量污点分析，再写入平台现有 Neo4j 图模型；后续升级到 `go/types`、SSA 和更完整的框架模型后，继续复用规则、漏洞台账、调用链展示和 AI 复核能力。

建设目标：

- 支持 Go 项目创建、上传、扫描、结果落库和缺陷审计闭环。
- 构建 Go 函数级调用图，支撑跨函数调用链展示。
- 支持 Go Web 框架入口识别和跨函数污点传播。
- 支持 SQL 注入、命令注入、路径遍历、SSRF、鉴权绕过、弱加密、硬编码凭证等高价值规则。
- 保持与 Java 审计体验一致：同一套扫描任务、进度、漏洞列表、调用链证据、AI 复核和报表出口。

非目标：

- 不在 Java 调用图解析器中强行解析 Go。
- 不把 CodeQL 作为 Go 主路径；CodeQL 只作为兼容、兜底和对照基线。
- 首期不追求完整指针分析和所有动态调用精确解析，对不确定链路输出降级原因。

---

## 2. 现状基线

仓库中已具备以下可复用能力：

| 能力 | 当前状态 | 后续定位 |
| --- | --- | --- |
| 语言标准化 | 已有 `LanguageCodes`，支持 `go/golang/go语言` | 继续作为全局语言入口 |
| 引擎路由 | 已新增 `GO_DEEP` | Go 默认使用 Go Deep，CodeQL 保留为兜底 |
| 前端项目配置 | 已开放 Go 语言选择 | 增加 Go 主引擎显示与状态说明 |
| Go 规则台账 | `sast_rules.language=go`，已有 Go 规则键 | 作为 Go rule pack 管理源 |
| 轻量 Go detector | 已有 SQL、命令、路径、SSRF、TLS、凭证、弱随机、JWT、鉴权规则 | 保留为 fallback 与快速检出 |
| CodeQL Go | 已支持 `go-security-extended.qls` | 保留为兜底引擎和对比基线 |
| SCA | 已支持 `go.mod/go.sum` 和 Go 生态组件 | 继续并入扫描结果汇总 |
| AI 复核 | 已能基于 finding/call_graph 提取代码 | 适配 Go 调用链帧和语言提示 |

主要缺口：

- 尚未引入 `go/types`、SSA 和指针分析，接口分派、函数值、闭包和泛型的调用目标仍是保守近似。
- 尚未支持返回值、结构体字段和 bind 后请求对象字段的跨函数污点传播。
- 多 `go.mod`、`go.work` 与依赖包类型解析目前只提供 AST 级降级，不应将结果视为编译语义完备。
- Path/SSRF 的安全判定仍依赖规则化 allowlist sanitizer；尚未内建真实路径根目录、DNS 解析和 IP 网段策略验证。

---

## 3. 市场方案对比

| 方案 | 典型能力 | 优势 | 局限 | 平台采用方式 |
| --- | --- | --- | --- | --- |
| CodeQL for Go | AST/IR、数据流、污点规则、查询语言 | 语义能力强，规则表达成熟 | 运维重，查询包治理和离线部署成本高，平台证据链需二次适配 | 作为兜底扫描和质量对照 |
| Semgrep | 规则匹配、taint mode、跨文件能力 | 规则编写快，适合快速补洞 | 调用图和平台级证据链不是核心能力 | 可作为外部 SARIF 输入 |
| gosec | Go AST/SSA 轻量安全扫描 | 快、易接 CI、Go 生态常用 | 跨过程和业务框架语义有限 | 可借鉴规则和作为 fallback |
| SonarQube Go | 质量规则、安全热点、统一治理 | 适合研发质量管理 | 深度漏洞证明和审计链路弱 | 作为结果对标，不作为主引擎 |
| 本方案 | Go Worker + Neo4j 调用链 + 污点证据 + AI 复核 | 与现有平台闭环一致，可解释、可运营、可复核 | 初期建设成本高，需要维护语言模型和规则包 | 作为 Go 审计主路径 |

结论：

- 市场工具更适合“快速扫描”，本方案更适合“审计平台能力建设”。
- 平台核心差异不在单条规则数量，而在调用链、证据、人工/AI 复核和漏洞闭环。
- 最优策略是以自研 Go Worker 作为主引擎，同时保留 CodeQL/Semgrep/gosec 的结果导入能力，形成多源对照和兜底。

---

## 4. 总体架构

### 4.1 主链路

```mermaid
flowchart TB
  Upload[上传 Go 源码包] --> Ingest[扫描任务创建]
  Ingest --> Unpack[解包与清单解析]
  Unpack --> Worker[Go Analysis Worker]
  Worker --> Symbols[包/函数/方法索引]
  Worker --> CallGraph[调用图构建]
  Worker --> DataFlow[污点传播]
  CallGraph --> Neo4j[(Neo4j Go CALLS 图)]
  DataFlow --> Evidence[Finding Evidence]
  Neo4j --> RuleMatch[规则命中与链路查询]
  RuleMatch --> Findings[(vulnerabilities/project_findings)]
  Evidence --> Findings
  Findings --> AI[AI 缺陷复核]
  Findings --> Report[报表/漏洞运营同步]
```

### 4.2 组件职责

| 组件 | 职责 |
| --- | --- |
| `ScanPipelineService` | 创建任务、冻结语言/引擎/规则版本、生成扫描上下文 |
| `GoDeepStaticAnalysisEngine` | 后端 Go 主引擎适配器，负责调用 Worker、处理超时与失败 |
| `go-analysis-worker` | 解析 Go 项目、构建调用图、执行规则、输出证据 |
| Neo4j | 保存 Go 函数节点和 `CALLS` 关系，供链路查询与展示 |
| `sast_rules` | 管理 Go 规则元数据和结构化 source/sink/sanitizer 配置 |
| Finding 持久化服务 | 将 Worker findings 转为现有漏洞和证据模型 |
| AI 复核服务 | 按 Go 调用链帧提取代码块，生成语言相关提示词 |

---

## 5. Neo4j 调用链设计

### 5.1 节点模型

短期复用现有 `Method` 节点，新增或填充 Go 语义属性：

| 属性 | 示例 | 说明 |
| --- | --- | --- |
| `projectId` | `101` | 项目隔离 |
| `language` | `go` | 语言标识 |
| `logicalId` | `go:github.com/acme/app/internal/user#Service.GetUser(context.Context,string)(*User,error)` | 规则和链路稳定 ID |
| `className` | `github.com/acme/app/internal/user.Service` | 兼容现有 UI 字段，Go 中表示 package + receiver |
| `methodName` | `GetUser` | 函数或方法名 |
| `signature` | `func (s *Service) GetUser(ctx context.Context, id string) (*User, error)` | 原始签名 |
| `file` | `internal/user/service.go` | 源码文件 |
| `startLine/endLine` | `42/67` | 函数范围 |
| `packageName` | `github.com/acme/app/internal/user` | Go package import path |
| `receiverType` | `*Service` | 普通函数为空 |
| `modulePath` | `github.com/acme/app` | Go module |

### 5.2 边模型

继续使用 `CALLS`：

| 属性 | 示例 | 说明 |
| --- | --- | --- |
| `line` | `58` | 调用点行号 |
| `callExpr` | `repo.FindByID(ctx, id)` | 调用表达式 |
| `dispatchType` | `direct/interface/function_value/unresolved` | 调用解析类型 |
| `confidence` | `HIGH/MEDIUM/LOW` | 解析置信度 |
| `argMapping` | `[0,1]` | 调用实参到被调函数形参的映射 |

### 5.3 logicalId 规则

普通函数：

```text
go:<module>/<package>#<function>(<paramTypes>)(<returnTypes>)
```

方法：

```text
go:<module>/<package>#<receiverType>.<method>(<paramTypes>)(<returnTypes>)
```

约束：

- 使用 import path + receiver + 函数签名保证唯一性。
- 泛型函数记录类型参数声明，但规则匹配默认不要求实例化类型完全一致。
- 无法解析完整类型时保留源码签名，并将 `confidence=LOW`。

---

## 6. Go Worker 设计

### 6.1 技术选型

当前 MVP 使用 Go 标准库分析栈：

- `go/parser`、`go/ast`、`go/token`：基础语法树、函数索引、调用表达式和位置信息。
- 标准库 `archive/zip`：源码目录和 ZIP 制品读取。
- Go 原生 `context`、HTTP 和并发原语：异步任务、取消、队列和资源限制。

后续增强引入：

- `go/types`：类型检查、接口实现和选择器解析。
- `golang.org/x/tools/go/packages`：module/workspace 加载。
- `golang.org/x/tools/go/ssa`、`golang.org/x/tools/go/callgraph`：数据流、函数值、闭包和更精确的调用图。

### 6.2 Worker 输入

后端提交分析请求：

```json
{
  "projectId": 101,
  "taskId": 202,
  "language": "go",
  "artifactPath": "/data/uploads/app.zip",
  "analyzerOptions": {
    "rulePack": {
      "schemaVersion": "go-deep-rule-pack/v1",
      "version": "go-rule-pack/v1:sha256",
      "rules": [
        {
          "ruleCode": "go-ssrf",
          "sourcePatterns": ["\\.URL\\.Query\\(\\)\\.Get\\s*\\("],
          "sinkPatterns": ["http\\.NewRequest\\s*\\("],
          "sanitizerPatterns": ["url\\.JoinPath\\s*\\("],
          "options": {}
        }
      ]
    },
    "options": {
      "includeTests": false,
      "includeGenerated": false,
      "maxCallDepth": 12,
      "timeoutSeconds": 1800
    }
  }
}
```

### 6.3 Worker 输出

Worker 返回统一结果：

```json
{
  "status": "success",
  "language": "go",
  "analyzerVersion": "go-deep/1.0.0",
  "modulePath": "github.com/acme/app",
  "callGraph": {
    "nodes": [],
    "edges": []
  },
  "findings": [],
  "metrics": {
    "packageCount": 24,
    "functionCount": 640,
    "callEdgeCount": 2180,
    "findingCount": 8,
    "unresolvedCallCount": 32
  },
  "warnings": []
}
```

后端负责：

- 将 `callGraph.nodes/edges` 写入 Neo4j。
- 将 `findings` 转为 `VulnerabilityDTO` 和 `FindingEvidence`。
- 记录 `analyzerVersion`、`rulePack.version` 和关键 metrics，保证结果可追溯。

### 6.4 降级策略

| 场景 | 处理 |
| --- | --- |
| 无 `go.mod` | 按单模块源码包解析，modulePath 使用上传包根目录名 |
| 多 `go.mod` | 每个 module 独立分析，再按 workspace 合并结果 |
| 依赖缺失 | 保留项目内调用图，外部包 sink/source 用规则摘要识别 |
| 类型检查失败 | 降级到 AST 调用图，finding 标记 `INCONCLUSIVE` |
| 接口分派多目标 | 保留多个候选边，按预算限制路径数量 |
| 函数值/闭包无法唯一解析 | 输出 `dispatchType=function_value/unresolved` |
| 超时 | 返回已完成 partial 结果和 warnings，不静默成功 |

---

## 7. 规则与污点模型

### 7.1 规则来源

Go 规则继续由 `sast_rules` 管理，新增结构化配置能力：

| 字段 | 作用 |
| --- | --- |
| `language=go` | 规则语言隔离 |
| `pattern` | 兼容字段，保存规则键，如 `go-ssrf` |
| `ruleType` | 漏洞类型，如 `SSRF` |
| `severity` | 严重级别 |
| `sourcePattern` | 数据库历史兼容字段；转换为 Worker 的 `sourcePatterns` |
| `methodSinkPattern` | 数据库历史兼容字段；转换为 Worker 的 `sinkPatterns` |
| `sanitizerPattern` | 数据库历史兼容字段；转换为 Worker 的 `sanitizerPatterns` |
| `rule_schema_version` | 规则语义版本 |

后端在任务开始时生成 Go rule pack，下发 Worker，避免扫描过程中规则热更新导致结果不可复现。Worker 会实际消费
`sourcePatterns`、`sinkPatterns`、`sanitizerPatterns`；正则非法时生成 `GO_RULE_PATTERN_INVALID` warning，并跳过该模式。
当 Worker 返回新 `findings` 而未返回旧 `legacyRuleResults` 时，后端会按 rule code 生成兼容分组行，保证旧扫描快照、
规则组统计和前端汇总继续可用，但漏洞证据和 AI 复核仍以 `UnifiedFinding` 为准。

### 7.2 首批规则

| 规则键 | 类型 | 首期要求 |
| --- | --- | --- |
| `go-sql-injection` | SQL 注入 | HTTP 输入进入动态 SQL 文本参数 |
| `go-command-injection` | 命令注入 | HTTP 输入进入 `exec.Command` 或 shell |
| `go-path-traversal` | 路径遍历 | HTTP 输入进入文件读写或 `http.ServeFile` |
| `go-ssrf` | SSRF | HTTP 输入进入服务端出站 URL |
| `go-insecure-tls` | 不安全 TLS | `InsecureSkipVerify=true` |
| `go-hardcoded-credential` | 硬编码凭证 | 密钥、token、云 AK/SK |
| `go-weak-crypto` | 弱加密 | MD5、SHA1、DES、RC4 |
| `go-weak-random` | 弱随机数 | 安全敏感值使用 `math/rand` |
| `go-jwt-auth-bypass` | JWT 绕过 | 缺少 alg allowlist 或接受 none |
| `go-auth-middleware-bypass` | 鉴权绕过 | 认证失败后继续执行 handler |

### 7.3 Source 模型

当前已实现：

- 标准库 `net/http`：`r.URL.Query().Get`、`r.FormValue`、`r.PostFormValue`、`r.PathValue`、`r.Header.Get`、`r.Cookie`、`r.Body`。
- 环境变量：`os.Getenv`。
- 规则包默认提供 Gin/Echo/Fiber 的 query、param、header、form 等返回值 API 模式；通过 `sourcePattern` 可按项目框架扩展。

Phase 2/3：

- `ShouldBind*`、`Bind*`、`BodyParser` 等“写入请求对象”的 API 需要配合结构体字段传播后才可作为完整 source 使用。
- `os.Args`、消息队列 payload、RPC metadata 和自定义框架 request wrapper 通过 framework model 增补。

### 7.4 Sink 模型

当前已实现：

- SQL：`database/sql` 的 `Query/QueryContext/QueryRow/QueryRowContext/Exec/ExecContext`，只检查 SQL 文本参数，避免把参数化绑定值误报为 SQL 注入。
- 命令：`os/exec.Command`、`CommandContext`、`sh -c`、`bash -c`。
- 文件：`os.Open`、`os.ReadFile`、`os.WriteFile`、`os.Create`、`http.ServeFile`。
- SSRF：`http.Get`、`http.Post`、`http.NewRequest`、`client.Do`。
- 鉴权：JWT `Parse/ParseWithClaims` 与 `SigningMethodNone`、认证失败后仍执行 `Next/ServeHTTP/Handle` 的候选检测。
- 加密：弱算法和弱随机 API。

Phase 2/3：ORM raw SQL、JWT keyfunc/alg 白名单的语义证明、Gin/Echo/Fiber middleware abort 语义和跨包框架模型。

### 7.5 Sanitizer 模型

Sanitizer 必须按安全上下文隔离：

- SQL：参数化查询、占位符绑定、ORM 安全 query builder。
- Path：`filepath.Clean` 后必须有根目录前缀约束或 allowlist。
- SSRF：scheme/host/IP allowlist，内网地址过滤。
- Command：命令名和参数 allowlist，不认可 shell 字符串拼接。
- XSS/模板：`html/template` 自动转义，不跨上下文消污。

当前 Worker 只把规则包中显式配置或默认提供的 sanitizer 应用于对应规则；不会把 `url.QueryEscape`、`url.PathEscape` 当作路径遍历的全局 sanitizer。原因是 URL 编码不能证明文件路径位于允许根目录内。

---

## 8. 后端接入设计

### 8.1 新增引擎编码

新增：

```java
public static final String GO_DEEP = "GO_DEEP";
```

语言与引擎矩阵：

| 语言 | 默认引擎 | 可选引擎 |
| --- | --- | --- |
| Java | `INTERNAL` | `INTERNAL`、`CODEQL`、`JAVA_DEEP` |
| Go | `GO_DEEP` | `GO_DEEP`、`CODEQL` |
| PHP | `PHP_SAST` | `PHP_SAST` |

`AnalysisEngineLanguageSupport` 需要：

- `defaultEngineForLanguage(go)` 返回 `GO_DEEP`。
- `supports(GO_DEEP, go)` 返回 true。
- 非 Go 语言禁止选择 `GO_DEEP`。

### 8.2 新增后端适配器

新增：

- `GoDeepStaticAnalysisEngine`
- `GoDeepWorkerClient`
- `GoDeepWorkerProperties`
- `GoDeepRulePackService`
- `GoDeepFindingPersistenceService`
- `GoDeepCallGraphPersistenceService`

配置：

```properties
analysis.go-deep.worker.enabled=true
analysis.go-deep.worker.endpoint=http://go-analysis-worker:18085
analysis.go-deep.worker.api-key=
analysis.go-deep.worker.connect-timeout-millis=3000
analysis.go-deep.worker.read-timeout-millis=60000
analysis.go-deep.worker.poll-interval-millis=1500
analysis.go-deep.worker.poll-timeout-seconds=3600
analysis.go-deep.worker.include-tests=false
analysis.go-deep.worker.include-generated=false
analysis.go-deep.worker.max-call-depth=12
analysis.go-deep.worker.max-paths-per-finding=20
```

### 8.3 扫描流水线

Go 主路径阶段：

1. `PREPARE`：校验项目语言、引擎、上传包、规则版本。
2. `ANALYSIS`：提交 Go Worker，轮询进度。
3. `PERSIST_CALLGRAPH`：写入 Neo4j Go 调用图。
4. `SAST_SCAN`：落库 Worker findings 和证据。
5. `COMPONENT_SCAN`：执行 Go SCA。
6. `MERGE_FINDINGS`：合并漏洞台账和增量结果。

注意：

- Go 主路径不进入 Java `CallGraphParseService`。
- `GO_DEEP` 的 `skipCallGraph` 在任务创建时强制为 `true`；即使调用方传入 `false`，也只允许 Go Worker 构建并回写调用图。
- Go 的 `call_graph` 字段仍输出现有 AI 能解析的 relationship 结构。
- Worker partial 成功时，任务状态可成功但必须展示 warnings；核心阶段失败时任务失败。

---

## 9. 前端与产品体验

### 9.1 项目配置

- Go 项目默认引擎显示为 `Go 高精度引擎`。
- 若 Worker 未启用，前端可提示“Go 高精度引擎不可用”，允许选择 CodeQL 兜底。
- 保持上传、扫描、进度、缺陷审计入口与 Java 项目一致。

### 9.2 规则管理

- Go 规则保留独立标签页。
- 规则键继续用于兼容轻量 detector。
- 新增结构化配置编辑能力：sources、sinks、sanitizers、危险参数槽位、框架模型。
- 导入导出必须包含 `language`、`rule_schema_version` 和 Go 专用配置。

### 9.3 调用链展示

Go 调用链帧展示：

```text
github.com/acme/app/internal/user.(*Service).GetUser
internal/user/service.go:42-67
```

展示内容：

- package、receiver、function、文件、行号。
- source -> propagation -> sink 证据步骤。
- 不确定边标注 `interface dispatch`、`function value` 或 `unresolved`。

### 9.4 AI 复核

AI prompt 增加 Go 语境：

- 当前语言：Go。
- 框架：net/http、Gin、Echo、Fiber。
- 证据类型：source、call、assignment、return、field、sink、sanitizer。
- 修复建议偏好：参数化 SQL、allowlist、context-aware API、避免 shell 拼接、路径根目录约束。

---

## 10. 实施阶段

### Phase 1：Go Worker 与 Neo4j 调用图骨架（已完成）

周期：1-2 周

交付：

- 新增 `GO_DEEP` 引擎编码和语言路由。
- 新增 `go-analysis-worker` 服务骨架。
- Worker 能解析 Go module，输出函数节点和直接调用边。
- 后端能将 Go 调用图写入 Neo4j。
- 前端可选择 Go 高精度引擎并完成扫描任务。

验收：

- 上传一个 Gin 或 net/http 项目，Neo4j 中出现 Go 函数节点和 `CALLS` 边。
- Java 项目扫描行为不变。

### Phase 2：Go 规则匹配与单函数污点（基础能力已完成）

周期：1-2 周

交付：

- 生成 Go rule pack。
- 支持 source/sink/sanitizer 基础配置。
- 支持 SQL 注入、命令注入、路径遍历、SSRF 的函数内证明。
- finding 落库并生成基础 evidence。

验收：

- 单函数 Go 漏洞样例命中。
- 参数化 SQL、路径 allowlist、固定 URL 不误报。

### Phase 3：跨函数调用链与污点传播（实参与形参已完成）

周期：2-3 周

交付：

- 已支持实参到形参的固定点传播；补齐返回值、结构体字段和接口分派的保守传播。
- `call_graph.relationship` 输出 source 到 sink 的完整链。
- AI 复核能提取 Go 链路代码块。

验收：

- Gin handler -> service -> repository -> SQL sink 可输出完整链。
- net/http handler -> helper -> http.Client.Do 可输出 SSRF 链。
- 不确定接口分派输出 `INCONCLUSIVE` 和降级说明。

### Phase 4：工程化与产品化（基础设施已完成，语义增强待完成）

周期：2-4 周

交付：

- 增量扫描支持 Go 文件影响面。
- Worker 指标、超时、限流、日志、健康检查。
- Docker/离线包加入 Go Worker 和可选 Go toolchain。
- 多源对照：CodeQL/Semgrep/gosec SARIF 可导入并与主引擎结果去重。

验收：

- 大型 Go 项目扫描不会拖垮主后端。
- 增量扫描与全量扫描差异可观测。
- 离线环境可部署并完成样例扫描。

---

## 11. 测试方案

### 11.1 单元测试

- `LanguageCodesTest`：Go 语言归一化。
- `AnalysisEngineLanguageSupportTest`：Go 默认引擎和兼容矩阵。
- Worker parser tests：module、package、function、method、interface、closure。
- Worker rule tests：source、sink、sanitizer、危险参数槽位。
- 后端 mapper tests：Worker finding -> `VulnerabilityDTO` / `FindingEvidence`。

### 11.2 集成测试

样例项目：

| 样例 | 预期 |
| --- | --- |
| `go-gin-sqli` | handler 参数跨 service/repo 到 SQL sink |
| `go-nethttp-ssrf` | URL 参数跨 helper 到 `client.Do` |
| `go-command-injection` | 参数进入 shell 命令 |
| `go-path-traversal` | 参数进入文件读取 |
| `go-safe-sql` | 参数化查询不报警 |
| `go-safe-path` | clean + root allowlist 不报警 |
| `go-interface-dispatch` | 多实现分派标记不确定或按实际目标证明 |
| `go-multi-module` | 多 module 分析结果正确合并 |

### 11.3 质量基线

- 建立 Go 漏洞 fixture corpus，按规则统计 TP/FP/FN/TN。
- 引入开源靶场和真实脱敏样本做回放。
- 每条高危规则发布前至少覆盖正例、反例、跨函数例和 sanitizer 例。
- 与 CodeQL/gosec 对照，记录差异但不要求完全一致。

---

## 12. 风险与控制

| 风险 | 影响 | 控制 |
| --- | --- | --- |
| Go 类型检查依赖下载失败 | 调用图不完整 | 支持 vendor、本地 module cache、AST 降级和明确 warning |
| 接口/函数值调用难以精确 | 误报或漏报 | 记录 dispatchType 和 confidence，不确定链路进入人工复核 |
| Worker 资源消耗过高 | 扫描阻塞 | 独立进程、队列、超时、并发限流、partial 结果 |
| 规则表达不够结构化 | 难以扩展 | 从 v1 起引入 rule pack schema 和版本指纹 |
| Neo4j 与 Java 节点混淆 | 跨语言误查询 | 强制写入 `language=go` 和 `projectId`，查询按语言过滤 |
| AI 误读 Go 证据 | 复核质量下降 | Prompt 增加 Go 语言、框架、证据步骤和不确定边说明 |

---

## 13. 完成定义

Go 语言代码审计能力达到生产可用，需要满足：

- Go 项目默认使用 `GO_DEEP` 主引擎。
- Worker 能稳定解析标准 Go module 和常见 monorepo。
- Neo4j 可展示 Go 函数级调用链。
- 高危规则至少覆盖 SQL 注入、命令注入、路径遍历、SSRF。
- finding 包含文件、行号、函数、规则、source/sink、调用链和降级原因。
- AI 缺陷审计能读取 Go 调用链并输出结论。
- CodeQL、轻量 detector、SCA 结果可作为补充来源进入统一台账。
- Java/PHP 现有扫描链路不受影响。

---

## 14. 当前落地状态

截至 2026-09-01，本方案已经在仓库中形成可运行的第一版闭环：

| 模块 | 已落地内容 |
| --- | --- |
| 引擎路由 | 新增 `GO_DEEP`，Go 默认使用 Go Deep；仍兼容 CodeQL |
| Go Worker | `go-analysis-worker` 独立进程，提供异步提交、查询、取结果、取消和健康检查接口 |
| 源码读取 | 支持源码目录和 `.zip`，过滤测试文件、依赖目录和非法路径，并限制单文件/总大小 |
| AST 分析 | 使用 Go 标准库 `go/parser`、`go/ast`、`go/token` 构建 package、函数、方法和直接调用边 |
| 调用图 | 输出稳定 `logicalId`，边包含调用行、表达式、分派类型、置信度和参数映射 |
| 污点分析 | 支持 HTTP/环境变量 source、SQL/命令/路径/SSRF sink，支持局部变量和实参到形参的固定点传播 |
| 规则 | 后端从 `sast_rules` 冻结 Go rule pack，下发 Worker；实际消费 `sourcePattern`、`methodSinkPattern`、`sanitizerPattern`，并合并规则 options 与版本指纹 |
| 安全语义 | SQL 仅追踪 SQL 文本参数；sanitizer 按规则隔离；URL escape 不会掩盖路径遍历风险；JWT/鉴权中间件提供候选检测 |
| 结果落库 | Worker findings 复用现有 FindingEvidence 和漏洞台账，调用图写入 Neo4j `Method/CALLS`；保留 Worker 原始图用于审计追溯 |
| AI 复核 | AI 源码提取已识别 Go `logicalId`，可从归档中的 `.go` 文件定位函数声明并安全提取函数体；Go evidence 会携带文件、行号与完整度 |
| AI 调用链兼容 | Finding 的 `call_graph` 同时保留 Worker `nodes/edges`，并由 evidence steps 投影为既有 `relationship` 路径，复用现有 AI 调用链上下文能力 |
| 旧链路兼容 | `UnifiedFinding` 投影为旧分组结果，修复扫描快照、规则组数量和前端统计为 0 的集成断点 |
| 降级 | Worker 不可用时回落内置 Go detector，并记录 `GO_DEEP_COMPAT_FALLBACK` |
| 部署 | Docker Compose 增加 `go-analysis-worker`，只读挂载 `/app/uploads`；Docker 环境默认启用 `GO_DEEP_WORKER_ENABLED=true`，本地配置保持显式启用 |

当前版本是“可运行的 AST + 轻量污点 MVP”，并非完整的 Go 编译语义引擎。接口分派、函数值、闭包、泛型实例化、返回值/结构体字段传播、bind 请求对象字段、`go.work` 和依赖包类型解析属于下一阶段增强项；分析结果会通过 `completeness`、`confidence` 和 warning 表达不确定性。

## 15. Worker 接口契约

### 15.1 提交分析

```http
POST /worker/v1/analysis-runs
X-Worker-Token: <token>
Content-Type: application/json
```

请求体复用后端 `AnalysisRequest`，关键字段如下：

```json
{
  "analysisRunId": "2026-go-deep-001",
  "projectId": 101,
  "taskId": 202,
  "engine": "GO_DEEP",
  "language": "go",
  "artifactPath": "/app/uploads/project-101/source.zip",
  "profile": "DEEP",
  "modelPackVersion": "go-sast-rules-xxxxxxxx",
  "analyzerOptions": {
    "rulePack": {
      "schemaVersion": "go-deep-rule-pack/v1",
      "version": "go-sast-rules-xxxxxxxx",
      "rules": []
    }
  }
}
```

返回 `202 Accepted`，状态初始为 `QUEUED`：

```json
{
  "analysisRunId": "2026-go-deep-001",
  "engine": "GO_DEEP",
  "state": "QUEUED",
  "requestedEngine": "GO_DEEP",
  "effectiveEngine": "GO_DEEP"
}
```

### 15.2 查询、取结果和取消

```http
GET  /worker/v1/analysis-runs/{analysisRunId}
GET  /worker/v1/analysis-runs/{analysisRunId}/result
POST /worker/v1/analysis-runs/{analysisRunId}/cancel
GET  /healthz
```

结果状态采用 `QUEUED/RUNNING/COMPLETED/FAILED/CANCELLED`。只有 `COMPLETED` 状态允许取结果；解析不完整时仍可完成，但 `completeness=PARTIAL`，并返回 warning。资源超时属于“可交付的部分结果”：Worker 在可观测检查点停止后返回 `COMPLETED + PARTIAL + GO_ANALYSIS_TIMEOUT`，平台不把它误报为完整扫描；队列取消和进程级失败仍分别返回 `CANCELLED`、`FAILED`。

## 16. 本地运行与验收

### 16.1 启动 Worker

```bash
cd go-analysis-worker
GO_ANALYSIS_WORKER_ADMIN_TOKEN=dev-token go run ./cmd/worker
```

默认监听 `:18085`。后端本地配置默认关闭远程 Worker；联调时设置：

```properties
analysis.go-deep.worker.enabled=true
analysis.go-deep.worker.endpoint=http://127.0.0.1:18085
analysis.go-deep.worker.api-key=dev-token
analysis.go-deep.worker.auth-header-name=X-Worker-Token
```

### 16.2 Worker 验证

```bash
cd AICodeaudit/go-analysis-worker
gofmt -w .
go test ./...
go vet ./...
docker build -t go-analysis-worker .
```

### 16.3 Compose 前置条件

`docker-compose.yml` 通过 `DIFY_DOCKER_DIR` include Dify 的 compose 文件和 `.env`。因此完整 Compose 校验前必须先准备对应目录，例如：

```bash
export DIFY_DOCKER_DIR=/path/to/dify/docker
test -f "$DIFY_DOCKER_DIR/.env"
docker compose config --quiet
```

不含 Dify 的部署可直接使用 `docker-compose.standalone.yml`，但仍需提供项目要求的数据库、JWT 和许可证环境变量。

## 17. Neo4j 写入约定

Go Worker 不直接连接 Neo4j。后端 `GoDeepCallGraphPersistenceService` 将 Worker 的逻辑图转换为现有模型：

- 节点：`Method`，强制写入 `projectId`、`language=go`、`logicalId`、文件和行号属性。
- 关系：`CALLS`，使用项目隔离后的 storage id，保留 `line`、`callExpr`、`dispatchType`、`confidence`、`argMapping`。
- 生命周期：按 `graphBuildId` 写入 pending 图，成功后 promote，失败时 rollback，避免半成品覆盖已有调用图。
- 证据：finding 的 evidence steps 保存 source/sink 位置；调用图序列化附件供 AI 复核和审计追溯。

该方式与 Java 的 Neo4j 调用链体验一致，但解析器、语义模型和污点传播留在 Go Worker 内，避免让 Java 解析器承担 Go 语法和类型系统差异。

## 18. 与市场方案的最终定位

本方案不追求替代市场工具的全部规则，而是把市场工具的优势放进平台闭环：

| 能力维度 | Go Deep 主路径 | CodeQL/Semgrep/gosec 等 |
| --- | --- | --- |
| Go 语义分析 | 自研 Worker，可逐步升级到 types/SSA | 直接复用成熟分析能力 |
| 调用链运营 | Neo4j、项目级链路、AI 复核和证据复用 | 通常需要平台二次适配 |
| 规则供给 | 平台 `sast_rules` 和版本化 rule pack | 外部规则包或 SARIF |
| 结果治理 | 统一 finding、漏洞台账、人工状态和报表 | 作为补充来源并做去重 |
| 首次建设成本 | 较高 | 较低 |
| 长期平台价值 | 高，适合沉淀企业框架模型和审计经验 | 适合快速补充覆盖面 |

因此生产策略是：`GO_DEEP` 负责平台主链路和可解释证据，CodeQL/Semgrep/gosec 负责覆盖面补充、回归对照和 Worker 故障兜底；两类结果通过 finding key、规则代码、文件/行号和证据摘要进行归并。

## 19. 当前交付状态

本方案已完成首版工程落地：

- Go 原生 Worker 已实现 AST 函数索引、调用图、轻量跨函数污点传播、规则检测、ZIP/目录输入、跨平台 ZIP 路径安全校验、超时/取消/队列和 HTTP 生命周期接口。
- 后端已接入 `GO_DEEP` 引擎、Worker 客户端、规则包下发、FindingEvidence 持久化、项目隔离的 Neo4j `Method/CALLS` 图写入，以及失败回滚。
- Go 任务创建时强制 `skipCallGraph=true`，不会进入现有 Java `CallGraphParseService`；Go 调用图只由原生 Worker 生成并回写。
- AI 复核继续复用平台已有证据提取链路，同时保留 Worker 原始 `nodes/edges`，便于审计追溯和后续升级。

已完成的本地验证：

```bash
cd go-analysis-worker
go test ./...
go vet ./...

cd ../backend
./mvnw -q -Denforcer.skip=true \
  -Dtest=ScanPipelineServiceTest,GoDeepFindingPersistenceServiceTest,\
CallChainCodeExtractorTest,AuditEvidenceContextServiceTest,\
GoDeepStaticAnalysisEngineTest,GoDeepRulePackServiceTest,\
FindingEvidencePersistenceServiceTest,GoDeepCallGraphPersistenceServiceTest test

cd ..
docker compose -f docker-compose.standalone.yml config --quiet
```

Go Worker HTTP 生命周期测试覆盖 token 鉴权、任务提交、轮询完成、结果读取、`go-sql-injection` Finding 和调用图返回；调用图持久化测试覆盖项目隔离、`language=go`、`logicalId`、文件/行号、`CALLS` 边、`GO_WORKER` 来源、`graphBuildId` 和失败回滚。

此外，使用本地 Neo4j 5.26 临时实例执行了真实数据库并发 `CALLS` 写入集成测试：

```bash
CALLGRAPH_NEO4J_INTEGRATION=true \
CALLGRAPH_NEO4J_URI=bolt://127.0.0.1:17687 \
CALLGRAPH_NEO4J_USER=neo4j \
CALLGRAPH_NEO4J_PASSWORD=<password> \
./mvnw -q -Denforcer.skip=true \
  -Dtest=MethodCallGraphNeo4jIntegrationTest test
```

该测试已通过，覆盖节点写入、关系写入、并发关系写入、瞬态死锁重试、项目数据计数和测试数据清理。

镜像构建命令为：

```bash
cd go-analysis-worker
docker build -t go-analysis-worker:local .
```

本次环境中该命令因访问 Docker Hub 拉取 `docker/dockerfile:1.7` 超时而未完成，需在具备镜像缓存或可访问 Docker Registry 的环境中重新执行；这不影响 Go 单元测试、静态检查、后端聚焦测试和真实 Neo4j 集成测试结果。完整 Go 扫描任务仍需在部署后的应用环境中使用实际数据库、上传制品和 Worker 配置做验收。
