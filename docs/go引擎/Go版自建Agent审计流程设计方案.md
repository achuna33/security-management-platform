# Go 版自建 Agent 审计流程设计方案

> **2026-09-18 状态**：Java 侧 Dify Chat/Workflow 已拆除，审计走 `NativeAgentRuntime`（直连 LLM）。
> 目标从「替换 Dify 编排链路」改为「用 Go 实现对等 NativeAgent + Orchestrator」。
> 本文后半仍保留历史「薄 Dify、厚 Backend」组件对照，**不再作为实现依据**。
> Go NativeAgent 请按 [自建 Agent 体系设计开发方案](../自建Agent体系设计开发方案.md) 设计：
> OpenAI / DashScope / Anthropic SSE、进程内补码、`ai_chat_sessions` 回放。不要再实现 Dify 客户端 / DSL 同步。
> **与 Java 拆除 PR 并行**：本文档/设计不挡 Java PR-1～7。
> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时设计留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。P2 命名已收敛：`/test-dify` 别名移除（仅保留 `/test-agent`）、`difyCalls`→`llmCalls`、`supplementInDify`→`supplementInProcess`——下文 Go 契约示例中的旧字段名属历史，落地实现请按新名。
> **P4 契约下线（2026-10，TODO-157）**：
> - Java / Go 两侧的 HTTP 补码回调端点与 `rest-supplement-methods` 契约（2 schema + 3 fixture）均已删除；补码统一为**进程内工具 / 库调用**，文中 `${SUPPLEMENT_CALLBACK_URL}` 占位符已不存在。
> - Go 编排服务当前对外的 HTTP 面**仅 `/healthz`**：`POST /api/ai-audit/supplement-methods`、`GET /internal/supplement-bindings/{token}` 均已删除；补码域组件保留为 Go 包（`internal/supplement` 等），供编排器**进程内**调用。
> - 配置键 `ai.audit.supplement-in-dify` / `ai.audit.supplement-in-dify-project-ids` 为**历史键名**：Go 侧仅 Go 标识符改名，`.env` / 配置文件中的键值保留以兼容旧部署。

**文档版本**: v1.1
**设计日期**: 2026-09-07（2026-09-18 改为 NativeAgent）
**对应 Java 实现**: `AICodeaudit/backend`（Spring Boot）+ `NativeAgentRuntime`
**设计原则**: 深 Runtime 内循环 + Orchestrator 外循环；契约不变；逐组件对等迁移

---

## 一、目标与范围

将当前 Java（Spring Boot）实现的自建 Agent 审计流程，在 Go 侧设计一套**职责对等、契约兼容**的方案，使得：

1. Go 服务可以**整体替换** Java backend 中的 NativeAgent + HitDefectAuditOrchestrator（LLM SSE、内循环补码、批量审计编排），也可以与 Java 服务**并存灰度**（`ai.audit.orchestrator=JAVA|GO`，按项目切换）。
2. **对外契约不变**：前端 SSE 事件格式、`/api/ai-audit/*` REST 契约保持不变。**无跨进程补码回调**；`conversationId` 写 `native:{sessionId}`。
3. 沿用现有 MySQL 数据模型（`ai_chat_sessions`、`env_variables`、审计日志表等），不引入新的存储依赖。`projects.dify_api_key` 只停写、不 DROP。

不在范围内：SAST 扫描引擎（已由 `go-analysis-worker` 承担）、前端页面、本地 RAG 实现（本期暂停）、Dify 平台。

---

## 二、Java 现状组件清单（迁移对象）

以下组件均位于 `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/`，构成本次设计的迁移基线。

### 2.1 配置与 DSL 资源层

| Java 组件 | 职责 | 关键细节 |
|---|---|---|
| `config/DifyRuntimeConfig` | 统一读取 Dify 配置 | 顺序：Spring Environment 属性 → `System.getenv` → `env_variables` 表（需 enabled）→ 默认值 |
| `utils/DifyDslPaths`（194 行） | DSL 文件定位 | 4 个源文件（默认/补码 × yml/template）+ jar 外 `config/dify-dsl/` 运行时目录 + project-/system- 级副本 |
| `resources/AI代码审计应用*.yml` | Dify 工作流 DSL | 模板占位符 `${AUDIT_LLM_MODEL}` 等 |

### 2.2 工作流同步层

| Java 组件 | 职责 | 关键细节 |
|---|---|---|
| `service/DifyWorkflowSyncService`（1675 行） | DSL 导入 Dify 并发布、回写 API Key | Console 登录态缓存（token/cookie）；`POST /console/api/apps/imports`（yaml-content，pending→confirm）；`publishWorkflowAndSyncApiKey`；dataset 可达性校验；占位符渲染；知识检索节点 `dataset_ids` 打补丁；provider 补全 |
| | DSL 两种 flavor | `default`（现网）/ `supplement`（灰度补码模版），由 `SupplementInDifyPolicy` 按项目选择 |

占位符清单（`renderDslPlaceholders`）：

```
${AUDIT_LLM_MODEL}        审计模型名（快照优先，回退 DIFY_LLM_MODEL_AUDIT）
${AUDIT_LLM_PROVIDER}     审计模型 provider（仅快照）
${RAG_LLM_MODEL}          RAG 模型名（快照优先，回退 DIFY_LLM_MODEL_RAG）
${RAG_LLM_PROVIDER}       RAG 模型 provider（仅快照）
${SUPPLEMENT_CALLBACK_URL} = {ai.audit.supplement-callback-base-url} + /api/ai-audit/supplement-methods
                           默认 base = http://host.docker.internal:8080
```

### 2.3 项目工作流服务层

| Java 组件 | 职责 |
|---|---|
| `audit/ai/ProjectDifyWorkflowService`（274 行） | `getReadiness`（hasApiKey/hasAuditModel/hasDataset/dslFlavor）、`ensureReady`（无知识库→bare DSL；有→dataset DSL；显式选模型或补码灰度→强制重同步）、`resolveStreamClient`（延迟解析项目 API Key） |

### 2.4 流式客户端层

| Java 组件 | 职责 | 关键细节 |
|---|---|---|
| `utils/DifyStreamClient`（886 行） | SSE 流式调用 `/v1/chat-messages` | 连接 10s / 读 120s 超时；最多 2 次重试、退避 1200ms×n；`conversation_not_exists` 透明重建会话；`StreamHandle` 可取消；线程池 4–16 + CallerRunsPolicy |
| | 事件解析 | answer 增量（text_chunk / workflow_finished.outputs / 多路径 answer）、thinking（agent_thought）、工作流进度行（`▸ 节点 …` / `✓ 节点`）、未解析占位符残片过滤（`^\d{9,16}\.[A-Za-z_]\w*$`） |
| | 错误人性化 | no provider / invalid_api_key / 余额不足（GLM 1113）/ model_not_found / 限流（429）/ 瞬态流错误 / 工作流失败判定（`isWorkflowFailureMessage`） |

### 2.5 审计编排层

| Java 组件 | 职责 | 关键细节 |
|---|---|---|
| `audit/ai/HitDefectAuditOrchestrator`（2794 行） | 批量审计主循环 | `auditBatch`：项目配置读取（AI 准入阈值 clamp [0,1] 默认 0.5）→ SKILL 模式跳过 ensureReady → 候选筛选 → Semaphore 并发（默认 defaultDifyConcurrency，上限 2×）→ 每缺陷独立 Dify 会话 → 补码外循环 → 终局规则判定 → 路径聚合 → 审计日志（`AiAuditLogRecord`）→ SSE 进度上报 |
| `audit/ai/engine/*` | LLM 传输 SPI 与模式路由 | `AuditLlmClient.sendBlocking`（阻塞聚合 + 增量回调）、`LlmProtocol`、`SkillModeRouter`（DIFY / SKILL） |
| `audit/ai/skill/*` | 技能引擎 | 技能注册/解析/提示词拼装/脚本执行 |
| `audit/ai/AiAuditAnswerParser` 等 | 16 字段严格 JSON 解析 | snake_case，含 is_vulnerable / need_more_information / requested_methods 等 |

### 2.6 旁路补码层（Dify 回调入口）

| Java 组件 | 职责 | 关键细节 |
|---|---|---|
| `controller/SupplementMethodController` | `POST /api/ai-audit/supplement-methods` | Security permitAll；鉴权靠短 TTL `audit_token`；`SupplementInDifyPolicy` 全局/项目灰度门禁 |
| `audit/ai/supplement/AuditSupplementTokenService` | 令牌签发 | 短 TTL，绑定 session |
| `audit/ai/supplement/AuditSupplementRuntimeStore` | token → binding（session + auditContext + archiveSession） | 内存态 |
| `audit/ai/supplement/SupplementMethodService`（508 行） | 按需取码 | 每轮上限 8 个方法、签名歧义拒绝猜测（AMBIGUOUS）、quota 统计、guidance 兜底 |
| `HitDefectAuditOrchestrator.resolveSupplementChunks` | Java 外循环补码（默认路径） | archive session 取码、XML 资源补充、fallback |

### 2.7 HTTP API 面

| 端点 | 说明 |
|---|---|
| `GET /api/ai-audit/hit-defects`（SSE） | 批量审计进度流 |
| `GET /api/ai-audit/workflow/readiness`、`POST /api/ai-audit/workflow/ensure` | 工作流就绪检查/创建 |
| `POST /api/ai-audit/hit-defects/jobs`、`/jobs/{id}`、`/jobs/{id}/cancel` | 异步审计任务 |
| `GET /api/ai-audit/stream-chat`、`/chat`（SSE） | 会话式审计聊天 |
| `POST /api/ai-audit/supplement-methods` | Dify HTTP 节点补码回调 |
| `POST /api/ai-audit/test-dify` | 连通性测试 |

### 2.8 Dify 侧工作流（DSL 不变）

```
start(Model_LEVEL, llm_model, audit_token)
 → if-else(Model_LEVEL 含 RAG?)
    ├─ 是 → 知识检索 → 知识库生成大模型 ─┐
    └─ 否 → 代码审计大模型 ──────────────┤
                                       ↓
                              code: 解析审计结论字段
                                       ↓
                              if-else: 是否点名补码（need_more_information / requested_methods / 不确定）
                                ├─ 是 → http-request: POST {CALLBACK}/api/ai-audit/supplement-methods（fail-branch 降级）
                                │        → code: 解析补码响应 → template-transform: 拼装再审提示
                                │        → 补码再审大模型 → code: 组装严格JSON（再审版）
                                └─ 否 → code: 组装严格JSON
                                       ↓
                                    answer 直接回复 → Java/Go 后端后处理（终局规则、持久化）
```

---

## 三、Go 总体架构

### 3.1 模块定位

在 `AICodeaudit/` 下新建独立 Go module `go-audit-server`（与 `go-analysis-worker` 平级）：

```
AICodeaudit/
├── backend/                    # 现有 Java Spring Boot（可并存）
├── go-analysis-worker/         # 现有扫描引擎 worker（不动）
└── go-audit-server/            # 新增：Dify 审计编排服务
    ├── go.mod
    ├── cmd/
    │   └── server/main.go      # 入口：装配 + 启动 HTTP
    ├── internal/
    │   ├── config/             # 配置读取（对应 DifyRuntimeConfig）
    │   ├── dsl/                # DSL 资源定位与模板（对应 DifyDslPaths）
    │   ├── difysync/           # 工作流同步（对应 DifyWorkflowSyncService）
    │   ├── workflow/           # 项目工作流服务（对应 ProjectDifyWorkflowService）
    │   ├── stream/             # Dify SSE 客户端（对应 DifyStreamClient）
    │   ├── orchestrator/       # 批量审计编排（对应 HitDefectAuditOrchestrator）
    │   ├── supplement/         # 旁路补码（对应 supplement 包 + Controller）
    │   ├── engine/             # LLM 传输 SPI + SKILL 路由（对应 engine 包）
    │   ├── auditcore/          # 调用链上下文/取码/解析等纯逻辑
    │   ├── store/              # MySQL 数据访问（projects/env_variables/审计日志…）
    │   ├── progress/           # 进度上报（SSE reporter / job reporter）
    │   └── api/                # HTTP 路由与 handler（对应 *Controller）
    └── deploy/                 # Dockerfile / compose 片段
```

技术选型（均为成熟低依赖方案）：

| 关注点 | 选型 | 理由 |
|---|---|---|
| HTTP 路由 | `net/http` + `github.com/go-chi/chi/v5` | 轻量、中间件生态够用 |
| SSE | 自实现（`http.Flusher`） | DifyStreamClient 的 SSE 解析/推送逻辑简单，无需第三方 |
| YAML | `gopkg.in/yaml.v3` | DSL 渲染与节点 patch，对应 snakeyaml |
| JSON | `encoding/json`（热点路径可用 `goccy/go-json` 平替） | 契约解析 |
| 并发 | `golang.org/x/sync/errgroup` + `semaphore` | 替代 CompletableFuture + Semaphore |
| MySQL | `database/sql` + `go-sql-driver/mysql`（或 sqlx） | 与现有 schema 对齐 |
| 配置 | 环境变量 + `env_variables` 表 | 与 Java 读取顺序一致 |
| 日志 | `log/slog` | 结构化，字段对齐 Java 日志关键字 |
| 指标 | `prometheus/client_golang`，`/metrics` | 对应整改方案的 Micrometer/Prometheus |

### 3.2 架构图

```
                 ┌─────────────────────────── go-audit-server ───────────────────────────┐
                 │                                                                        │
  前端 SSE/REST  │   api (chi)                                                            │
  ───────────────┼─▶ /api/ai-audit/hit-defects (SSE) ──▶ orchestrator ──▶ stream.Client ──┼──▶ Dify /v1/chat-messages (SSE)
                 │   /workflow/readiness|ensure ──────▶ workflow.Service ─▶ difysync ────┼──▶ Dify Console /console/api/apps/imports
                 │   /supplement-methods ◀──────────── supplement.Handler                 │        (import → confirm → publish → apikey)
                 │         ▲                                  │                           │
                 │         │                                  ▼                           │
                 │   Dify HTTP 补码节点回调              auditcore.Extractor               │
                 │                                             │                          │
                 │   store (MySQL) ◀── projects / env_variables / ai_audit_log / vuln …   │
                 │   progress.Reporter ──▶ SSE push / job 状态                            │
                 │   engine.Router ──▶ DIFY 模式走 stream.Client；SKILL 模式走 skill 引擎   │
                 └────────────────────────────────────────────────────────────────────────┘
```

---

## 四、组件级设计（Java → Go 映射）

### 4.1 config 包（对应 `DifyRuntimeConfig`）

职责：读取顺序 = Spring Environment 属性（Go 侧对应命令行 flag / 配置文件）→ 进程环境变量 → `env_variables` 表（仅 enabled 行）→ 默认值，与 `DifyRuntimeConfig.readValue` 完全一致。

```go
package config

type Reader struct {
    props map[string]string // 对应 Spring Environment 属性（启动时加载配置文件/flag）
    db    *sql.DB           // env_variables 表
    env   func(string) string // 默认 os.Getenv，可注入测试替身
}

// 对应 DifyRuntimeConfig.readValue(environment, envVariableRepository, key, defaultValue)
// 顺序：props → env → env_variables(enabled) → def
func (r *Reader) ReadValue(ctx context.Context, key, def string) string
```

已知键（保持同名）：`DIFY_API_URL`、`DIFY_API_KEY`、`DIFY_LLM_MODEL_AUDIT`、`DIFY_LLM_MODEL_RAG`、`DIFY_DSL_APP_ID`、`AI_AUDIT_SUPPLEMENT_CALLBACK_BASE_URL`（新增环境变量名，对应 Spring 属性 `ai.audit.supplement-callback-base-url`）。

### 4.2 dsl 包（对应 `DifyDslPaths`）

- 源模板用 `embed.FS` 打进二进制（替代 classpath 资源），运行时副本仍写 `config/dify-dsl/` 目录，文件名与 Java 完全一致（`AI代码审计应用.project-{id}.yml` 等），保证双跑期间产物可互查。
- 候选路径解析顺序与 Java 保持一致：运行时目录 → 仓库根 → cwd 相对路径，找不到再从 embed 解出。

```go
package dsl

//go:embed assets/*.yml
var embedded embed.FS

func RuntimeDir() string                       // config/dify-dsl，mkdir -p
func ProjectDSLPath(projectID int64) string
func LocateSource(kind Kind) (path string, err error)  // Kind: Default/Template/Supplement/SupplementTemplate
```

### 4.3 difysync 包（对应 `DifyWorkflowSyncService`）

按 Java 职责拆为四个文件，公共状态只有一个认证缓存：

```go
package difysync

type Service struct {
    cfg      *config.Reader
    projects *store.ProjectRepo
    systems  *store.SystemRepo
    policy   *supplement.Policy          // 灰度门禁，决定 DSL flavor
    http     *http.Client                // Timeout: 30s
    mu       sync.Mutex
    token    string                      // 对应 cachedConsoleToken
    tokenExp time.Time
    cookie   string                      // 对应 cachedConsoleCookieHeader
}

// 对应 importDslAndPublish
func (s *Service) ImportDSLAndPublish(ctx context.Context, yamlContent, appIDKey, fallbackAppIDKey string, persistProjectID *int64) ImportResult

// 对应 syncProjectDatasetDsl / syncProjectBareDsl
func (s *Service) SyncProjectDatasetDSL(ctx context.Context, projectID, systemID int64, datasetID string, snap *ModelSnapshot) SyncResult
func (s *Service) SyncProjectBareDSL(ctx context.Context, projectID, systemID int64, snap *ModelSnapshot) SyncResult
```

关键实现点：

1. **Console 认证** `auth.go`：对齐 Java 的 `getConsoleAuth`——先尝试缓存 token/cookie（未过期直接用），失效则走登录接口重新获取；所有 Console 请求带统一 Header。
2. **导入流程** `imports.go`：`POST {base}/console/api/apps/imports`（`mode=yaml-content`）；返回 `pending` 时 `POST /imports/{id}/confirm`；成功状态 = `completed` / `completed_with_warnings`；未配置 app_id 时从响应解析 `app_id` 并写入 `env_variables[DIFY_DSL_APP_ID]`（或 `projects.dify_dsl_app_id`，与 Java 的 `persistProjectId` 分支一致）。
3. **发布与 Key 同步** `publish.go`：对应 `publishWorkflowAndSyncApiKey`——发布 workflow → 拉取/创建 API Key → `persistProjectID != nil` 时写 `projects.dify_api_key`，否则写 `env_variables`。
4. **占位符渲染** `render.go`：纯字符串替换，与 Java 完全同序（防止 YAML 中同名片段被误替换的顺序差异）：

```go
func RenderPlaceholders(tpl string, snap *ModelSnapshot, read config.ReadFunc, callbackBase string) string {
    auditModel := firstNonBlank(snap.AuditModel, read("DIFY_LLM_MODEL_AUDIT", ""))
    // ... 与 Java 逐项对应
    r := strings.NewReplacer(
        "${AUDIT_LLM_MODEL}", auditModel,
        "${AUDIT_LLM_PROVIDER}", snap.AuditProvider,
        "${RAG_LLM_MODEL}", ragModel,
        "${RAG_LLM_PROVIDER}", snap.RAGProvider,
        "${SUPPLEMENT_CALLBACK_URL}", strings.TrimRight(callbackBase, "/")+"/api/ai-audit/supplement-methods",
    )
    return r.Replace(tpl)
}
```

5. **DSL patch** `patch.go`：yaml.v3 解析为 `map[string]any`，按节点 title/type 定位知识检索节点，回填 `dataset_ids`；LLM 节点 provider 缺失时向 Dify 查询补全（对应 `enrichModelSnapshot` + provider patch）。**严禁正则改 YAML**，与 Java 一样走结构化解析再序列化。
6. **dataset 校验**：`verifyDatasetAccessible` 对等实现，先校验再导入。

### 4.4 workflow 包（对应 `ProjectDifyWorkflowService`）

```go
package workflow

type Service struct {
    projects *store.ProjectRepo
    sync     *difysync.Service
    cfg      *config.Reader
    policy   *supplement.Policy
}

type Readiness struct {           // 字段名/snake_case JSON 与 Java Map 输出一致
    ProjectID      int64  `json:"projectId"`
    HasAPIKey      bool   `json:"hasApiKey"`
    HasAuditModel  bool   `json:"hasAuditModel"`
    LLMModelAudit  string `json:"llmModelAudit"`
    LLMModelRag    string `json:"llmModelRag"`
    Ready          bool   `json:"ready"`
    NeedsConfig    bool   `json:"needsConfig"`
    NeedsEnsure    bool   `json:"needsEnsure"`
    HasDataset     bool   `json:"hasDataset"`
    DifyDSLAppID   string `json:"difyDslAppId"`
    SupplementInDify bool `json:"supplementInDify"`
    DSLFlavor      string `json:"dslFlavor"`
    Message        string `json:"message"`
    // ... message 文案与 Java 逐字一致（前端有展示依赖）
}

func (s *Service) GetReadiness(ctx context.Context, projectID int64) Readiness
// 返回 "" 表示就绪（对应 Java 返回 null）；非空为失败原因
func (s *Service) EnsureReady(ctx context.Context, projectID int64, snap *ModelSnapshot) string
func (s *Service) EnsureReadyDetailed(ctx context.Context, projectID int64, snap *ModelSnapshot) map[string]any
// 对应 resolveStreamClient：返回惰性取 key 的客户端
func (s *Service) ResolveStreamClient(ctx context.Context, projectID int64) (*stream.Client, error)
```

行为对齐要点：

- 已有 API Key 且无强制因素 → 直接就绪（短路）。
- 强制重同步条件 = 显式模型快照（`snap` 任一字段非空）∨ 补码灰度开启。
- bare/dataset 分支由 `project.rag_dataset_id` 是否为空决定。
- `ResolveStreamClient` 使用 **key supplier 惰性解析**（每次请求前查库），保证 key 轮换无需重启——Go 侧用 `func(context.Context) (string, error)` 闭包实现。

### 4.5 stream 包（对应 `DifyStreamClient`）—— 核心

这是语义最多、最需逐条对齐的组件。Go 版用 `context` 取消替代 `StreamHandle`，用 goroutine 替代线程池。

```go
package stream

type Client struct {
    keySupplier func(context.Context) (string, error) // 或固定 key
    apiURL      string
    http        *http.Client // 不设全局 Timeout，用 ctx + 分级超时控制
}

type Event struct {            // 对应 StreamEvent
    EventType      string
    TaskID         string
    MessageID      string
    ConversationID string
    Answer         string      // 增量
    Thinking       string      // 增量（含工作流进度行）
    Message        string      // 可读错误/终态消息
}

type Callbacks struct {
    OnEvent    func(Event)
    OnComplete func(conversationID string)
    OnError    func(message string) // 保证与 OnComplete 互斥、至多一次（对齐 callbackDone）
}

// 对应 sendStreamingMessage（带 conversationId 版本）
func (c *Client) SendStreaming(ctx context.Context, q Query, cb Callbacks)
```

逐条对齐的行为规范：

| Java 行为 | Go 实现 |
|---|---|
| 连接 10s / 读 120s 超时 | `http.Transport.DialContext` 10s；读超时用「读 goroutine + `time.AfterFunc(120s)` 空闲看门狗」：每次成功读到行重置计时；上层 `ctx` 带总超时，超时即 `cancel` |
| 最多 2 次尝试、退避 1200ms×n | `for attempt := 1; attempt <= 2; attempt++` + `time.Sleep`（可被 ctx 打断） |
| `conversation_not_exists` 透明重建 | 解析错误体含该串 → 清空 conversationID → `continue` |
| 可重试状态码 408/425/429/5xx | `retryableStatus(code)` 同款 |
| 重试前提：尚未收到任何流事件 | `hasStreamEvent` 布尔，对齐 |
| SSE 解析：`event:`/`data:`/空行分帧 | `bufio.Reader.ReadString('\n')` 逐行，状态机与 Java 相同；事件类型以 JSON 内 `event` 字段优先 |
| answer 提取多路径 | `extractAnswer`：text_chunk→data.text；workflow_finished→data.outputs.(text/answer/result/message…)；通用路径 answer/data.answer/data.text/data.outputs.text…，顺序一致 |
| 占位符残片过滤 | 同款正则 `^(?:\d{9,16}\.[A-Za-z_][A-Za-z0-9_]*)+$`，命中整段丢弃并 warn |
| 工作流进度行 | `▸ {title} …\n` / `✓ {title}\n`，title 取 data.title→node_type→node_id→"节点" |
| 错误人性化 | `humanizeModelError` / `isQuotaExhausted` / `isRateLimit` / `isTransientStreamError` / `isWorkflowFailureMessage` 全部按 Java 的子串/正则清单逐条移植（含 GLM 1113 特例），文案逐字一致 |
| 回调互斥一次 | `sync.Once` 或 `atomic.CompareAndSwap` |
| 线程池 4–16 + CallerRunsPolicy 限流 | **不内建池**：调用方并发由 orchestrator 的 semaphore 控制；client 每次调用最多 2 个 goroutine（读 + 看门狗） |

### 4.6 orchestrator 包（对应 `HitDefectAuditOrchestrator`）

```go
package orchestrator

type Options struct {        // 对应 HitDefectAuditOptions
    ProjectID   int64
    SystemID    int64
    Scene       string      // 默认 SCENE_DEFECT_AUDIT
    DefectIDs   []int64
    Force       bool
    SkipAudited bool
    Concurrency int
    PathID      *int64
    PathKeyHash string
    Cancelled   *atomic.Bool
}

type Reporter interface {    // 对应 HitDefectAuditProgressReporter
    OnStart(sessionID, scene string)
    OnProcessing(done, total int, current *int64, stage string)
    OnStats(targets int, byType map[string]int64, candidates, selected int)
    OnDefectResult(r DefectResult)
    OnDone(BatchResult)
    OnError(msg string)
    IsCancelled() bool
}

func (o *Orchestrator) AuditBatch(ctx context.Context, opt Options, rep Reporter)
```

主循环对照（`auditBatch` 的 Go 表达）：

```go
sem := semaphore.NewWeighted(int64(concurrency)) // golang.org/x/sync/semaphore
g, gctx := errgroup.WithContext(ctx)
for _, target := range targets {
    target := target
    g.Go(func() error {
        if rep.IsCancelled() || opt.Cancelled.Load() { return nil }
        if err := sem.Acquire(gctx, 1); err != nil { return nil } // 取消即退出
        defer sem.Release(1)
        o.auditOne(gctx, target, shared)   // 每缺陷独立 Dify 会话
        return nil                          // 单缺陷失败不中断批次，对齐 Java
    })
}
_ = g.Wait()
```

对齐要点：

1. **准入阈值**：读取项目配置 `aiAuditConfidenceThreshold`，clamp [0,1]，默认 0.5。
2. **SKILL 模式**：`engine.Router.Mode(projectID) == SKILL` 时跳过 `EnsureReady`（对齐 §8.1#0 注释行为）。
3. **审计日志**：每个事件（BATCH_START / WORKFLOW_ENSURE / DEFECT_AUDIT_START / …）写 `ai_audit_log`，字段与 `AiAuditLogRecord` 一致。
4. **并发上限**：`min(opt.Concurrency, 2*defaultConcurrency)`，默认 `defaultConcurrency`（配置项 `AI_AUDIT_DIFY_CONCURRENCY`）。
5. **补码外循环**（默认路径，不走 Dify HTTP 节点）：模型返回 `need_more_information=true + requested_methods` → `auditcore.Extractor` 从 archive session 取码（含 XML 资源与 fallback）→ 拼再审提示 → 再审 → 终局规则（`reviewGuardReason`、负面结论识别、追加式终局拼接 `appendOnlyTerminalSuffix`）。
6. **终局判定在后端**：16 字段严格 JSON 的组装与规则校验全部在 Go 侧（"薄 Dify，厚 Backend"），`AiAuditAnswerParser` 对等移植为 `auditcore/parser.go`。
7. **路径聚合**：`pathKeyHash` 分组、`emitAggregateIfReady` 语义不变。
8. **进度上报**：`SseHitDefectAuditProgressReporter` / `JobHitDefectAuditProgressReporter` 对应 `progress.SSEReporter`（写 `http.Flusher`）与 `progress.JobReporter`（写库轮询），SSE 事件名与 JSON 字段不变。

### 4.7 supplement 包（对应旁路补码全家桶）

```go
package supplement

// 对应 SupplementInDifyPolicy
type Policy struct{ cfg *config.Reader; projects *store.ProjectRepo }
func (p *Policy) GloballyEnabled(ctx context.Context) bool
func (p *Policy) Enabled(ctx context.Context, projectID int64) bool

// 对应 AuditSupplementTokenService + AuditSupplementRuntimeStore
// Java 语义：HMAC-SHA256 签名令牌（payload = projectId|defectId|exp|nonceB64），
// TTL 默认 1800s（ai.audit.supplement-token-ttl-seconds，下限 60s），
// 签名密钥 ai.audit.supplement-token-secret；会话存进程内 ConcurrentHashMap，
// 补码持续命中时滑动续期，上限为签发时刻 +24h。Go 侧全部保持。
type TokenService struct {
    ttl    time.Duration // 默认 30min，配置键同名
    secret string        // HMAC-SHA256 密钥，配置键同名
}
type RuntimeStore struct{ mu sync.RWMutex; m map[string]*Binding }  // 进程内内存态
func (s *RuntimeStore) Resolve(token string) (*Binding, bool)        // 过期即删，命中可滑动续期

// 对应 SupplementMethodService
const MaxMethodsPerRound = 8
func (s *MethodService) Resolve(ctx *auditcore.Context, sess *ArchiveSession, req MethodRequest) MethodResult
```

HTTP 端点（`api/supplement_handler.go`）契约**逐字段不变**：

```
POST /api/ai-audit/supplement-methods
请求: { "auditToken": "...", "reason": "...", "requestedMethods": [...], "method": "..."(旧字段兼容) }
响应: {
  "ok": bool, "supplementText": "...", "guidance": "...",
  "items": [{"requested","resolvedSignature","status","message"}],
  "quota": {"maxPerRound":8,"sentThisRound":n,"totalSent":n},
  "supplementInDifyGlobal": bool, "supplementInDifyFlag": bool, "supplementInDifyEffective": bool,
  "error": "..."  // 400 无 token / 401 token 无效过期 / 403 灰度未开
}
```

取码语义对齐：签名歧义（多候选）→ `AMBIGUOUS` 拒绝猜测；每轮 ≤8；`alreadySupplemented` 去重；空请求 → guidance 文案兜底（文案常量与 `AuditPromptDefaults.EMPTY_REQUESTED_METHODS_GUIDANCE` 一致）。

**注意**：若 Go 与 Java 双跑，RuntimeStore 必须共享——方案是 Go 侧提供 `GET /internal/supplement-bindings/{token}` 供对侧查询，或直接把 binding 落 Redis/DB。单跑阶段保持进程内即可，文档中标记为部署约束。

### 4.8 engine 包（对应 engine/skill）

```go
package engine

type Protocol string // "DIFY" | "OPENAI_COMPAT" | ...

type LLMRequest struct { ... }   // 对应 AuditLlmRequest
type LLMResult struct { ... }    // 对应 AuditLlmResult
type StreamCallback interface {  // 对应 AuditLlmStreamCallback
    OnThinkingDelta(string); OnAnswerDelta(string); OnRetryNotice(string)
}

// 对应 AuditLlmClient SPI
type LLMClient interface {
    Protocol() Protocol
    SendBlocking(ctx context.Context, req LLMRequest, cb StreamCallback) (LLMResult, error)
}

// 对应 SkillModeRouter：按项目配置路由 DIFY / SKILL
type Router struct{ ... }
func (r *Router) Mode(ctx context.Context, projectID int64) Mode
```

SKILL 引擎（`skill/*` 的技能注册、manifest 解析、脚本运行）二期迁移；一期 Go 版只实现 Router 判定，SKILL 模式请求转发回 Java 服务（反向代理），保证能力不回退。

### 4.9 api 包与 store 包

- `api`：chi 路由逐项对齐 §2.7 端点表；SSE 响应头（`Content-Type: text/event-stream`、`Cache-Control: no-cache`、`X-Accel-Buffering: no`）与 Java 一致；鉴权中间件对接现有 Security 体系（JWT/session 沿用，一期可与 Java 共签密钥）。
- `store`：只读/写既有表——`projects`、`env_variables`、`systems`、`vulnerabilities`、`vulnerability_audit_path`、`ai_audit_log`、技能/模型配置表；SQL 语句从 MyBatis mapper 逐条翻译，字段名不动。

---

## 五、契约兼容清单（迁移红线）

| 契约 | 要求 |
|---|---|
| SSE 事件 | 事件名、JSON 字段、`data:` 帧格式与前端解析器完全一致 |
| 严格 JSON 16 字段 | snake_case 字段名、`is_vulnerable` 枚举文案（存在漏洞！/不是漏洞！/还不确定～/需要人工复核）、`status` 枚举不变 |
| 补码 API | §4.7 请求/响应逐字段一致；Dify DSL 中 URL 路径 `/api/ai-audit/supplement-methods` 不变 |
| 错误文案 | `humanizeModelError` 输出文案逐字一致（前端有匹配逻辑） |
| 就绪 message | `getReadiness` 的 message 文案逐字一致 |
| DSL 产物 | 占位符集合、渲染顺序、project-/system- 副本文件名不变，保证 Java↔Go 可互相接管 |
| 审计日志 | 事件类型枚举、status 枚举、detail 键不变（报表/排查依赖） |
| 配置键 | 全部沿用 `DIFY_*` 既有键；新增键只在 Go 侧加默认值，不改语义 |

---

## 六、并发与取消模型对照

| Java | Go |
|---|---|
| `CompletableFuture.runAsync` + 公共 `STREAM_EXECUTOR` 线程池 | 每调用一个 goroutine；并发上限由 `semaphore.Weighted` 统一控制 |
| `StreamHandle.cancel()` → `HttpURLConnection.disconnect()` | `context.WithCancel` → `http.Request` 的 `ctx.Done()`，传输层自动断连 |
| `Semaphore.acquire()` 阻塞 | `sem.Acquire(ctx, 1)`（可被取消打断） |
| `AtomicInteger` 计数器 | `atomic.Int64` |
| `CountDownLatch`/latch 等待 + 超时 cancel | `errgroup.Wait()` + ctx 总超时 |
| `volatile` token 缓存 | `sync.RWMutex` 保护的缓存结构 |

---

## 七、落地路线图

| 阶段 | 内容 | 验收 |
|---|---|---|
| P0 脚手架 | module 初始化、config/store/dsl 三包、CI | 单元测试覆盖占位符渲染、DSL 路径解析 |
| P1 只读面 | workflow.GetReadiness + difysync（导入/发布/Key 同步） | 与 Java 同库双跑，readiness 输出 diff 为空；用 Go 侧 ensure 创建的工作流可被 Java 侧正常使用 |
| P2 流式核心 | stream 包 + 单缺陷审计（无补码） | 用例：同一缺陷 Java/Go 各跑一次，SSE 序列与终局 JSON 等价 |
| P3 编排闭环 | orchestrator 全量（并发、日志、聚合）+ 补码外循环 | 批次级回归：Java/Go 各跑同一项目，缺陷结论一致率 100% |
| P4 补码回调 | supplement 包 + `/supplement-methods` 端点 | Dify 灰度项目指向 Go 回调地址，补码成功率指标不降 |
| P5 切换灰度 | nginx/网关按项目分流；SKILL 模式反代回 Java | 灰度项目全链路 Go 承载，可一键回切 |

每阶段均以「契约 diff 测试」做门禁：录制 Java 侧真实请求/响应与 SSE 流作为 golden file，Go 侧回放比对。

---

## 八、风险与注意点

1. **双跑态的共享状态**：supplement RuntimeStore、Dify Console token 缓存目前是 Java 进程内内存态；双跑期间要么按项目硬分流，要么把这两处外置（Redis/DB）。
2. **错误文案即契约**：前端按文案子串判断失败类型，移植 `humanizeModelError` 时禁止改写文案，只做逐字复制 + 单元测试钉死。
3. **DSL 文件名含中文**：`AI代码审计应用*.yml` 在 embed 与文件系统操作中注意 UTF-8 与路径转义，避免 macOS/Linux 文件系统规范化（NFC/NFD）差异导致找不到文件。
4. **会话归属**：Java 以 `project-{id}` 作为 Dify user、每缺陷独立会话；Go 必须保持同规则，否则 Dify 端会话记忆窗口（50 轮）语义变化会污染审计结论。
5. **超时层级**：Dify 读超时（120s 空闲）< 单缺陷总超时 < 批次总超时，三层 ctx 派生关系在设计中固定，禁止平铺。
6. **714 行 Python 解析节点**：Go 方案不动 Dify 侧节点；后续优化（整改方案的自定义工具化）在 Go 稳定后另行评估，避免一次变更两个变量。

---

## 附：Java 源文件索引

- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/DifyWorkflowSyncService.java`
- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/ProjectDifyWorkflowService.java`
- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/utils/DifyStreamClient.java`
- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/utils/DifyDslPaths.java`
- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/HitDefectAuditOrchestrator.java`
- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/engine/`、`audit/ai/skill/`、`audit/ai/supplement/`
- `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/controller/AIAuditController.java`、`SupplementMethodController.java`
- `AICodeaudit/backend/src/main/resources/AI代码审计应用*.yml`（4 个 DSL 文件）
- 参考文档：《docs/dify整改/Dify工作流架构图.md》《docs/dify整改/Dify审计流程问题分析与整改方案.md》《docs/dify整改/整改实施清单.md》
