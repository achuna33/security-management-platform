# Security Agent 详细设计与实施方案

> 文档版本：V2.3  
> 更新日期：2026-09-26  
> 文档状态：V2.3 起 Reviewer Sidecar 退役，模型复核收编主平台进程内（PI agent 唯一 AI 执行体）；此前阶段状态见 V2.2 及文末变更记录  
> 适用范围：AICodeaudit 配置风险、越权、加密、Token、签名和隐私脱敏审计  
> 技术边界：主平台 JDK 8 / Spring Boot 2.7；复核进程内执行（技能引擎三协议 LLM 客户端）；Verify Worker JDK 17 / :18084 维持不变  
> 目标读者：架构师、安全研发、后端研发、前端研发、测试、运维和安全运营人员

Security Agent 复用现有扫描制品、审计任务和项目漏洞台账，不创建独立业务门户。

本文中的状态标记含义：

- **已实现**：当前代码中已经存在，并完成基础编译或联调验证；
- **设计完成待开发**：接口、数据模型、流程和验收标准已经明确，但尚未编码；
- **后续规划**：不阻塞当前阶段，进入后续版本排期。

## 设计目标

这个 Agent 不是“再做一个聊天助手”，而是补齐平台对两类漏洞的系统性审计能力：

1. 配置型安全风险
   - 错误配置
   - 弱密钥、明文密码
   - 不安全协议
   - 权限配置错误
   - 跨域配置异常
   - 其他配置暴露和默认值滥用

2. 加密 / 脱敏绕过风险
   - 脱敏失效
   - 加密逻辑缺陷
   - 签名校验绕过
   - Token 校验漏洞
   - 密钥硬编码

设计原则：

- 规则引擎优先，AI 只做复核与降噪；
- 主平台不接 Dify；
- 配置、任务、Finding、台账、漏洞运营沿用现有链路；
- 模型配置与业务配置分离；
- API Key 不明文落库、不回传、不写日志；
- Sidecar 可重启、可热更新、可回收。

## 总体架构

```text
上传制品 / 审计任务
  -> 主平台 Security Agent Run
  -> 静态规则分析器（CONFIG / AUTHZ / CRYPTO_PRIVACY）
  -> 生成候选 finding
  -> 可选调用 Sidecar 复核
  -> 主平台持久化 agent finding
  -> 映射到 project_findings(kind=agent)
  -> 进入差异分析、台账、漏洞运营同步
```

职责拆分：

- 主平台
  - 制品解析、任务编排、Finding 落库、台账、权限、前端配置页
  - 全局模型配置中心
  - Sidecar 状态回读和定时协调
- Sidecar
  - 只负责 AI 复核
  - 只接收脱敏后的候选上下文
  - 返回接收/驳回 fingerprint、能力缺口、摘要

不做的事：

- 不把 AI 模型直接嵌入 JDK 8 主后端；
- 不用 Dify 作为 Security Agent 的中间层；
- 不让 Sidecar 直接访问主库或扫描制品；
- 不把模型输出直接当成最终漏洞结论。

## 运行模式

### 1. `STATIC_ONLY`

只运行确定性静态规则：

- `CONFIG`
- `AUTHZ`
- `CRYPTO_PRIVACY`

适合：

- 首次启用；
- 模型未配置；
- 生产环境先稳态运行。

### 2. `STATIC_AI`

静态规则先产出候选，再交给 Sidecar 复核：

- 候选按置信度、模块、规则、证据片段筛选；
- Sidecar 可接受或驳回部分候选；
- 返回能力缺口，主平台记录 `partial_success` 或 `success`；
- 规则结果仍是主结果，AI 只做降噪。

适合：

- 降误报；
- 提高证据解释力；
- 逐步启用真实模型。

### 3. `VERIFY`

当前已接入 V0 纯静态验证首版，目标是做验证层：

- 配置是否真的生效；
- Token / 签名是否可绕过；
- 脱敏是否真的对外不可见；
- 加密逻辑是否存在反向降级；
- 权限配置是否在真实调用路径上成立。

当前实现范围：

- 已通过 `VerificationPlanner` 调度 V0 静态验证；
- 已支持 `AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0`、`CONFIG_*`、`TOKEN_SIGNATURE_*`、`CRYPTO_*` 和 `PRIVACY_*` 的首批结构化验证；
- 已持久化 Verify Job 和 Verify Result；
- 已提供项目级 Verify Job 查询、结果查看和重试 API；
- `DISPROVED` 候选不进入项目漏洞台账，只保留 Agent 快照和验证结果。

后续会继续增强分支/异常/接口分派控制流，并引入隔离 Verify Worker。

## 详细数据流

### 任务流

```text
AuditTask 成功
  -> 自动派发 SecurityAgentRun
  -> 读取 project_configs 的 Agent 设置
  -> 过滤 modules / confidence threshold / run mode
  -> 运行分析器
  -> runMode=VERIFY 时执行 VerificationPlanner
  -> 写入 Verify Job / Verify Result
  -> 生成 SecurityAgentFinding
  -> 映射 ProjectFinding(kind=agent)
  -> 可选同步 VulnOps
```

### 配置流

```text
System Setting 页
  -> 保存 Security Agent 全局模型配置
  -> 主平台 AES-GCM 加密 API Key
  -> 写入 security_agent_model_configs
  -> 立即调用 Sidecar /config
  -> Sidecar 更新运行时模型实例
  -> 定时协调器比对状态，重启后自动恢复
```

### 复核流

```text
静态规则候选
  -> 脱敏证据和元数据
  -> SecurityAgentReviewerContext
  -> Sidecar 模型复核
  -> accepted / rejected / gaps / summary
  -> 主平台合并结果
```

## 数据模型

### 1. `security_agent_runs`

记录每次 Agent 运行：

- projectId
- auditTaskId
- artifactSha256
- modules
- runMode
- status
- progressPercent
- findingCount
- failedModuleCount
- resultSummary
- errorMessage
- startedAt / completedAt

用途：

- 追踪每次运行结果；
- 回放失败原因；
- 展示任务状态；
- 为重复运行和增量分析提供上下文。

### 2. `security_agent_findings`

记录每条 Agent 发现快照：

- findingId
- runId
- projectId
- auditTaskId
- module
- ruleKey
- severity
- confidence
- verificationStatus
- evidenceJson
- recommendation

用途：

- 保留原始分析证据；
- 做差异分析；
- 支持前端证据抽屉；
- 为误报治理留底。

### 3. `security_agent_model_configs`

记录 Security Agent 全局模型配置：

- provider
- endpoint
- apiKeyEncrypted
- modelName
- modelEnabled
- temperature
- failOpen
- maxCandidates
- minConfidence
- includeEvidence
- createdAt / updatedAt

说明：

- API Key 只保存密文；
- 默认 provider 先固定 `DASHSCOPE`；
- 业务端只暴露“是否已配置”；
- 这张表不承担项目级配置。

## 现有模块边界

### CONFIG

负责配置型漏洞，首批规则：

- `CONFIG_PLAINTEXT_SECRET`
- `CONFIG_WEAK_LITERAL_SECRET`
- `CONFIG_CORS_WILDCARD_ORIGIN`
- `CONFIG_CORS_WILDCARD_WITH_CREDENTIALS`
- `CONFIG_INSECURE_PROTOCOL`
- `CONFIG_TLS_VERIFICATION_DISABLED`
- `CONFIG_SWAGGER_DOCUMENTATION_EXPOSED`

重点关注：

- 明文密码；
- 默认弱口令；
- 放开跨域；
- 关闭 TLS 校验；
- 使用 HTTP 等不安全协议。
- 生产或高风险环境暴露 Swagger/OpenAPI/Knife4j 文档。

### AUTHZ

负责越权与访问控制缺陷，首批规则：

- `AUTHZ_BROAD_MATCHER_PERMIT_ALL`
- `AUTHZ_OBJECT_SCOPE_NOT_ENFORCED`
- `AUTHZ_CLIENT_CONTROLLED_IDENTITY`
- `AUTHZ_MISSING_MUTATION_GUARD`
- `AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED`
- `AUTHZ_SWAGGER_ENDPOINT_PERMIT_ALL`
- `AUTHZ_DEPENDENCY_BYPASS`

重点关注：

- 缺少对象级权限校验；
- 只做接口级保护；
- 客户端可控身份字段；
- 敏感变更接口无保护；
- 广泛路径放行；
- `@PreAuthorize` / `@PostAuthorize` / `@RolesAllowed` 等框架级对象权限注解；
- Filter / Interceptor / AOP 等全局对象授权线索；
- 接口多实现导致的运行时分派歧义；
- 鉴权依赖中的认证、授权、签名、Token、SSO 绕过情报。

依赖来源权限绕过不是简单复用 SCA 列表。Agent 会在 AUTHZ 模块内完成：

- 从上传制品提取 Maven、npm、PyPI、RubyGems、NuGet、Go、Cargo 等多语言依赖；
- 只保留生产/运行时范围的鉴权相关依赖，过滤 test/dev/provided/compileOnly；
- 查询本地组件漏洞库或可配置情报源，筛选认证绕过、授权绕过、签名校验绕过、Token 校验绕过、权限提升和访问控制缺陷；
- 结合源码使用点定位使用该鉴权依赖的文件、行号和命中 marker；
- 按严重度和 CVSS 选择主漏洞，生成 `AUTHZ_DEPENDENCY_BYPASS` 结构化证据。

多语言 Web 路由入口级检测用于弥补非 Java 框架的第一层越权入口发现能力。当前已覆盖：

- Node / Express 风格 `app|router.get/post/put/patch/delete(...)`；
- Python FastAPI / Flask 风格 `@router.get/post/...`；
- Go Gin / Echo 风格 `router.GET/POST/...`；
- ASP.NET Core `[HttpGet]` / `[HttpPost]` 等属性路由；
- Ruby Rails / Sinatra 与 PHP Laravel 的基础路由声明。

这类检测会寻找写操作或敏感路径附近是否存在认证、角色、权限、当前用户依赖、中间件、
`[Authorize]`、`@UseGuards`、`login_required` 等 Guard 信号；未观察到时生成
`AUTHZ_MISSING_MUTATION_GUARD` 或 `AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED` 候选。
它是轻量入口扫描，不声称已经完成框架级全路径支配证明。

### CRYPTO_PRIVACY

负责加密与脱敏问题，首批规则：

- `CRYPTO_INSECURE_CIPHER`
- `CRYPTO_WEAK_SECURITY_HASH`
- `CRYPTO_HARDCODED_KEY`
- `CRYPTO_STATIC_IV`
- `CRYPTO_PREDICTABLE_RANDOM`
- `TOKEN_UNSIGNED_ALGORITHM_ALLOWED`
- `TOKEN_SIGNATURE_VERIFICATION_BYPASS`
- `TOKEN_CLAIM_VALIDATION_MISSING`
- `SIGNATURE_INVALID_INPUT_ACCEPTED`
- `PRIVACY_SENSITIVE_VALUE_LOGGED`
- `PRIVACY_MASKING_NOOP`

重点关注：

- DES / RC4 / ECB 等不安全算法；
- 固定 IV；
- 硬编码密钥；
- Token 验签绕过、声明校验缺失和外部签名校验绕过；
- 敏感日志；
- 脱敏函数空实现。

## 当前阶段

当前完成到 **阶段 5.3 Verify Worker 动态证据增强与收口**，并已补齐 AUTHZ 的依赖来源权限绕过检测和多语言 Web 路由入口级检测首版。

| 阶段 | 状态 | 说明 |
| --- | --- | --- |
| 阶段 0：方案设计 | 已完成 | 明确 Agent 不独立建门户，复用扫描制品、任务、台账、差异分析和漏洞运营链路。 |
| 阶段 1：基础骨架 | 已完成 | 建立 Agent run/finding 表、插件式分析器接口、自动/手工运行 API、结果入台账。 |
| 阶段 2：核心静态规则 | 已完成 | 已接入 `CONFIG`、`AUTHZ`、`CRYPTO_PRIVACY` 三类静态分析器。 |
| 阶段 3：平台衔接增强 | 已完成 | 项目配置页、审计任务页、漏洞看板证据抽屉、项目作用域 API、差异分析与漏洞运营同步已接入。 |
| 阶段 4：AI 辅助研判 | Sidecar 联调已完成 | 独立 JDK 17 Sidecar 已使用 Spring AI Alibaba + DashScope 接入，HTTP reviewer、提示词、启发式降级、Docker 运行和主平台端到端调用均已完成；真实模型凭据待启用。 |
| 阶段 4.5：模型配置中心 | 已完成 | 主平台提供独立于 Dify 的全局模型设置页；API Key 使用 AES-GCM 加密入库，支持动态测试、同步、状态查看和 Sidecar 重启后的定时配置协调。 |
| 阶段 5：验证与闭环 | 进行中 | 阶段 5.0 已完成证据契约；阶段 5.1 已完成全候选/全决策留痕、运行快照、项目级授权、前端复核状态展示，以及配置有效值解析第一工作包；阶段 5.2 已完成 AUTHZ / CONFIG / TOKEN / CRYPTO_PRIVACY 的首批静态 Verify、VerifyJob 持久化/API 和 Neo4j 调用图事实增强首版；阶段 5.3 已补齐 AUTHZ 依赖来源权限绕过检测和多语言 Web 路由入口级检测。 |

当前版本可作为 **MVP 可用版本**：可以配置、自动运行、手工运行、入台账、看证据、
参与差异分析和同步漏洞运营。`STATIC_AI` 已可调用独立 Reviewer；未配置模型凭据时使用
本地启发式降级。`VERIFY` 已能对首个对象级越权规则做静态路径确认、反证和留痕。
已补齐对框架级对象权限注解、全局对象授权线索和接口多实现歧义的识别，
尚未完成的是更完整的分支/异常/代理注册支配判断、更多 Verify Query、
线上模型效果评估和动态验证闭环。

## 设计初衷验收结论

2026-07-24 对当前源码、测试、数据模型和平台接口再次复核后的结论是：

> 目标架构能够完成设计初衷，但当前版本只能作为候选发现与平台集成 MVP，
> 不能宣称已经完成真实越权、有效配置和加密/脱敏绕过验证。

详细证据、能力矩阵和加固选项见：

- [`security-agent-design-review/hardening.md`](security-agent-design-review/hardening.md)
- [`security-agent-design-review/hardening.json`](security-agent-design-review/hardening.json)
- [`security-agent-design-review/context.md`](security-agent-design-review/context.md)

### 已经达成的初衷

- Agent 不依赖 Dify，Reviewer 使用独立 Spring AI Alibaba Sidecar；
- 确定性规则先发现候选，AI 只做复核和降噪；
- 复用审计任务、项目 Finding、差异分析、前端证据和 VulnOps；
- 模型 API Key 加密存储，不回传明文；
- 已有版本化 Evidence V1 和统一 VerificationStatus。
- AUTHZ 已具备独立的依赖来源权限绕过检测：从制品中提取依赖，复用组件漏洞库命中鉴权组件绕过情报，并用代码使用点提升证据等级；
- AUTHZ 已具备多语言 Web 路由入口级检测：对 Node、Python、Go、ASP.NET Core、Ruby、PHP 的敏感/写接口识别明显缺失的认证或授权 Guard。

### 尚未达成的初衷

- `CONFIG` 已接入本地有效配置解析器，可解析 Properties、YAML、JSON、XML、`.env`、Dockerfile
  和 Spring Profile 文件名覆盖链；尚未完成 Kubernetes/Helm/配置中心、完整启动参数和真实部署上下文；
- `AUTHZ` 已完成首个 `Controller -> Service/Repository -> Sink` 静态 Verify 模板，
  并已接入 Neo4j `CALLS` 路径事实增强；但接口分派、分支支配和框架隐式调用仍未完整建模，
  不能覆盖复杂业务路径；
- `AUTHZ_DEPENDENCY_BYPASS` 依赖本地组件漏洞库或可配置情报源，首版不执行漏洞复现，
  无法替代补丁可用性、依赖冲突和运行时 classpath 的完整判定；
- `CRYPTO_PRIVACY` 仍以正则和局部窗口为主，不能证明验签成功分支、失败路径终止、
  key/IV 数据流或敏感值到日志、序列化和导出 Sink 的可达性；
- `VERIFY` 已有 Planner、内存验证器、Verify Job/Result 持久化和项目级查询/重试 API；
  尚未完成隔离 Worker、更多规则模板和动态验证；
- 线上模型效果评估和质量面板尚未完成，模型升级前还缺少固定基准集；

### 完成标准

只有满足以下条件后，Agent 才能从“候选发现器”升级为“安全研判 Agent”：

1. 阶段 5.1 完成有效配置解析、全候选/全决策留痕、运行快照和项目授权；
2. 阶段 5.2 完成静态语义 Verify 首批模板与调用图事实增强，能输出对象授权路径证据；
3. 阶段 5.3 完成隔离 Verify Worker，并为 Token/签名、脱敏和加密路径提供更强证据；
4. 规则通过版本化真阳性/真阴性语料的 Precision/Recall 验收后，才允许进入 CI 阻断。

在此之前：

- `STATIC_DETECTED` 表示静态候选；
- `AI_ACCEPTED` 表示模型认为证据合理；
- 只有验证器成功证明安全不变量被破坏时，才允许标记 `VERIFIED`；
- `AI_ACCEPTED` 不得直接转换成 `VERIFIED`。

## 已完成清单

- `CONFIG`、`AUTHZ`、`CRYPTO_PRIVACY` 静态分析器
- Agent 异步运行与任务调度
- agent finding 持久化
- project finding 映射
- 项目配置页接入
- 任务页与证据抽屉接入
- 差异分析接入
- VulnOps 同步接入
- Sidecar 独立化
- Spring AI Alibaba + DashScope 复核链路
- 主平台全局模型配置中心
- AES-GCM API Key 加密存储
- Sidecar 状态 / 配置 / 测试接口
- Sidecar 定时协调
- 前端 Security Agent 模型设置页
- 阶段 5.0 后端证据契约
- `VerificationStatus` 状态归一化
- `EvidenceBundle` 证据包 Schema
- Candidate 规则版本和证据等级扩展
- 三个静态模块统一输出版本化证据 JSON
- Reviewer Sidecar 复核提示词兼容规则版本和证据等级
- 前端证据抽屉兼容 V1 结构化证据和历史证据
- 全候选和 `ACCEPTED/REJECTED/UNREVIEWED` 决策留痕
- Run 级静态候选、已复核、AI 驳回统计和分析快照
- 项目级 Security Agent 查看/运行授权
- 前端任务页展示候选/保留/驳回统计，证据抽屉展示 AI 复核状态与原因
- 阶段 5.1 配置有效值解析第一工作包：Properties、YAML、JSON、XML、`.env`、Dockerfile、Spring Profile 覆盖链

## 未完成清单

- `VERIFY` 动态验证层
- Kubernetes/Helm/配置中心和真实部署上下文级配置有效值解析
- Spring `@Value` 默认值、命令行参数、JVM `-D` 参数和 profile group 完整语义
- Verify Worker
- 模型效果评估面板
- 误报 / 漏报反馈闭环
- 更细粒度证据采集器
- 更多 Provider 支持
- 运行时健康监控与告警
- 规则命中统计与质量门禁

## 推荐下一步

下一步优先继续 **阶段 5.3 Verify Worker 与 V1**：

1. 把已完成的 V0 Query 模板收束到独立 Verify Worker；
2. 为 JWT / 签名、Mask / Crypto 模板补齐受控执行环境；
3. 增加 Worker 鉴权、沙箱、超时和结果回传；
4. 让 Verify 结果从“结构化静态证明”扩展到“受控动态复现”；
5. 保持 VERIFY 输出只用 `VERIFIED` / `DISPROVED` / `INCONCLUSIVE`，不引入自由文本状态。

阶段 5.1 已解决证据可信、结果可复现和平台授权问题；阶段 5.2 已把“发现问题”推进到
“确认问题”的首批结构化静态验证。现在需要继续完成独立 Worker 的受控动态复现部分。

## 执行链路

```text
AuditTaskProcessor 将基础任务标记为 success
  -> SecurityAgentRunService.enqueueAfterAuditTask
  -> security_agent_runs
  -> SecurityAgentAnalyzer
  -> security_agent_findings
  -> project_findings(kind=agent)
  -> VulnOpsFindingSyncService
```

Agent 是基础扫描后的异步子任务。Agent 失败不会改变基础 `audit_tasks` 的成功状态。
手工触发同样只接受状态为 `success` 的基础任务，避免分析尚未完成写入的扫描制品。

## 项目配置

`project_configs` 新增：

- `security_agent_enabled`
- `security_agent_auto_run`
- `security_agent_modules`
- `security_agent_run_mode`
- `security_agent_confidence_threshold`
- `security_agent_sync_to_vuln_ops`

模块值：

- `AUTHZ`
- `CONFIG`
- `CRYPTO_PRIVACY`

当前已实现 `AUTHZ`、`CONFIG`、`CRYPTO_PRIVACY` 的静态分析器。`STATIC_AI` 会调用
独立 Reviewer Sidecar；当模型未启用或模型失败后降级时，会以 `partial_success`
记录能力缺口。`VERIFY` 仍记录为待接入能力。

## API

```text
POST /api/security-agent/runs?auditTaskId={id}&force=false
GET  /api/security-agent/runs?projectId={id}
GET  /api/security-agent/runs/{runId}
GET  /api/security-agent/runs/{runId}/findings
GET  /api/security-agent/findings/{findingId}/evidence

POST /api/projects/{projectId}/security-agent/runs?auditTaskId={id}&force=false
GET  /api/projects/{projectId}/security-agent/runs
GET  /api/projects/{projectId}/security-agent/runs/{runId}
GET  /api/projects/{projectId}/security-agent/runs/{runId}/findings
GET  /api/projects/{projectId}/security-agent/findings/{findingId}/evidence

GET  /api/security-agent/reviewer/status

GET  /api/system/security-agent-model/settings
PUT  /api/system/security-agent-model/settings
POST /api/system/security-agent-model/settings/test
POST /api/system/security-agent-model/settings/sync
GET  /api/system/security-agent-model/models
```

新页面和证据抽屉优先使用项目作用域接口，服务层会校验任务或 Agent run 是否属于
当前项目。

## CONFIG 首批规则

- `CONFIG_PLAINTEXT_SECRET`
- `CONFIG_WEAK_LITERAL_SECRET`
- `CONFIG_CORS_WILDCARD_ORIGIN`
- `CONFIG_CORS_WILDCARD_WITH_CREDENTIALS`
- `CONFIG_INSECURE_PROTOCOL`
- `CONFIG_TLS_VERIFICATION_DISABLED`

配置敏感值不会写入证据，统一保存为 `[REDACTED]`。

## AUTHZ 首批规则

- `AUTHZ_BROAD_MATCHER_PERMIT_ALL`
- `AUTHZ_OBJECT_SCOPE_NOT_ENFORCED`
- `AUTHZ_CLIENT_CONTROLLED_IDENTITY`
- `AUTHZ_MISSING_MUTATION_GUARD`
- `AUTHZ_SENSITIVE_ENDPOINT_UNGUARDED`
- `AUTHZ_DEPENDENCY_BYPASS`

该模块重点识别接口级权限缺失、对象级范围校验缺失、客户端可控身份字段、
广泛路径放行、框架级授权注解失效，以及 Spring Security / Shiro / JWT / Token / SSO
等鉴权依赖中的认证、授权、签名校验绕过漏洞。依赖级规则会过滤测试/开发范围依赖，
并优先输出源码使用位置，避免把无运行时影响的组件情报直接转成越权 Finding。

## CRYPTO_PRIVACY 首批规则

- `CRYPTO_INSECURE_CIPHER`
- `CRYPTO_WEAK_SECURITY_HASH`
- `CRYPTO_HARDCODED_KEY`
- `CRYPTO_STATIC_IV`
- `CRYPTO_PREDICTABLE_RANDOM`
- `TOKEN_UNSIGNED_ALGORITHM_ALLOWED`
- `TOKEN_SIGNATURE_VERIFICATION_BYPASS`
- `TOKEN_CLAIM_VALIDATION_MISSING`
- `SIGNATURE_INVALID_INPUT_ACCEPTED`
- `PRIVACY_SENSITIVE_VALUE_LOGGED`
- `PRIVACY_MASKING_NOOP`

该模块重点识别弱算法、硬编码密钥、固定 IV、Token 验签绕过、声明校验缺失、外部签名校验绕过、敏感日志和脱敏空实现。
密钥、Token、日志变量值等证据统一脱敏保存。

## 现有能力衔接

- Agent 证据快照会进入现有任务差异服务，与 SAST、SCA 一起计算新增、消失和持续存在。
- Agent 台账项使用 `project_findings.kind=agent`，复用现有处置状态、负责人和漏洞运营同步。
- Agent 子任务独立记录执行状态，不会覆盖基础扫描任务的结果与进度。
- 审计任务列表会展示对应 Agent run 状态，并支持对成功任务手工运行或强制重跑 Agent。

## AI 复核扩展位

如果后续要引入阿里系 Agent 框架，建议只接入这一层：

- `SecurityAgentReviewer`：复核器接口
- `SecurityAgentReviewContext`：输入上下文
- `SecurityAgentReviewResult`：复核结果

这样 `AUTHZ`、`CONFIG`、`CRYPTO_PRIVACY` 的确定性扫描可以继续保持不变，AI 仅负责
候选复核、证据补强和误报压降，不直接替代规则引擎。

## 框架选择

当前 Agent 的实际实现框架是：

- 后端：Spring Boot + JPA + 任务队列 + 插件式 `SecurityAgentAnalyzer`
- 前端：React + TypeScript + Ant Design
- 核心策略：规则引擎优先，AI 只做复核层

Alibaba 系框架可以考虑，但更适合作为 **未来复核层实现**，而不是当前主引擎。
原因是当前平台仍是 JDK 8 / Spring Boot 2 技术栈，而 Spring AI Alibaba 这类框架
当前主线要求更高的运行时版本。更稳妥的落点有两种：

1. 先保留 `SecurityAgentReviewer` 接口，等平台升级到 JDK 17+ / Spring Boot 3 后，
   再直接接入 Spring AI Alibaba。
2. 先做独立的 AI 复核服务，通过 HTTP 适配到 `SecurityAgentReviewer`，把主平台升级
   风险和模型调用风险隔离开。

`HttpSecurityAgentReviewer` 已经预留了这条路：主平台只负责把候选和上下文发给复核服务，
复核服务可以独立使用 Spring AI Alibaba、函数调用、模型网关或其他 Agent 框架。
返回时只需要给出接受的指纹、驳回的指纹、能力缺口和摘要即可。

主平台状态探针会向 Reviewer 发送空候选上下文，不读取扫描制品、不新增漏洞记录。
状态值包括 `UP`、`DEGRADED`、`UNAVAILABLE` 和 `DISABLED`，项目配置页会直接展示。

## 全局模型配置中心

系统设置中的 `Security Agent 模型` 页只服务当前 Agent，不读取或写入 Dify 配置。

- Provider、Endpoint、模型名和复核参数存入 `security_agent_model_configs`。
- DashScope API Key 使用 AES-GCM 加密后入库，接口只返回“已配置”状态。
- 优先使用 `security-agent.config.encryption-key`，未配置时使用已校验的
  `security.jwt.secret` 派生加密密钥。
- 保存后主平台调用 Sidecar `/config` 管理接口动态更新模型，不需要重建 Sidecar。
- 定时协调器会比对平台配置和 Sidecar 运行时状态，Sidecar 重启后自动恢复平台配置。
- 管理接口权限为 `system:security-agent-model:manage`，默认授予 `SUPER_ADMIN`。

主平台与 Sidecar 复用 `security-agent.reviewer.token` 作为 Bearer Token。生产环境应设置
随机的 `SECURITY_AGENT_REVIEWER_TOKEN`，并将同一值注入主平台与 Sidecar。

sidecar 目录：

- `AICodeaudit/security-agent-reviewer`

默认监听：

- `http://127.0.0.1:18082/api/security-agent/reviewer/review`

返回协议示例：

```json
{
  "acceptedFingerprints": ["agent:config:example"],
  "rejectedFingerprints": [],
  "capabilityGaps": [],
  "summary": "reviewed by spring-ai-alibaba sidecar"
}
```

可选配置：

- `security-agent.reviewer.enabled=false`
- `security-agent.reviewer.endpoint=`
- `security-agent.reviewer.run-mode=STATIC_AI`
- `security-agent.reviewer.connect-timeout-ms=3000`
- `security-agent.reviewer.read-timeout-ms=15000`
- `security-agent.reviewer.token=`
- `security-agent.config.encryption-key=`
- `security-agent.config.reconcile-interval-ms=60000`

## 端到端验证

2026-07-21 已使用本地成功扫描任务完成主平台到 Sidecar 的联调：

- 主平台 Run Mode：`STATIC_AI`
- Reviewer 摘要：`local heuristic review`
- 三个静态模块均执行成功
- 模型未启用时按预期返回能力缺口，并将 Run 标记为 `partial_success`

---

## 详细工程设计

前述章节描述当前已经落地的主干能力。本章进一步给出可以直接拆分开发任务、
数据库变更、接口开发和测试验收的详细设计。

## 1. 业务问题与审计边界

### 1.1 要解决的核心问题

现有传统 SAST 更擅长识别 SQL 注入、命令执行、路径穿越等显式 Source-Sink 漏洞，
但对以下问题的识别通常依赖跨文件配置、框架语义、业务身份边界和运行时状态：

| 问题域 | 传统扫描薄弱原因 | Security Agent 的补强方式 |
| --- | --- | --- |
| 错误配置 | 配置可能来自 YAML、环境变量、启动参数和配置中心，单文件判断不代表最终生效值 | 建立配置来源、覆盖关系和最终有效值证据 |
| 弱密钥 / 明文密码 | 容易只看变量名，无法判断是否为示例、测试值或真实运行值 | 结合路径、Profile、引用关系、熵值和生效范围判断 |
| 不安全协议 | URL 字面量可能仅用于本地测试，真实环境可能被覆盖 | 追踪协议值来源、环境覆盖和调用可达性 |
| 权限配置错误 | URL 鉴权不等于对象级授权，框架注解也不代表业务数据隔离 | 建立入口、身份、对象标识、授权检查、数据访问路径 |
| 跨域异常 | `*`、Credentials、Origin Pattern 和代理层配置可能共同决定结果 | 合并框架、Filter、Gateway、Nginx 和环境配置 |
| 加密逻辑缺陷 | 算法安全不等于调用流程安全，可能存在明文回退和异常降级 | 建立加密调用、密钥、IV、异常分支和输出去向证据 |
| 签名校验绕过 | “调用过 verify”不等于所有分支均强制校验 | 分析失败分支、异常分支、开关和调用后支配关系 |
| Token 校验漏洞 | 解析、验签、Issuer、Audience、Expiry 校验可能被拆散 | 建立完整 Token 验证链和缺失条件矩阵 |
| 脱敏失效 | 存在 mask 方法不代表响应、日志、导出链路实际调用 | 分析敏感字段到输出点的真实可达路径 |

### 1.2 Agent 的最终输出

Agent 不只输出“疑似漏洞”，而是输出一组可追溯的安全判断：

1. **候选风险**：确定性规则发现的问题；
2. **证据包**：文件、行号、配置来源、调用路径、脱敏后的片段和上下文；
3. **AI 复核结论**：接受、驳回、证据不足或能力缺口；
4. **验证结论**：已确认、已排除、无法确认、未执行或验证失败；
5. **影响描述**：攻击者前置条件、受影响对象和可能后果；
6. **修复建议**：针对命中框架和具体证据生成；
7. **平台台账项**：进入现有差异、处置、同步和质量门禁流程。

### 1.3 明确不做的事情

- 不允许 Agent 自主修改业务代码或生产配置；
- 不默认向生产系统发送攻击性请求；
- 不允许模型直接读取完整制品、数据库或凭据；
- 不允许仅凭模型判断创建高危漏洞；
- 不将 Sidecar 作为业务真相源，所有状态和 Finding 仍由主平台持久化；
- 不把 Security Agent 接入 Dify，避免与现有 RAG/工作流配置耦合；
- 不在阶段 5 首版执行高破坏性 PoC，例如删除、转账、批量写入和权限变更。

## 2. 非功能目标

### 2.1 准确性目标

首个可验收版本以人工标注基准集为准：

- 高危和严重规则 Precision 不低于 90%；
- CONFIG 模块总体 Precision 不低于 85%；
- AUTHZ 模块总体 Precision 不低于 80%；
- CRYPTO_PRIVACY 模块总体 Precision 不低于 85%；
- AI 复核不得降低已确认高置信规则的召回率超过 2%；
- `VERIFY` 的 `VERIFIED` 结论必须包含可回放证据，不允许只保存自然语言摘要。

### 2.2 性能目标

- `STATIC_ONLY`：Agent 增量耗时不超过基础扫描耗时的 30%；
- `STATIC_AI`：单批 Reviewer 请求默认不超过 50 个候选，超出后分批；
- `VERIFY`：默认单项目并发 1，全局并发可配置，单个验证动作默认超时 30 秒；
- 单个 Agent Run 的证据 JSON 建议不超过 20 MB；
- 单条 Finding 的脱敏证据建议不超过 256 KB；
- Sidecar 不可用时，静态分析必须可继续完成。

### 2.3 可用性目标

- Reviewer 故障不影响基础审计任务状态；
- 验证执行器故障只影响对应验证动作，不丢失静态候选；
- 主平台重启后可恢复 `pending` 和可重试的 `running` 任务；
- Sidecar 重启后由主平台配置协调器恢复模型配置；
- 所有外部调用必须有超时、限流、重试上限和熔断状态。

## 3. 总体目标架构

```mermaid
flowchart LR
    A["上传制品 / 审计任务"] --> B["主平台任务编排"]
    B --> C["制品与证据采集"]
    C --> D1["CONFIG Analyzer"]
    C --> D2["AUTHZ Analyzer"]
    C --> D3["CRYPTO_PRIVACY Analyzer"]
    D1 --> E["候选归一化与去重"]
    D2 --> E
    D3 --> E
    E --> F{"运行模式"}
    F -->|"STATIC_ONLY"| J["Finding 持久化"]
    F -->|"STATIC_AI"| G["Reviewer Sidecar"]
    F -->|"VERIFY"| H["Verification Planner"]
    G --> I["复核结果合并"]
    I --> J
    H --> K["受控验证执行器"]
    K --> L["验证结果聚合"]
    L --> J
    J --> M["Project Finding 台账"]
    M --> N["差异分析"]
    M --> O["质量门禁"]
    M --> P["VulnOps 同步"]
    M --> Q["误报 / 漏报反馈"]
    Q --> R["规则与模型评估"]
```

### 3.1 进程边界

| 进程 | 运行时 | 主要职责 | 禁止事项 |
| --- | --- | --- | --- |
| 主平台 Backend | JDK 8 / Spring Boot 2.7 | 任务、配置、规则、证据、Finding、台账、权限、审计日志 | 不直接加载 Spring AI Alibaba；不把完整制品交给模型 |
| Reviewer Sidecar | JDK 17 / Spring Boot 3.5 | 模型调用、提示词、结构化输出、启发式降级 | 不访问主库；不读取本地扫描目录；不创建 Finding |
| Verify Worker | 建议 JDK 17 独立进程 | 受控运行验证、测试容器、HTTP 验证、结果回传 | 不持有平台数据库凭据；不默认访问生产网络 |
| MySQL | 现有实例 | Run、Finding、配置、验证任务、反馈和统计 | 不保存明文模型密钥和验证密钥 |
| Neo4j | 现有实例 | 调用图、入口到校验和数据访问路径 | 不保存原始密码、Token 和私密配置值 |

### 3.2 为什么将 Verify Worker 独立

`VERIFY` 会引入容器、进程、网络、临时文件和运行时探针，风险高于普通静态扫描。
独立 Worker 可以提供：

- JDK 版本隔离；
- CPU、内存、磁盘和进程数限制；
- 网络出口白名单；
- 临时凭据和临时目录生命周期；
- 任务级超时与强制终止；
- 后续引入 Kubernetes Job、Docker Sandbox 或远程执行节点的扩展能力。

首版可先在主平台实现 `VerificationPlanner` 和任务持久化，但实际执行接口应保持远程 Worker 形态。

## 4. 组件职责与代码边界

### 4.1 当前已实现组件

| 组件 | 当前路径 | 状态 | 职责 |
| --- | --- | --- | --- |
| 分析器 SPI | `backend/.../agent/SecurityAgentAnalyzer.java` | 已实现 | 声明模块和执行静态分析 |
| CONFIG 分析器 | `ConfigurationRiskAnalyzer.java` | 已实现 | 配置型风险规则 |
| AUTHZ 分析器 | `AuthorizationRiskAnalyzer.java` | 已实现 | 越权和访问控制规则 |
| CRYPTO_PRIVACY 分析器 | `CryptoPrivacyRiskAnalyzer.java` | 已实现 | 加密、Token、签名、脱敏规则 |
| Agent 编排 | `SecurityAgentRunService.java` | 已实现 | 异步运行、模块执行、Reviewer 合并、持久化 |
| Reviewer 适配器 | `HttpSecurityAgentReviewer.java` | 已实现 | 主平台到 Sidecar 的 HTTP 调用 |
| Finding 持久化 | `SecurityAgentFindingPersistenceService.java` | 已实现 | Agent Finding 和项目台账映射 |
| 模型配置协调 | `SecurityAgentModelConfigReconciler.java` | 已实现 | Sidecar 重启后的配置恢复 |
| Reviewer Sidecar | `security-agent-reviewer/` | 已实现 | Spring AI Alibaba + DashScope 复核 |
| 模型设置页 | `frontend/.../SecurityAgentModelSettings.tsx` | 已实现 | 模型配置、测试、同步和状态 |

### 4.2 阶段 5 建议新增后端包

```text
backend/src/main/java/com/codeaudit/code_audit_backend/agent/
  evidence/
    SecurityEvidenceCollector.java
    EvidenceCollectionContext.java
    EvidenceBundle.java
    config/
      ConfigurationSourceCollector.java
      EffectiveConfigurationResolver.java
    authz/
      AuthorizationPathCollector.java
    crypto/
      CryptoFlowCollector.java
      TokenValidationCollector.java
    privacy/
      SensitiveDataExposureCollector.java
  verify/
    SecurityVerificationPlanner.java
    SecurityVerificationService.java
    SecurityVerificationWorkerClient.java
    SecurityVerificationResultMerger.java
    VerificationPolicyService.java
    VerificationAction.java
    VerificationPlan.java
    VerificationResult.java
    verifier/
      ConfigurationVerifier.java
      AuthorizationVerifier.java
      TokenSignatureVerifier.java
      CryptoUsageVerifier.java
      PrivacyExposureVerifier.java
```

### 4.3 阶段 5 建议新增 Worker

```text
security-agent-verifier/
  src/main/java/com/codeaudit/verifier/
    api/
      VerificationController.java
      VerificationStatusController.java
    sandbox/
      SandboxManager.java
      ProcessSandbox.java
      DockerSandbox.java
      NetworkPolicy.java
    executor/
      VerificationExecutor.java
      ConfigProbeExecutor.java
      HttpAuthorizationProbeExecutor.java
      JwtMutationExecutor.java
      SignatureMutationExecutor.java
      PrivacyResponseProbeExecutor.java
    evidence/
      VerificationArtifactStore.java
      OutputRedactor.java
```

## 5. 领域模型与状态机

### 5.1 Agent Run 状态

当前状态保持兼容：

```text
pending -> running -> success
                   -> partial_success
                   -> failed
```

建议补充行为定义：

| 状态 | 定义 |
| --- | --- |
| `pending` | 已创建，尚未获得执行资源 |
| `running` | 至少一个模块已经开始执行 |
| `success` | 所有请求模块完成，且不存在未处理能力缺口 |
| `partial_success` | 静态结果可用，但 Reviewer、Verify 或部分模块存在降级 |
| `failed` | 无可用结果，或基础制品、持久化等关键步骤失败 |

Agent Run 不应因单个候选验证失败直接进入 `failed`。只有全部模块均失败或结果无法持久化时，
才将整个 Run 标记为 `failed`。

### 5.2 Finding 验证状态

当前 `verification_status` 为字符串字段，阶段 5 统一使用以下枚举：

| 状态 | 含义 | 是否可直接作为确认漏洞 |
| --- | --- | --- |
| `STATIC_DETECTED` | 静态规则命中，尚未复核 | 否 |
| `AI_ACCEPTED` | AI 接受候选 | 否，仍需结合置信度和规则级别 |
| `AI_REJECTED` | AI 驳回候选 | 否，保留快照但默认不入活跃台账 |
| `VERIFY_PLANNED` | 已生成验证计划 | 否 |
| `VERIFY_RUNNING` | 正在执行验证 | 否 |
| `VERIFIED` | 受控验证确认风险成立 | 是 |
| `DISPROVED` | 验证证明风险不成立 | 否 |
| `INCONCLUSIVE` | 已验证但证据不足 | 否 |
| `SKIPPED_POLICY` | 因安全策略未执行 | 否 |
| `SKIPPED_ENVIRONMENT` | 缺少可运行环境或必要输入 | 否 |
| `VERIFY_ERROR` | 验证执行异常 | 否 |

兼容策略：

- 读取旧数据时，空值按 `STATIC_DETECTED` 展示；
- 新状态只追加，不修改历史快照；
- Project Finding 的处置状态与验证状态分离，避免“已修复”和“已验证”语义混淆。

### 5.3 验证任务状态

```text
created
  -> policy_checked
  -> queued
  -> preparing
  -> running
  -> collecting
  -> success | inconclusive | blocked | failed | cancelled | timeout
```

状态变更必须写入活动日志，至少记录：

- 操作时间；
- 执行节点；
- 计划版本；
- 策略决定；
- 开始与结束时间；
- 错误分类；
- 结果摘要；
- 证据引用。

## 6. 统一候选与证据模型

### 6.1 Candidate 必填字段

现有 `SecurityAgentCandidate` 应继续保持轻量，但下一阶段建议扩展为：

```json
{
  "module": "AUTHZ",
  "ruleKey": "AUTHZ_OBJECT_SCOPE_NOT_ENFORCED",
  "fingerprint": "agent:authz:sha256...",
  "title": "对象级权限校验可能缺失",
  "severity": "high",
  "confidence": 0.87,
  "verificationStatus": "STATIC_DETECTED",
  "location": {
    "filePath": "src/main/java/example/OrderController.java",
    "startLine": 42,
    "endLine": 58,
    "symbol": "OrderController.updateOrder"
  },
  "subject": {
    "principalSource": "SecurityContext",
    "tenantSource": "JWT.claim.tenantId"
  },
  "resource": {
    "type": "Order",
    "identifierSource": "request.path.orderId"
  },
  "evidenceRefs": [
    "evidence://run/1001/item/15"
  ],
  "recommendation": "在数据访问前校验订单归属或使用带租户条件的查询。"
}
```

### 6.2 Fingerprint 生成

Fingerprint 用于跨任务差异和去重，不应包含行号这种易变化字段。建议格式：

```text
SHA-256(
  module
  + ruleKey
  + normalizedFilePath
  + normalizedSymbol
  + normalizedResourceType
  + normalizedSinkSignature
)
```

规则：

- 文件路径统一为制品内相对路径；
- 内部类、Lambda 和编译器生成编号需归一化；
- 配置规则使用配置键和 Profile，不使用配置值；
- 密钥、Token、密码和个人信息不得进入 Fingerprint；
- 规则算法升级导致语义变化时，通过 `ruleVersion` 区分。

### 6.3 EvidenceBundle 结构

证据必须结构化保存，不只保存自然语言：

```json
{
  "schemaVersion": "1.0",
  "ruleVersion": "2026.07.1",
  "artifactSha256": "...",
  "locations": [],
  "configuration": {
    "key": "spring.web.cors.allowed-origins",
    "sources": [],
    "effectiveValue": "[REDACTED]",
    "profile": "prod",
    "resolution": "ENV_OVERRIDES_YAML"
  },
  "callPath": [],
  "dataFlow": [],
  "controlFlow": [],
  "runtimeEvidence": [],
  "redaction": {
    "applied": true,
    "fields": ["configuration.effectiveValue"]
  },
  "limitations": []
}
```

### 6.4 证据分级

| 等级 | 定义 | 示例 |
| --- | --- | --- |
| E0 | 仅文本线索 | 变量名包含 `password` |
| E1 | 语法证据 | `password=admin123` |
| E2 | 跨文件或调用证据 | 配置值被生产 Profile 引用 |
| E3 | 语义路径证据 | 入口到敏感操作路径缺少授权支配 |
| E4 | 受控运行验证 | 变异 Token 被接受，或未授权对象访问成功 |

建议置信度映射：

- E0 不单独入台账；
- E1 默认最高 0.70；
- E2 默认可达到 0.85；
- E3 默认可达到 0.95；
- E4 对应 `VERIFIED`，但仍需验证环境和前置条件说明。

## 7. 配置证据采集设计

### 7.1 支持的配置来源

首版按以下优先级采集：

1. Java 系统属性和启动参数；
2. 环境变量声明；
3. Spring Profile 配置；
4. `application.yml` / `application.yaml` / `application.properties`；
5. Bootstrap 配置；
6. Docker Compose 和容器环境变量；
7. Kubernetes Deployment、StatefulSet、ConfigMap、Secret 引用；
8. Nginx、Gateway、Spring Cloud Gateway 配置；
9. 代码内默认值，例如 `@Value("${key:default}")`；
10. 测试资源和示例目录。

首版不直接连接外部 Nacos、Apollo 或云配置中心，但应识别其引用并标记能力缺口。

### 7.2 配置覆盖关系

`EffectiveConfigurationResolver` 输出：

```text
配置键
  -> 所有定义位置
  -> Profile 条件
  -> 环境变量映射
  -> 启动参数映射
  -> 默认值
  -> 冲突与覆盖顺序
  -> 推断的最终有效值
  -> 推断置信度
```

对于无法确定部署 Profile 的项目：

- 分别生成 `default`、`dev`、`test`、`prod` 视图；
- 生产相关命名 Profile 权重更高；
- 不将测试目录中的弱密码直接判为生产漏洞；
- 在证据中明确写入 `activeProfileUnknown=true`。

### 7.3 配置规则判定示例

`CONFIG_CORS_WILDCARD_WITH_CREDENTIALS` 必须同时满足：

1. 生效 Origin 为 `*` 或等价通配；
2. Credentials 为 `true`；
3. 配置作用于可访问的 Web 路径；
4. 不存在更高优先级安全覆盖；
5. 证据中不包含原始 Cookie、Token 或凭据值。

`CONFIG_PLAINTEXT_SECRET` 至少检查：

- 值是否为占位符；
- 是否来自 Secret 引用；
- 是否位于测试或样例目录；
- 是否被生产 Profile 引用；
- 是否满足最小长度和熵值；
- 是否为常见默认凭据；
- 是否通过环境变量覆盖。

## 8. AUTHZ 语义分析设计

### 8.1 授权路径五元组

每个敏感入口建立：

```text
EntryPoint
  + Principal
  + ResourceIdentifier
  + AuthorizationGuard
  + SensitiveOperation
```

示例：

```text
PUT /orders/{orderId}
  + 当前登录用户 userId
  + 路径参数 orderId
  + order.ownerId == userId
  + orderRepository.save(order)
```

缺少 `AuthorizationGuard`，或者 Guard 只检查“已登录”而不检查对象归属时，
产生对象级越权候选。

### 8.2 入口识别

首版覆盖：

- Spring MVC：`@RequestMapping`、`@GetMapping`、`@PostMapping` 等；
- Spring Security Filter Chain；
- `@PreAuthorize`、`@PostAuthorize`、`@Secured`、`@RolesAllowed`；
- GraphQL Resolver；
- WebFlux Handler；
- 消息消费入口可作为后续规划。

### 8.3 身份来源

需要识别：

- `SecurityContextHolder`；
- `Principal` / `Authentication`；
- JWT Claim；
- Session 属性；
- 自定义用户上下文；
- 请求参数、Header 或 Body 中的 `userId`、`tenantId`、`ownerId`。

当敏感身份直接来自客户端输入，而未与认证上下文绑定时，命中
`AUTHZ_CLIENT_CONTROLLED_IDENTITY`。

### 8.4 授权 Guard 模型

合法 Guard 包括：

- 基于角色或权限的方法注解；
- 显式权限服务调用；
- 所有权比较；
- 租户条件查询；
- Repository 查询条件中绑定当前用户或租户；
- 统一数据权限拦截器；
- ABAC / RBAC / ACL 策略调用。

以下情况不应视为对象级 Guard：

- 仅 `isAuthenticated()`；
- 仅校验参数非空；
- 只检查对象存在；
- 只根据客户端传入的 `userId` 查询；
- 授权检查位于敏感操作之后；
- 授权失败被捕获后继续执行；
- Debug 或 Feature Flag 可以关闭校验。

### 8.5 AUTHZ 验证前置条件

动态验证对象级越权至少需要：

- 明确的测试环境；
- 两个隔离身份 A 和 B；
- A、B 各自拥有一个测试对象；
- 可重复且无破坏性的读取或更新接口；
- 响应判定规则；
- 允许访问的目标 Host 白名单。

如果缺少双身份、资源或环境信息，状态必须为 `SKIPPED_ENVIRONMENT`，
不能将未执行描述为“未发现越权”。

## 9. 加密、Token、签名与脱敏分析设计

### 9.1 加密流程模型

分析单元不是单个 `Cipher.getInstance`，而是：

```text
明文来源
  -> 算法和模式
  -> Key 来源
  -> IV / Nonce 来源
  -> 参数初始化
  -> 加密 / 解密操作
  -> 异常与降级分支
  -> 密文或明文输出位置
```

需要重点识别：

- ECB；
- DES、3DES、RC4；
- 固定 IV / Nonce；
- GCM Nonce 重用；
- 可预测随机数；
- 密钥硬编码；
- 加密失败后返回原文；
- 解密失败后跳过认证；
- 仅 Base64 编码被当作加密；
- Hash 无 Salt 或使用弱摘要保护密码。

### 9.2 Token 验证矩阵

每个 Token 消费入口检查：

| 校验项 | 必须性 | 常见缺陷 |
| --- | --- | --- |
| 签名 | 必须 | 只 decode 不 verify |
| 算法白名单 | 必须 | 接受 `none` 或按 Header 动态选择 |
| 密钥来源 | 必须 | 使用客户端可控 Key URL 或硬编码弱密钥 |
| Expiry | 通常必须 | 未校验 `exp` 或允许无限时钟偏差 |
| Not Before | 按场景 | 未校验 `nbf` |
| Issuer | 多系统必须 | 接受任意签发方 |
| Audience | 多系统必须 | Token 可跨系统复用 |
| Subject | 业务必须 | Subject 与业务用户不绑定 |
| Revocation | 按场景 | 注销后 Token 仍长期可用 |

### 9.3 签名绕过控制流

对 `verify` 类调用建立控制流要求：

- 验证结果必须支配敏感操作；
- `false` 分支必须终止；
- 异常分支必须拒绝；
- Feature Flag 关闭验证时必须仅限明确测试环境；
- 空签名、空 Key、未知算法不得进入成功分支；
- 不能用字符串比较替代常量时间比较处理高价值签名。

### 9.4 脱敏可达性

敏感字段来源：

- 手机号、身份证、银行卡、邮箱、地址；
- Access Token、Refresh Token、Cookie、Session ID；
- 密码、密钥、证书私钥；
- 医疗、财务和其他业务定义敏感字段。

输出点：

- HTTP Response；
- 日志；
- 文件导出；
- 消息队列；
- 缓存；
- 第三方 API；
- 异常堆栈和审计日志。

判定要求：

```text
Sensitive Source
  -> 传播路径
  -> Mask / Encrypt Sanitizer
  -> Output Sink
```

以下情况视为脱敏绕过候选：

- Sanitizer 未在真实输出路径调用；
- Sanitizer 只处理部分分支；
- 异常分支输出原值；
- DTO 转换后重新赋回原字段；
- Mask 函数为空实现或固定返回输入；
- 日志参数中同时输出脱敏值和原值；
- 导出接口绕过普通响应序列化器。

## 10. Reviewer Sidecar 详细设计

### 10.1 Reviewer 的职责

Reviewer 只处理以下任务：

- 判断静态证据是否支持规则结论；
- 识别明显的测试代码、样例配置或不可达分支；
- 根据多段证据补充风险解释；
- 返回能力缺口；
- 给出结构化接受或驳回列表。

Reviewer 不负责：

- 读取仓库；
- 主动调用目标系统；
- 执行代码；
- 持久化漏洞；
- 覆盖规则引擎原始快照；
- 修改项目配置。

### 10.2 模型输入最小化

发送给模型的内容按顺序裁剪：

1. 规则元数据；
2. 文件相对路径和符号；
3. 脱敏后的关键证据；
4. 必要的相邻代码片段；
5. 必要的配置覆盖摘要；
6. 必要的调用路径摘要。

禁止发送：

- 完整仓库；
- 完整配置文件；
- 原始密钥和 Token；
- 数据库连接密码；
- 用户上传的二进制制品；
- 与候选无关的业务代码。

### 10.3 模型输出协议

现有协议保持兼容，后续建议扩展：

```json
{
  "acceptedFingerprints": [],
  "rejectedFingerprints": [],
  "inconclusiveFingerprints": [],
  "capabilityGaps": [],
  "reasonCodes": {
    "agent:authz:xxx": ["MISSING_OBJECT_GUARD"]
  },
  "confidenceAdjustments": {
    "agent:authz:xxx": 0.92
  },
  "summary": "..."
}
```

约束：

- 所有返回 Fingerprint 必须来自请求；
- 同一个 Fingerprint 不能同时出现在接受和驳回列表；
- 无法解析、字段越界或出现未知 Fingerprint 时整批降级；
- `confidenceAdjustments` 只允许在 0 到 1；
- AI 不能把 E0 证据直接提升为 `VERIFIED`。

### 10.4 Prompt Injection 防护

代码注释、配置值和字符串常量都视为不可信内容：

- 用结构化 JSON 传输，不将代码文本拼接为系统指令；
- 系统提示明确声明候选内容不可改变任务；
- 输出使用固定 Schema 校验；
- 对超长字符串截断；
- 对疑似指令文本标记 `untrustedContent`；
- 模型工具调用默认关闭；
- Sidecar 不提供文件、Shell、HTTP 任意调用工具。

## 11. VERIFY 验证层详细设计

### 11.1 验证层目标

`VERIFY` 不等于“自动攻击”。其目标是在受控范围内，将 E1-E3 静态证据提升为 E4，
或者证明候选不成立。

验证动作必须满足：

- 可重复；
- 有边界；
- 可停止；
- 默认只读；
- 结果可回放；
- 不依赖模型自由生成命令；
- 全程审计。

### 11.2 验证安全等级

| 等级 | 行为 | 默认策略 |
| --- | --- | --- |
| V0 | 纯静态语义验证，不启动程序 | 自动允许 |
| V1 | 本地离线运行、单元测试、配置解析、Token 本地变异 | 自动允许 |
| V2 | 访问明确登记的测试环境，只读 HTTP 请求 | 项目管理员开启后允许 |
| V3 | 有限写操作，例如创建临时测试对象 | 需要单次审批，首版不实现自动执行 |
| V4 | 生产环境或高破坏行为 | 永久禁止自动执行 |

项目配置默认：

```text
verificationMaxLevel=V1
allowNetwork=false
allowedHosts=[]
allowWriteActions=false
```

### 11.3 Verification Planner

输入：

- Candidate；
- EvidenceBundle；
- 项目验证策略；
- 制品类型；
- 可用环境；
- 可用测试身份；
- Worker 能力；
- 规则对应的验证模板版本。

输出：

```json
{
  "planVersion": "1.0",
  "candidateFingerprint": "agent:token:...",
  "riskLevel": "V1",
  "template": "JWT_ALGORITHM_MUTATION",
  "preconditions": [],
  "actions": [],
  "successAssertions": [],
  "negativeAssertions": [],
  "timeoutSeconds": 30,
  "networkPolicy": {
    "enabled": false,
    "allowedHosts": []
  },
  "cleanupActions": []
}
```

Planner 只允许从受版本管理的模板库中选择动作，不允许模型生成任意 Shell。

当前实现说明：

- `SecurityAgentVerificationPlanner` 已完成首版内存调度；
- `AuthorizationObjectScopeStaticVerifier` 已完成 `AUTHZ_OBJECT_SCOPE_NOT_ENFORCED.STATIC_V0`；
- `SecurityAgentVerificationLedgerService` 负责 Verify Job 和 Result 留痕；
- `ProjectSecurityAgentController` 已开放 run 级 job 查询、job 详情、结果列表和手工 retry；
- V0 不启动目标应用、不访问网络、不依赖模型输出。

### 11.4 验证模板

首批模板建议如下：

| 模板 | 等级 | 适用规则 | 主要动作 |
| --- | --- | --- | --- |
| `CONFIG_EFFECTIVE_VALUE` | V0/V1 | CORS、TLS、协议、弱配置 | 解析配置覆盖并计算最终值 |
| `SPRING_SECURITY_MATCHER` | V0 | Broad Permit All | 合并 Filter Chain 顺序和 Matcher |
| `AUTHZ_PATH_DOMINANCE` | V0 | 缺少授权 Guard | 验证 Guard 是否支配敏感操作 |
| `JWT_ALGORITHM_MUTATION` | V1/V2 | none、算法混淆 | 生成无签名或变异算法 Token 并调用本地校验器或测试端点 |
| `JWT_CLAIM_MUTATION` | V1/V2 | exp、iss、aud 缺失 | 修改 Claim 后观察是否拒绝 |
| `SIGNATURE_INVALID_INPUT` | V1/V2 | 签名绕过 | 修改正文、签名、时间戳和空值 |
| `CRYPTO_ROUNDTRIP_ANALYSIS` | V1 | 明文回退、固定 IV | 固定输入多次运行并比较输出和异常分支 |
| `MASKING_PROPERTY_TEST` | V1 | Masking Noop | 使用代表性输入验证输出不含原值 |
| `PRIVACY_RESPONSE_PROBE` | V2 | 响应脱敏缺失 | 对测试端点发只读请求并匹配敏感字段 |
| `AUTHZ_CROSS_SUBJECT_READ` | V2 | IDOR/BOLA | 使用身份 A 读取身份 B 的测试资源 |
| `AUTHZ_DEPENDENCY_BYPASS` | V0 | 鉴权依赖漏洞 | 依赖提取 + 组件漏洞库 + 代码使用点交叉确认 |

### 11.5 验证结果结构

```json
{
  "status": "VERIFIED",
  "template": "JWT_ALGORITHM_MUTATION",
  "templateVersion": "2026.07.1",
  "environment": "LOCAL_SANDBOX",
  "startedAt": "2026-07-21T10:00:00Z",
  "completedAt": "2026-07-21T10:00:08Z",
  "assertions": [
    {
      "name": "unsignedTokenMustBeRejected",
      "expected": "REJECT",
      "actual": "ACCEPT",
      "passed": false
    }
  ],
  "evidenceRefs": [],
  "redactedOutput": "...",
  "limitations": [],
  "cleanupStatus": "SUCCESS"
}
```

结论映射：

- 风险断言被触发：`VERIFIED`；
- 安全断言全部满足：`DISPROVED`；
- 环境或样本不足：`INCONCLUSIVE`；
- 策略禁止：`SKIPPED_POLICY`；
- 执行异常：`VERIFY_ERROR`。

### 11.6 配置有效性验证

流程：

```text
收集同名配置
  -> 识别 Profile
  -> 映射环境变量
  -> 解析启动参数
  -> 应用覆盖优先级
  -> 识别代码默认值
  -> 输出最终值与来源链
  -> 重新执行规则
```

对于 Spring Boot，可在 V1 沙箱中使用最小启动或配置绑定测试，但必须：

- 禁止真实数据库和外部服务连接；
- 注入空实现或禁用自动配置；
- 禁止网络；
- 设置启动超时；
- 只读取指定配置 Bean；
- 结束后销毁进程。

### 11.7 Token 与签名验证

本地验证优先级：

1. 直接调用可定位的验证方法；
2. 生成最小 JUnit Harness；
3. 启动最小 Spring Context；
4. 最后才访问登记的测试环境。

变异集合：

- 空签名；
- 修改 Payload 不修改签名；
- `alg=none`；
- 算法切换；
- 过期 Token；
- 未来 `nbf`；
- 错误 Issuer；
- 错误 Audience；
- 空 Subject；
- 重放；
- 缺少时间戳；
- 签名大小写、编码和空白变异。

所有 Token 只使用临时测试密钥生成，不使用真实生产 Token。

### 11.8 AUTHZ 验证

首版仅实现只读跨主体验证：

```text
准备身份 A / 身份 B
  -> A 请求自己的资源，确认基线成功
  -> A 请求 B 的资源
  -> 比较状态码、业务码、响应字段和副作用
  -> B 请求自己的资源，确认资源有效
  -> 生成验证结论
```

避免误判：

- `404` 可能是安全隐藏，也可能是资源不存在，需要先用 B 验证资源存在；
- 只比较 HTTP 200 不够，还要比较业务响应码；
- 缓存结果需要隔离；
- 管理员身份不能用于普通用户越权基线；
- 多租户场景必须使用不同租户身份；
- 所有测试资源必须带验证任务标签并可清理。

### 11.9 脱敏验证

属性测试示例：

```text
输入：13812345678
要求：
  输出不能等于输入
  输出不能包含完整输入
  输出保留字符数符合策略
  null、空串、短字符串不抛异常
  日志与异常中不出现原值
```

不能仅以“输出中有星号”判定安全，还需判断：

- 是否仍能直接恢复完整值；
- 是否在另一个字段返回原值；
- 是否在 Debug 字段返回原值；
- 是否通过序列化 Getter 绕过；
- 是否在导出和日志链路绕过。

## 12. Verify Worker 安全设计

### 12.1 沙箱限制

每个任务使用独立工作目录和进程：

- 只读挂载扫描制品；
- 临时目录任务结束后删除；
- 默认关闭网络；
- 限制 CPU、内存、磁盘、进程数和执行时间；
- 禁止特权容器；
- 禁止挂载 Docker Socket；
- 禁止访问宿主机敏感目录；
- 禁止继承主平台环境变量；
- 输出统一经过 `OutputRedactor`。

### 12.2 网络策略

V2 验证只有同时满足以下条件才允许联网：

1. 项目开启 `allowNetwork`；
2. Host 在项目白名单；
3. URL 解析后仍在允许网段；
4. 禁止重定向到非白名单 Host；
5. DNS 重解析后再次校验 IP；
6. 禁止访问云元数据地址、Loopback、Link-local 和管理网段；
7. 请求方法在模板允许列表中；
8. 请求总数和速率受限。

这部分必须防止 SSRF 和 DNS Rebinding。

### 12.3 凭据处理

- 测试身份凭据由平台凭据引用提供，不写入验证计划正文；
- Worker 通过一次性凭据句柄获取；
- 日志中只保存凭据 ID；
- 响应 Header 中的 Cookie、Authorization 和 Token 自动脱敏；
- 验证结束立即撤销或过期；
- 不允许模型查看凭据。

## 13. 主平台衔接设计

### 13.1 与审计任务衔接

```text
AuditTask success
  -> 判断 securityAgentEnabled
  -> 判断 autoRun
  -> 创建 Agent Run
  -> 记录制品 SHA-256
  -> 执行静态模块
  -> 按 runMode 执行 Reviewer / Verify
  -> 持久化 Finding
  -> 触发台账快照和差异
```

约束：

- Agent Run 必须绑定已成功的 `auditTaskId`；
- 强制重跑生成新 Run，不覆盖旧 Run；
- 同一任务非强制触发返回最近 Run；
- 制品哈希变化时不得复用旧验证结果；
- 项目删除时级联清理 Agent 和验证元数据；
- 原始审计任务成功状态不被 Agent 子任务反向修改。

### 13.2 与项目配置衔接

现有配置继续保留，建议新增：

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `security_agent_verification_max_level` | `V1` | 项目允许的最高验证等级 |
| `security_agent_verify_auto_run` | `false` | 是否对满足条件的候选自动验证 |
| `security_agent_verify_min_confidence` | `0.85` | 自动验证最低置信度 |
| `security_agent_verify_allowed_hosts` | 空 | V2 目标白名单 |
| `security_agent_verify_network_enabled` | `false` | 是否允许网络验证 |
| `security_agent_verify_write_enabled` | `false` | 是否允许有限写动作 |
| `security_agent_verify_timeout_seconds` | `30` | 单动作超时 |
| `security_agent_verify_max_actions` | `20` | 单 Run 最大动作数 |

配置优先级：

```text
系统硬限制
  > 项目策略
  > 规则模板限制
  > 单次人工触发参数
```

低层配置不能突破高层限制。

### 13.3 与 Project Finding 衔接

Agent Finding 映射规则：

- `kind=agent`；
- `sourceType` 保留模块；
- `sourceRuleKey` 保留规则；
- `fingerprint` 用于差异；
- 标题、严重度、文件、行号来自规范化候选；
- 证据详情按 Finding ID 查询；
- 验证状态同步到扩展字段或标签；
- `AI_REJECTED` 和 `DISPROVED` 默认不进入活跃台账，但保留历史快照。

更新策略：

- 新一轮同 Fingerprint 命中：更新“最后发现时间”，不覆盖历史证据；
- 新一轮未命中：由差异服务标记消失；
- 新一轮 `VERIFIED`：升级验证状态，不自动改变人工处置状态；
- 新一轮 `DISPROVED`：进入待确认关闭，不直接删除。

### 13.4 与 VulnOps 衔接

同步条件建议：

```text
项目开启同步
AND Finding 在活跃台账
AND verificationStatus NOT IN (AI_REJECTED, DISPROVED)
AND confidence >= 项目阈值
AND 未被人工标记误报
```

VulnOps 内容增加：

- Agent 模块；
- 规则 Key 和版本；
- 静态置信度；
- AI 复核状态；
- 验证状态；
- 关键证据摘要；
- 验证环境；
- 能力缺口；
- 修复建议。

### 13.5 与质量门禁衔接

建议分三档：

| 门禁策略 | 条件 |
| --- | --- |
| 宽松 | 仅阻断 `VERIFIED` 的严重或高危新增问题 |
| 标准 | 阻断高置信 E3/E4 的严重或高危新增问题 |
| 严格 | 阻断所有高置信严重/高危，并要求 AI 或人工复核 |

默认先采用宽松模式，避免早期规则质量不稳定影响交付。

## 14. 数据库详细设计

### 14.1 当前表保持不变

- `security_agent_runs`
- `security_agent_findings`
- `security_agent_model_configs`
- `project_configs` 中的 Security Agent 配置
- `project_findings` 现有台账

### 14.2 建议新增 `security_agent_verification_jobs`

```sql
CREATE TABLE security_agent_verification_jobs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    run_id BIGINT NOT NULL,
    agent_finding_id BIGINT NOT NULL,
    project_id BIGINT NOT NULL,
    audit_task_id BIGINT NOT NULL,
    fingerprint VARCHAR(512) NOT NULL,
    template_key VARCHAR(128) NOT NULL,
    template_version VARCHAR(32) NOT NULL,
    risk_level VARCHAR(16) NOT NULL,
    status VARCHAR(32) NOT NULL,
    plan_json MEDIUMTEXT,
    result_json MEDIUMTEXT,
    worker_id VARCHAR(128),
    retry_count INT NOT NULL DEFAULT 0,
    error_code VARCHAR(64),
    error_message TEXT,
    started_at DATETIME,
    completed_at DATETIME,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    INDEX idx_agent_verify_run (run_id),
    INDEX idx_agent_verify_finding (agent_finding_id),
    INDEX idx_agent_verify_project_status (project_id, status)
);
```

### 14.3 建议新增 `security_agent_evidence_items`

将大型证据从 Finding 主表拆出：

```sql
CREATE TABLE security_agent_evidence_items (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    run_id BIGINT NOT NULL,
    agent_finding_id BIGINT,
    evidence_type VARCHAR(64) NOT NULL,
    schema_version VARCHAR(16) NOT NULL,
    content_json MEDIUMTEXT NOT NULL,
    content_sha256 CHAR(64) NOT NULL,
    redacted BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME NOT NULL,
    INDEX idx_agent_evidence_run (run_id),
    INDEX idx_agent_evidence_finding (agent_finding_id)
);
```

`security_agent_findings.evidence_json` 在兼容期保存摘要和证据引用。

### 14.4 建议新增 `security_agent_feedback`

```sql
CREATE TABLE security_agent_feedback (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    project_id BIGINT NOT NULL,
    finding_id BIGINT,
    agent_finding_id BIGINT,
    fingerprint VARCHAR(512) NOT NULL,
    feedback_type VARCHAR(32) NOT NULL,
    reason_code VARCHAR(64),
    comment TEXT,
    operator_id BIGINT,
    rule_key VARCHAR(128) NOT NULL,
    rule_version VARCHAR(32),
    model_provider VARCHAR(32),
    model_name VARCHAR(128),
    model_config_hash CHAR(64),
    created_at DATETIME NOT NULL,
    INDEX idx_agent_feedback_rule (rule_key, created_at),
    INDEX idx_agent_feedback_fingerprint (fingerprint)
);
```

`feedback_type`：

- `TRUE_POSITIVE`
- `FALSE_POSITIVE`
- `FALSE_NEGATIVE`
- `ACCEPTED_RISK`
- `DUPLICATE`
- `NEEDS_MORE_EVIDENCE`

### 14.5 数据保留

建议默认：

- Run 和 Finding 元数据：长期保留；
- 完整证据：180 天；
- Worker 原始日志：30 天；
- 脱敏验证响应：90 天；
- 模型请求和响应：默认不保存全文，只保存摘要、哈希和计量；
- 已删除项目：按现有项目清理服务级联清理。

## 15. API 详细设计

### 15.1 验证任务 API

```text
POST /api/projects/{projectId}/security-agent/findings/{findingId}/verify
GET  /api/projects/{projectId}/security-agent/verifications
GET  /api/projects/{projectId}/security-agent/verifications/{jobId}
POST /api/projects/{projectId}/security-agent/verifications/{jobId}/cancel
POST /api/projects/{projectId}/security-agent/verifications/{jobId}/retry
GET  /api/projects/{projectId}/security-agent/verifications/{jobId}/evidence
```

触发请求：

```json
{
  "maxLevel": "V1",
  "templateKey": null,
  "environmentId": null,
  "reason": "人工确认 Token 验签绕过"
}
```

服务端必须再次应用系统和项目策略，客户端参数不能提升权限。

### 15.2 反馈 API

```text
POST /api/projects/{projectId}/findings/{findingId}/security-agent-feedback
GET  /api/system/security-agent/quality/summary
GET  /api/system/security-agent/quality/rules
GET  /api/system/security-agent/quality/models
```

### 15.3 Worker 内部 API

```text
POST /internal/verifications
GET  /internal/verifications/{jobId}
POST /internal/verifications/{jobId}/cancel
GET  /internal/status
```

内部 API 使用独立 Token，不与 Reviewer Token 共用。生产环境建议：

- mTLS；
- 短期服务令牌；
- 请求时间戳和重放保护；
- Worker ID 白名单；
- 请求体大小限制。

## 16. RBAC 与操作审计

建议新增权限：

| 权限 | 用途 |
| --- | --- |
| `project:security-agent:view` | 查看 Agent Run 和证据 |
| `project:security-agent:run` | 手工运行静态或 AI 模式 |
| `project:security-agent:verify` | 运行 V0/V1 验证 |
| `project:security-agent:verify-network` | 运行 V2 网络验证 |
| `project:security-agent:feedback` | 标记误报、真阳性和证据不足 |
| `system:security-agent-model:manage` | 管理 Reviewer 模型 |
| `system:security-agent-policy:manage` | 管理全局验证硬限制 |

审计日志至少记录：

- 谁触发；
- 对哪个项目、任务和 Finding；
- 使用哪种模式和模板；
- 是否联网；
- 目标环境；
- 策略判定；
- 是否取消或重试；
- 结果状态；
- 配置变更前后摘要；
- 模型 Provider、模型名和配置哈希。

## 17. 前端设计

### 17.1 项目配置页

新增“验证策略”区：

- 最高验证等级；
- 自动验证开关；
- 自动验证置信度；
- 网络验证开关；
- Host 白名单；
- 单任务动作数和超时；
- 明确展示系统硬限制。

当选择 `VERIFY` 但系统未部署 Verify Worker 时，页面应显示 `DEGRADED`，
并提示静态分析仍可执行。

### 17.2 审计任务页

展示：

- Agent Run 状态；
- 当前阶段：静态、AI 复核、验证、持久化；
- 模块完成数；
- 候选数；
- 验证中 / 已确认 / 无法确认数量；
- 能力缺口；
- 强制重跑入口。

### 17.3 Finding 证据抽屉

按以下顺序展示：

1. 风险结论；
2. 验证状态；
3. 攻击前置条件；
4. 文件和符号位置；
5. 配置来源链或调用路径；
6. AI 复核摘要；
7. 验证计划和断言结果；
8. 能力缺口；
9. 修复建议；
10. 人工反馈入口。

证据默认脱敏，界面不提供显示原始密钥或 Token 的功能。

### 17.4 质量面板

指标：

- 按模块、规则、严重度的命中量；
- AI 接受率、驳回率和无法判断率；
- 验证确认率、排除率和失败率；
- 人工真阳性、误报和漏报；
- Precision、Recall、F1；
- 平均扫描耗时；
- Reviewer P50/P95 延迟；
- Token 使用量和成本；
- 规则版本趋势；
- Top 能力缺口。

## 18. 误报与漏报闭环

### 18.1 反馈流

```text
Finding 人工处置
  -> 选择反馈类型与原因
  -> 绑定规则版本和模型配置
  -> 进入质量样本库
  -> 定期计算规则质量
  -> 生成规则调优任务
  -> 回归基准集
  -> 发布新规则版本
```

### 18.2 误报原因码

- `TEST_CODE`
- `SAMPLE_CONFIG`
- `UNREACHABLE_PATH`
- `SAFE_FRAMEWORK_DEFAULT`
- `EXTERNAL_GUARD`
- `SANITIZER_NOT_MODELED`
- `CONFIG_OVERRIDDEN`
- `TRUSTED_INTERNAL_ENDPOINT`
- `DUPLICATE`
- `OTHER`

### 18.3 漏报来源

- 用户手工新增；
- 外部扫描器导入；
- 渗透测试报告；
- 生产安全事件；
- VulnOps 回流；
- 代码评审发现。

漏报样本必须记录：

- 漏洞类型；
- 关键文件和路径；
- 为什么现有规则未命中；
- 应新增的 Source、Sink、Guard、Sanitizer 或配置模型；
- 是否适合静态、AI 或 Verify 处理。

## 19. 模型评估设计

### 19.1 评估维度

- 判断正确性；
- 驳回正确性；
- 能力缺口识别；
- 结构化输出成功率；
- 幻觉率；
- Prompt Injection 抵抗；
- 敏感信息泄漏；
- 延迟；
- Token 消耗；
- 单候选成本。

### 19.2 基准集

至少包含：

- 每条规则真阳性 20 个；
- 每条规则误报对照 20 个；
- 测试代码、样例配置、不可达路径；
- 多 Profile 覆盖；
- 框架默认安全行为；
- 跨文件 Guard；
- Token 和签名异常分支；
- 脱敏成功与失败对照；
- 中文和英文代码注释中的 Prompt Injection 文本。

### 19.3 上线门槛

- JSON Schema 成功率不低于 99%；
- 未知 Fingerprint 返回率为 0；
- 敏感信息泄漏为 0；
- 高危真阳性驳回率低于 2%；
- 相比纯静态，整体 Precision 有可量化提升；
- P95 响应时间在配置阈值内；
- 评估结果绑定模型名和配置哈希。

## 20. 可观测性与告警

### 20.1 指标

主平台：

- `security_agent_runs_total{status,mode}`
- `security_agent_candidates_total{module,rule}`
- `security_agent_findings_total{verification_status}`
- `security_agent_module_duration_seconds`
- `security_agent_queue_depth`
- `security_agent_persistence_failures_total`

Reviewer：

- `reviewer_requests_total{status,provider,model}`
- `reviewer_latency_seconds`
- `reviewer_schema_failures_total`
- `reviewer_fallback_total`
- `reviewer_tokens_total`

Verifier：

- `verification_jobs_total{status,template,level}`
- `verification_duration_seconds`
- `verification_sandbox_failures_total`
- `verification_policy_blocks_total`
- `verification_network_requests_total`
- `verification_cleanup_failures_total`

### 20.2 告警

- Reviewer 连续 5 分钟不可用；
- Sidecar 配置连续 3 次协调失败；
- Agent 队列使用率超过 80%；
- Verify Worker 无可用节点；
- 验证超时率超过 10%；
- 沙箱清理失败；
- 出现非白名单网络访问；
- 证据脱敏失败；
- 模型结构化输出失败率超过 5%；
- VulnOps 同步积压。

## 21. 失败处理与重试

| 失败点 | 处理方式 |
| --- | --- |
| 制品不存在 | Run 失败，不创建候选 |
| 单个分析模块异常 | 记录模块失败，其他模块继续 |
| Reviewer 超时 | 按 fail-open 或 fail-close 配置处理，Run 标记 `partial_success` |
| Reviewer 输出非法 | 整批降级，不部分采用无法验证的返回 |
| Verify Worker 不可用 | Finding 保持静态结果，状态 `SKIPPED_ENVIRONMENT` 或 `VERIFY_ERROR` |
| 单个验证动作超时 | 终止沙箱，保留已收集证据 |
| Finding 持久化失败 | Run 失败，允许幂等重试 |
| VulnOps 同步失败 | 不影响 Run，进入现有重试队列 |

重试要求：

- 所有任务带幂等键；
- 同一个 Verification Job 不得并行执行两次；
- Worker 心跳丢失后需等待租约过期；
- 仅瞬时错误自动重试；
- 策略拒绝和前置条件不足不自动重试。

## 22. 测试策略

### 22.1 单元测试

- 每条规则至少一个真阳性和一个反例；
- 配置覆盖顺序；
- Fingerprint 稳定性；
- 证据脱敏；
- Reviewer 响应校验；
- Verification Planner 策略限制；
- 验证结论映射；
- Worker 网络白名单和重定向拦截。

### 22.2 集成测试

- AuditTask 成功后自动派发；
- 手工触发和强制重跑；
- 三模块并行或顺序执行；
- Sidecar 可用、不可用、超时和非法输出；
- 模型配置保存、加密、同步和重启恢复；
- V1 本地验证；
- V2 测试环境只读验证；
- Finding 入台账、差异和 VulnOps；
- 项目删除清理。

### 22.3 安全测试

- API 越权；
- Sidecar Token 泄漏；
- 模型 Prompt Injection；
- 证据中的秘密泄漏；
- Worker SSRF；
- DNS Rebinding；
- 命令注入；
- Zip Slip 和恶意制品；
- 资源耗尽；
- 恶意超长输出；
- 沙箱逃逸配置检查。

### 22.4 回归样本工程

建议新增：

```text
security-agent-testbed/
  config-vulnerable/
  config-safe/
  authz-vulnerable/
  authz-safe/
  token-vulnerable/
  token-safe/
  crypto-vulnerable/
  crypto-safe/
  privacy-vulnerable/
  privacy-safe/
```

每个样本包含：

- 预期 Finding；
- 预期 Fingerprint；
- 预期证据等级；
- 预期 AI 结论；
- 预期 Verify 结论；
- 可重复执行脚本；
- 不允许命中的规则列表。

## 23. 分阶段实施计划

### 阶段 5.0：证据模型和状态标准化

状态：**已完成**

任务：

- 定义 `VerificationStatus` 枚举；**已完成**
- 定义 `EvidenceBundle` Schema；**已完成**
- Candidate 增加规则版本、证据等级和证据引用；**规则版本和证据等级已完成，证据引用随独立证据表阶段落地**
- 兼容旧 `evidence_json`；**已完成**
- 增加状态迁移和序列化测试；**后端已完成**

验收：

- 三个模块输出统一 Schema；
- 敏感值脱敏测试全部通过；
- Fingerprint 在行号变化后保持稳定；
- 前端可展示旧数据和新数据。

### 阶段 5.1：配置有效值解析

状态：**第一工作包已完成，候选定位和 Prompt 精炼已完成，部署上下文增强待开发**

任务：

- 配置来源采集；**Properties、YAML、JSON、XML、`.env`、Dockerfile 已完成**
- Profile 解析；**Spring `application-{profile}` 覆盖和 `spring.profiles.active` 已完成**
- 环境变量映射；**`.env` 和 Dockerfile `ENV/ARG` 已完成**
- Docker/Kubernetes 引用解析；**Dockerfile 已完成，docker-compose/Kubernetes/Helm 语义待开发**
- Spring `@Value` 默认值解析；**待开发**
- CONFIG 规则基于有效值重新判定；**CORS、TLS、弱密钥、不安全协议已接入有效值快照**
- AUTHZ 候选入口与危险 Sink 分离；**已完成，候选 `lineNumber` 优先定位资源访问或写操作行**
- Reviewer Prompt 输入精炼；**已完成，`2026.07.3` 仅发送候选元数据和白名单证据事实，不再发送完整 `evidenceJson`、重复描述和修复建议**

验收：

- 同一配置键多来源时可输出完整覆盖链；
- 测试 Profile 不误判为生产；
- CORS、TLS 和明文凭据规则至少完成一条 E2 证据；**本地 Profile 激活场景已完成**
- 不可确定时输出限制，不伪造最终值。

### 阶段 5.2：静态语义 Verify

状态：**V0 多模块静态语义 Verify 已完成首版；高精度控制流和动态 Harness 待继续增强**

任务：

- `VerificationPlanner`；**已完成首版内存 Planner 和 VerifyJob/VerifyResult 契约**
- V0 模板库；**已完成 AUTHZ 对象级越权、AUTHZ 简单规则、CONFIG 规则语义、TOKEN/SIGNATURE、CRYPTO/PRIVACY 首批模板**
- AUTHZ Guard 支配关系；**已完成 Controller -> Service/Repository 的直线路径近似验证**
- AUTHZ 调用图事实增强；**已完成 `AuthorizationCallGraphFactService`，可复用 Neo4j `CALLS` 路径修正 Service 类型和验证路径，图不可用时回退源码窗口**
- AUTHZ 条件块反证保护；**已完成 Guard 仅位于条件分支时不再直接判定 DISPROVED，改为 INCONCLUSIVE**
- AUTHZ fail-closed Guard 识别；**已完成条件 Guard 通过 `throw/return/break/continue` 阻断后续 Sink 时可判定 DISPROVED**
- AUTHZ 接口分派回退；**已完成 Service 声明类型为接口/抽象入口时，按 `implements/extends` 查找实现类继续验证**
- Verify Job 持久化；**已完成 `security_agent_verify_jobs` 和 `security_agent_verification_results`**
- 项目级 Verify API；**已完成查询 run 下 job、job 详情、job 结果和手工 retry**
- Token / 签名校验矩阵；**已完成 `TOKEN_SIGNATURE_VERIFICATION_BYPASS`、`TOKEN_UNSIGNED_ALGORITHM_ALLOWED`、`TOKEN_CLAIM_VALIDATION_MISSING`、`SIGNATURE_INVALID_INPUT_ACCEPTED` 静态复核首版，并接入 Java 方法级 E4 动态复现首版**
- 配置规则语义复核；**已完成弱密钥、明文凭据、CORS、TLS 校验关闭、不安全协议的非敏感语义信号复核**
- AUTHZ 简单规则复核；**已完成广泛路径放行、客户端控制身份、写接口缺 Guard、敏感接口无 Guard**
- 加密异常降级路径；**已完成弱算法、硬编码密钥、固定 IV、弱 Hash、可预测随机首批静态复核**
- 脱敏 Source-Sanitizer-Sink 路径；**已完成脱敏空实现和敏感日志首批静态复核**

验收：

- 至少 5 个规则可从 E1/E2 提升到 E3；**当前已覆盖 AUTHZ、CONFIG、TOKEN/SIGNATURE、CRYPTO/PRIVACY 的多规则 E3 静态复核**
- 每个结论包含结构化路径；**首批 V0 模板已完成**
- 静态 Verify 不启动目标应用；**已满足**
- 单规则有真阳性和反例回归测试；**AUTHZ、CONFIG、TOKEN、CRYPTO/PRIVACY 核心路径已覆盖 focused 回归**

### 阶段 5.3：Verify Worker 与 V1

状态：**首版可用，V1 Harness 基础层已完成，首批真实动态执行 Harness 已落地**

任务：

- 新建 `security-agent-verifier`；**已完成**
- Worker 鉴权和状态；**已完成 `X-Worker-Token`、`/status`、同步 `/verify` 和异步 `/runs` 生命周期**
- 沙箱接口；**已完成制品只读卷、允许根目录白名单、制品 SHA-256 校验、源码读取总量限制、任务临时目录内部化与清理**
- 本地 Harness；**已完成 `HarnessExecutionService`、模板级超时、取消、`harness-result.json` 快照、静态属性 Harness、无 Shell 进程 Harness、可执行文件白名单、环境变量清空和输出截断**
- JWT、签名、Mask、Crypto 首批 V1 模板；**已完成静态 V1 复核、`JWT_ALGORITHM_MUTATION` 静态属性 Harness、`MASKING_PROPERTY_TEST` 静态属性 Harness，并已为可独立编译的 Java Token 解码、Mask 方法和固定 IV 加密方法接入 JVM 动态复现；JWT 首批覆盖 Auth0 JWT 与 JJWT parseClaimsJwt 路径**
- Token 过期时间与签名重放窗口；**已完成 `TOKEN_EXPIRED_ACCEPTED_REPRODUCED`（声明存在性检查但无过期时间校验时的翻转复现：`JWT_EXPIRED_CLAIM_DYNAMIC`）、`TOKEN_NOT_BEFORE_ACCEPTED_REPRODUCED`（exp 校验存在但 nbf 未校验：合法 exp + 未来 nbf 变异）与 `SIGNATURE_REPLAY_WINDOW_MISSING_REPRODUCED`（带时间戳参数验签方法接受过期时间戳签名：`SIGNATURE_REPLAY_WINDOW_DYNAMIC`）E4 动态 Harness；exp/nbf 守门按维度拆分，重放窗口边界与 nonce 一次性变体待继续**
- JWT 库适配；**Auth0 java-jwt、JJWT、nimbus-jose-jwt（SignedJWT/PlainJWT/JWSObject）三类 stub 已支持动态 Harness，claim stub 支持数字 exp/nbf；analyzer `JWT_DECODE` 信号已覆盖 nimbus parse 且同窗口出现显式 verify/JWSVerifier 时排除候选**
- 结果回传和证据存储；**已完成主平台同步/异步 worker client、超时轮询配置、远端不支持时本地静态回落**

验收：

- 默认无网络；**当前 Worker 模板不访问网络**
- 超时后进程可强制结束；**已完成主平台等待超时、Worker 取消入口、Harness 任务级超时取消和进程 Harness `destroyForcibly`**
- 临时目录可清理；**已完成同步和异步任务目录清理**
- Token 和密钥不出现在日志；**已完成窗口字符串脱敏、配置值只传摘要/语义信号、状态不暴露 workspace 路径，进程 Harness 命令快照会脱敏 Worker 临时目录路径**
- 至少 4 类模板可产生 E4 证据。**当前 `TOKEN_SIGNATURE_VERIFICATION_BYPASS`、`TOKEN_UNSIGNED_ALGORITHM_ALLOWED`、`TOKEN_CLAIM_VALIDATION_MISSING`、`SIGNATURE_INVALID_INPUT_ACCEPTED`、`PRIVACY_MASKING_NOOP`、`CRYPTO_STATIC_IV` 在可独立编译 Java 方法上可产生 E4；更多 JWT 库适配、时间戳/重放窗口和更多语言模板待继续接入**

### 阶段 5.4：V2 测试环境验证

状态：**后续规划**

任务：

- 环境登记；
- Host 白名单；
- 双身份和测试资源管理；
- 只读 AUTHZ / Privacy 探针；
- SSRF 和 DNS Rebinding 防护；
- 人工审批和审计日志。

验收：

- 非白名单网络请求全部拒绝；
- 仅允许模板声明的方法和路径；
- 跨主体读验证可区分资源不存在与授权拒绝；
- 凭据使用后失效。

### 阶段 5.5：反馈与质量面板

状态：**设计完成待开发**

任务：

- 反馈表和 API；
- Finding 反馈入口；
- 规则质量统计；
- 模型效果统计；
- 质量门禁；
- 基准集自动回归。

验收：

- 可按规则版本查看 Precision；
- 可比较 STATIC_ONLY 与 STATIC_AI；
- 可追踪误报原因；
- 模型升级前可执行固定基准集。

## 24. 已完成与未完成总表

### 24.1 已完成

| 能力 | 完成情况 | 代码或入口 |
| --- | --- | --- |
| Agent 主流程 | 已完成 | `SecurityAgentRunService` |
| 三个静态模块 | 已完成 | `ConfigurationRiskAnalyzer`、`AuthorizationRiskAnalyzer`、`CryptoPrivacyRiskAnalyzer` |
| 自动和手工触发 | 已完成 | AuditTask 衔接和 Security Agent Controller |
| Run / Finding 持久化 | 已完成 | `security_agent_runs`、`security_agent_findings` |
| 项目台账映射 | 已完成 | `SecurityAgentFindingPersistenceService` |
| 差异分析 | 已完成 | 复用 Finding 差异链路 |
| VulnOps 同步 | 已完成 | Agent Finding 映射已接入 |
| 项目配置 | 已完成 | 模块、模式、阈值、自动运行和同步开关 |
| Reviewer Sidecar | 已完成 | JDK 17 + Spring AI Alibaba + DashScope |
| 主平台模型配置 | 已完成 | 独立设置页和管理 API |
| API Key 加密 | 已完成 | AES-GCM |
| Sidecar 配置协调 | 已完成 | 定时比对和恢复 |
| 本地联调 | 已完成 | `STATIC_AI` 启发式降级链路 |
| 阶段 5.0 后端证据契约 | 已完成 | `SecurityAgentVerificationStatus`、`SecurityAgentEvidenceLevel`、`SecurityAgentEvidenceBundle`、`security-agent-evidence-schema-v1.json` |
| 三模块版本化证据输出 | 已完成 | 统一通过 `SecurityAgentCandidateSupport` 输出 `schemaVersion`、`ruleVersion`、`evidenceLevel` |
| 前端新旧证据兼容 | 已完成 | `ProjectFindingsBoard` 结构化展示 V1 证据，旧证据自动回退原始 JSON |
| 阶段 5.1 可信基础第一工作包 | 已完成 | `EffectiveConfigResolver`、全候选决策留痕、Run 分析快照、项目级授权、前端复核状态展示 |
| AUTHZ 候选精准定位 | 已完成 | `AuthorizationRiskAnalyzer` 输出 `entryLine`、`sinkLine`、`detectedSink`、`resourceParameter/identityParameter`，候选行优先指向危险调用 |
| Reviewer Prompt 压缩契约 | 已完成 | `SecurityReviewPromptBuilder` `2026.07.3`，仅发送白名单 `evidenceFacts`，避免完整 `evidenceJson` 和重复叙述占用 Token |
| 阶段 5.2 多模块 V0 静态验证 | 已完成首批模板 | `SecurityAgentVerificationPlanner`、`SecurityAgentVerifyJob`、`SecurityAgentVerifyResult`、`AuthorizationObjectScopeStaticVerifier`、`AuthorizationSimpleStaticVerifier`、`ConfigurationStaticVerifier`、`TokenSignatureStaticVerifier`、`CryptoPrivacyStaticVerifier`，支持 `VERIFIED/DISPROVED/INCONCLUSIVE` |
| AUTHZ 依赖来源权限绕过检测 | 已完成首版 | `AuthorizationDependencyBypassAnalyzer`、`AuthorizationDependencyBypassStaticVerifier`，复用依赖提取与组件漏洞库识别鉴权组件中的认证/授权/签名/Token 绕过情报；已支持生产 scope 过滤、多语言源码使用点定位、严重度/CVSS 主漏洞排序和结构化 Verify |
| AUTHZ 多语言 Web 路由入口检测 | 已完成首版 | `PolyglotAuthorizationSurfaceAnalyzer`，覆盖 Node/Express、Python FastAPI/Flask、Go Gin/Echo、ASP.NET Core、Ruby、PHP 的敏感/写接口明显缺 Guard 场景，并复用 `AuthorizationSimpleStaticVerifier` 轻量 Verify |
| CONFIG 规则语义 Verify | 已完成首版 | `ConfigurationRiskAnalyzer` 输出 `effectiveValueSignal`，`ConfigurationStaticVerifier` 按 ruleKey 复核弱密钥、明文凭据、CORS、TLS 和不安全协议 |
| VerifyJob 持久化和 API | 已完成首版 | `security_agent_verify_jobs`、`security_agent_verification_results`、`SecurityAgentVerificationLedgerService`、项目级 VerifyJob 查询/结果/重试 API |
| AUTHZ V0 调用图事实增强 | 已完成首版 | `AuthorizationCallGraphFactService` 复用 `SastCallChainQueryService` 的 Neo4j `CALLS` 路径，辅助定位真实 Service/Sink |
| AUTHZ 条件块 Guard 反证保护 | 已完成首版 | Guard 仅在 `if/try/loop` 等条件块内时不再直接反证候选，避免把分支内权限校验误判为全路径支配 |
| AUTHZ fail-closed Guard 识别 | 已完成首版 | `if (!canAccess(resource)) { throw/return; } sink(resource)` 可被识别为阻断式授权 Guard |
| AUTHZ 接口分派回退 | 已完成首版 | Service 注入接口但实现类在制品源码中可见时，可沿 `implements/extends` 找到实现方法继续验证 |
| AUTHZ 简单规则 Verify | 已完成首版 | `AuthorizationSimpleStaticVerifier` 覆盖广泛路径放行、客户端控制身份、写接口缺 Guard、敏感接口无 Guard |
| Verify Worker 骨架 | 已完成首版 | `security-agent-verifier`、Worker 鉴权、同步/异步验证 API、只读模板执行器 |
| Verify Worker 主平台接入 | 已完成首版 | `SecurityAgentVerifyWorkerClient`、`security-agent.verifier.*` 配置、同步/异步调用、远端不支持时本地回落 |
| Verify Worker 运行边界 | 已完成首版 | 制品只读挂载、允许根目录白名单、制品 SHA-256 校验、源码读取总量限制、任务临时目录内部化和清理 |

### 24.2 设计完成待开发

| 能力 | 优先级 | 依赖 | 状态 |
| --- | --- | --- | --- |
| 配置有效值解析部署上下文增强 | P0 | `EffectiveConfigResolver` | 待开发 |
| AUTHZ Guard 支配增强 | P0 | 当前已接入调用图事实、fail-closed 识别、条件分支和多跳 Service 链路的首版证明 | 已完成首版 |
| AUTHZ 多跳 Service 链路 | P0 | 使用 Neo4j 路径事实逐跳解析 Service 调用 | 已完成首版 |
| TOKEN/SIGNATURE V0 Query | P0 | 验签、声明校验和失败分支模型 | 已完成首批 |
| PRIVACY/CRYPTO V0 Query | P1 | Source -> Transform -> Sink 和异常降级路径 | 已完成首批 |
| Verify Worker | P1 | Worker 鉴权、沙箱运行环境 | 已完成骨架、只读模板、异步任务、资源边界、静态属性 Harness 和无 Shell 进程 Harness |
| JWT / 签名 V1 模板 | P1 | Verify Worker | 已完成 `TOKEN_SIGNATURE_VERIFICATION_BYPASS`、`TOKEN_UNSIGNED_ALGORITHM_ALLOWED`、`TOKEN_CLAIM_VALIDATION_MISSING`、`SIGNATURE_INVALID_INPUT_ACCEPTED` Java 方法级 E4 动态复现首版；JWT 首批适配 Auth0 JWT 与 JJWT |
| Crypto / Mask V1 模板 | P1 | Verify Worker | 已完成 Masking 静态属性 Harness，并对可独立编译 Java Mask 方法和固定 IV 加密方法完成 E4 动态复现首版 |
| E4 复现证据 | P1 | 动态 Harness、进程级超时/强杀、测试样本库 | 已完成 JWT 解码信任路径、JJWT `parseClaimsJwt`、none 算法策略、Claim 校验缺失、无效签名被接受、Masking 空实现、固定 IV 重复密文、**过期 exp Token 被信任（`TOKEN_EXPIRED_ACCEPTED_REPRODUCED`）、未来 nbf Token 被信任（`TOKEN_NOT_BEFORE_ACCEPTED_REPRODUCED`）、签名时间戳重放窗口缺失（`SIGNATURE_REPLAY_WINDOW_MISSING_REPRODUCED`）**、**nimbus-jose-jwt `SignedJWT.parse` 信任路径**首版；重放窗口边界/nonce 一次性（需服务端状态，归入阶段 5.4）和更多语言模板待开发 |
| 误报 / 漏报反馈 | P1 | Finding 详情页 | 待开发 |
| 质量评估面板 | P1 | 反馈和指标数据 | 待开发 |

### 24.3 后续规划

| 能力 | 原因 |
| --- | --- |
| V2 测试环境网络验证 | 需要环境、身份和网络安全治理 |
| V3 有限写验证 | 风险较高，需要审批和资源清理 |
| 多模型 Provider | 当前 DashScope 已满足首版 |
| 规则在线编排 | 先保证规则版本化和回归质量 |
| 自动修复 | 当前目标是审计和确认，不允许 Agent 自主改生产代码 |

## 25. 下一步开发顺序

下一步不应直接开始网络 PoC，也不应继续堆叠关键词规则，而应按以下顺序实施：

1. **AUTHZ Guard 支配增强**：补充分支、异常、接口分派和框架隐式调用判断；
2. **AUTHZ 多跳 Service 链路**：使用 Neo4j 路径事实逐跳解析 Service 调用，不停在首个 callee；
3. **Token/签名 Verify 矩阵**：验证 `parse/decode` 后是否存在签名校验、声明校验、失败分支阻断；
4. **Crypto/Mask 数据流验证**：追踪弱算法、固定 IV、敏感源、脱敏器和输出 Sink；
5. **Verify Worker V1**：把可本地执行的 JWT、签名、Mask、Crypto 模板隔离到独立 Worker；
6. **配置有效值部署上下文增强**：补 Kubernetes/Helm、JVM `-D`、命令行参数和配置中心导出；
7. **V2 测试环境验证**：最后接入双身份 AUTHZ 和 Privacy 的受控网络探针；
8. **反馈和质量评估闭环**：用基准集、人工反馈和模型推翻率控制规则上线质量。

当前最适合立即开始的开发任务是：

```text
阶段 5.3 下一工作包（继续收口）
  -> 过期 exp / 未来 nbf / 签名重放窗口 / nimbus 首批适配已于 2026-09-19 落地
     （nonce 一次性需服务端状态，归入阶段 5.4 V2 测试环境验证）
  -> 扩展 Crypto/Mask 多语言与依赖隔离样本
  -> 补充 Worker / 主平台联调、运行时健康检查和基准样本库
```

完成这一层后，Security Agent 才能从“结构化静态确认”进入“受控动态复现”。这也是让 Agent
真正完整落地设计目标的关键阶段。

## 26. 阶段 5.0 完成记录

| 任务 | 预估 | 产出 |
| --- | --- | --- |
| 定义状态和证据 Java 模型 | 已完成 | `VerificationStatus`、`EvidenceLevel`、`EvidenceBundle` |
| 证据 JSON Schema 与版本 | 已完成 | `security-agent-evidence-schema-v1.json` |
| Candidate 兼容扩展 | 已完成 | 新字段、默认值和序列化 |
| 三个 Analyzer 证据适配 | 已完成 | 统一证据结构 |
| 持久化和旧数据兼容 | 已完成 | Evidence 摘要、Run 统计和旧数据兼容 |
| 前端证据展示兼容 | 已完成 | 新旧证据解析 |
| 单元与回归测试 | 已完成 | Schema、脱敏、Fingerprint 和规则测试 |

阶段 5.0 完成定义：

- 后端和前端构建通过；
- 三模块所有新 Finding 均包含 `schemaVersion`、`ruleVersion` 和 `evidenceLevel`；
- 旧 Finding 仍可查询和展示；
- API Key、密码、Token、密钥和个人敏感字段不会出现在测试快照；
- Reviewer 继续兼容现有输入；
- 文档中的状态、字段和实际 API 保持一致。

---

## V2.3 变更记录（2026-09-26）：复核收编进程内，Reviewer Sidecar 退役

### 背景与决策

平台此前存在两个调 LLM 的执行体：技能引擎（PI agent，直连 Provider）与 Security Agent Reviewer Sidecar（JDK 17 / Spring AI Alibaba，:18082）。双轨维护成本高，且 Sidecar 的 DashScope-only 约束（Spring AI Alibaba 实现）束缚模型选型。决策：**PI agent 成为唯一 AI agent**，复核功能迁移至主平台进程内，Sidecar 整体退役。

### 实现要点

- 新增 `backend/.../agent/InProcessSecurityAgentReviewer.java`：`SecurityAgentReviewer` 接口的 STATIC_AI 唯一实现。模型四元组经 `AiModelRouter.resolve(AiPurpose.SECURITY_AGENT)` 解析，LLM 调用复用技能引擎三协议客户端（`SkillEngineInvoker.clientFor` → OpenAI 兼容 / DashScope / Anthropic）。复核编排（confidence 降序 + fingerprint 排序、maxCandidates 截断、启发式回落）、提示词（PROMPT_VERSION 2026.07.3 保持）与响应强校验（每候选恰一个 decision、未知/缺失 fingerprint 拒绝）逐条移植自 Sidecar，fail-open 不变量不变。
- 删除 `HttpSecurityAgentReviewer`、`SecurityAgentReviewerConfigClient`、`SecurityAgentModelConfigReconciler`（60s 对账推送）、`SecurityAgentReviewerRuntimeConfig` 与 `POST /settings/sync` 端点。
- 评审六参数（modelEnabled/failOpen/maxCandidates/minConfidence/includeEvidence/temperature）从 Sidecar 内消费改为进程内消费（`security_agent_model_configs` 单行）；`POST /settings/test` 改为进程内直连测试；`GET /api/security-agent/reviewer/status` 探针改本地判定（UP / DEGRADED / UNAVAILABLE / DISABLED，响应形状兼容）。
- `AiPurpose.SECURITY_AGENT` 协议约束放开为三协议（DashScope-only 根因随 Sidecar 消失）；设置页与 AI 配置总览状态展示同步更新。
- `security-agent-reviewer/` 模块删除（git 历史可找回）；两份 docker compose、properties、`.env.example`、安装脚本同步清理。**security-agent-verifier（:18084，不调 LLM）不受影响。**
- 可观测性：每次复核写入 `ai_audit_logs`（事件 `SECURITY_AGENT_REVIEW`，含候选数/接受/驳回/耗时/模型），AI 日志页可筛。

### 验收要点

- STATIC_AI 复核全程无 :18082 网络调用，LLM 请求经进程内三协议客户端发出（AI 日志可见 `SECURITY_AGENT_REVIEW`）；
- SECURITY_AGENT 用途可绑定任意协议条目，测试连接真实发出；
- REJECTED 候选仍不进 `project_findings`（持久化语义不变）；
- Sidecar 未部署时设置页/项目配置页无 UNAVAILABLE 误报；
- `InProcessSecurityAgentReviewerTest`（9 例）+ `SecurityAgentModelSettingsServiceTest`（3 例）全绿；后端 JDK 8 编译、前端构建、compose config 通过。
