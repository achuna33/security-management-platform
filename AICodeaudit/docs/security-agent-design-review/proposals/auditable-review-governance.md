# 提案：可审计复核与平台授权边界

## 决策摘要

平台衔接已经覆盖任务、Finding、差异、VulnOps、模型配置和前端证据展示，这是当前方案
最成熟的部分。但我在 E04、E05、E07、E08、E09 和 E10 中看到三个会削弱可信度的边界：

- AI Reviewer 过滤后只保存接受候选，驳回原因和原始候选不再可审计；
- Run 没有固化完整的规则、模型、Prompt 和 Reviewer 配置快照；
- Agent API 主要只要求 `isAuthenticated()`，项目作用域校验关注资源归属，但没有证明
  当前主体拥有该项目的数据范围，且仍保留不带项目作用域的接口。

我们可以做一组局部修补，也可以建立不可变 Candidate/Decision Ledger，并让所有 Agent
接口通过统一的操作权限和项目授权服务。为支持真实模型评估、误报反馈和后续 `VERIFY`，
我推荐选项 2。

## Evidence

| ID | 标题 | 证据与结论 |
| --- | --- | --- |
| E04 | Agent 运行编排 | Reviewer 返回后，`accepted` 被替换并仅持久化过滤后的列表。 |
| E05 | HTTP Reviewer 客户端 | accepted/rejected fingerprint 用于过滤，但返回模型没有每条决策原因。 |
| E07 | Agent Finding 实体 | `ruleVersion`、`evidenceLevel`、review decision 等不是独立可查询字段。 |
| E08 | 全局 Agent API | 类级权限为 `isAuthenticated()`，可按任意 ID 查询或触发。 |
| E09 | 项目作用域 Agent API | 校验 run/task 属于 projectId，但未见主体与项目范围的授权服务。 |
| E10 | 模型客户端 | JSON 可反序列化即接受，未见未知 fingerprint、冲突集合和完整覆盖校验。 |

## 当前设计

[当前结构图](../diagrams/auditable-review-governance-before.mmd)反映了一个典型的“过滤器”
模型：模型输出 accepted/rejected fingerprint，主平台把候选列表裁剪后入库。这对 MVP
很简单，却丢失了训练和治理最需要的数据：

- 哪些规则经常被模型驳回；
- 同一候选在不同模型或 Prompt 下是否发生变化；
- 模型是否返回了不存在的 fingerprint；
- accepted 和 rejected 是否冲突；
- 未被发送的候选、超过 `maxCandidates` 的候选处于什么状态；
- 人工最终确认是否支持模型决策。

项目授权问题也会反过来伤害 Agent 初衷。证据中可能包含配置键、代码位置、认证流程和
密钥使用方式，敏感度高于普通任务摘要。仅要求“已登录”无法形成最小权限边界。

## 目标不变量

1. 静态分析产生的每个候选不可因 AI 决策而物理消失。
2. 每次 AI 决策绑定模型、Provider、Prompt、参数、输入摘要、输出摘要和 Schema 版本。
3. accepted、rejected、unreviewed 三类集合互斥且完整；未知 fingerprint 必须拒绝响应。
4. AI 驳回只能改变复核状态或默认展示，不能销毁原始证据。
5. 查看、触发、重试、配置和导出分别使用明确权限。
6. 所有项目数据访问同时校验操作权限与主体对项目/租户的数据范围。

## 选项 1：局部校验和权限收紧

该选项保持现有表结构，增加：

- Reviewer 响应集合的去重、冲突和未知 fingerprint 校验；
- Run Summary 保存 accepted/rejected/unreviewed 计数；
- 关闭或仅限管理员访问全局非项目作用域 API；
- 项目 API 增加 `security-agent:view/run` 权限；
- `redaction.applied` 由真实 Redactor 返回。

它的优点是交付快，能立即阻止明显的越权调用和异常模型输出。问题是 Reviewer 决策仍主要
存在 JSON Summary 中，难以做规则质量、模型版本和人工反馈的联表分析。

[选项 1 结构图](../diagrams/auditable-review-governance-local-fixes-after.mmd)

| 维度 | 影响 | 依据 | 验证计划 |
| --- | --- | --- | --- |
| 安全 | 收紧 API 并拒绝异常模型集合 | 源码推导，高置信 | 增加跨项目和冲突 fingerprint 测试。 |
| 性能 | 基本中性 | 源码推导，高置信 | 测量集合校验开销。 |
| 内存 | 基本中性 | 源码推导，高置信 | 覆盖 maxCandidates=200。 |
| 可靠性 | 模型异常将降级而不是污染结果 | 提案推导，高置信 | Fuzz Reviewer 响应。 |
| 运维 | 指标有限，仍依赖 JSON | 提案推导，高置信 | 监控响应拒绝次数。 |
| 迁移 | 小 | 源码推导，高置信 | 兼容旧前端 Evidence。 |
| 回滚 | 简单 | 提案推导，高置信 | 权限和校验 Feature Flag。 |

## 选项 2：Candidate/Decision Ledger 与统一项目授权

选项 2 将事实、决策和物化 Finding 分离：

```text
security_agent_candidates
  -> security_agent_review_decisions
  -> security_agent_verification_results
  -> project_findings materialization
```

Candidate 是规则引擎的不可变输出；Review Decision 记录 AI 或人工对 Candidate 的判断；
Verification Result 记录语义或动态验证；Project Finding 是面向运营的当前视图。这样我们
可以随时重算物化结果，不丢失历史。

[选项 2 结构图](../diagrams/auditable-review-governance-ledger-after.mmd)

### 建议数据字段

`security_agent_candidates`：

- `candidate_id`, `run_id`, `fingerprint`
- `module`, `rule_key`, `rule_version`
- `evidence_level`, `verification_status`
- `artifact_sha256`, `evidence_schema_version`
- `redaction_status`, `evidence_json`

`security_agent_review_decisions`：

- `candidate_id`, `review_attempt_id`
- `decision`: `ACCEPTED/REJECTED/UNREVIEWED/ERROR`
- `reason_code`, `reason_text`
- `provider`, `model_name`, `model_revision`
- `prompt_version`, `request_digest`, `response_digest`
- `temperature`, `max_candidates`, `include_evidence`
- `latency_ms`, `token_usage`, `created_at`

`security_agent_run_snapshots`：

- 规则包、解析器、Query Pack、Evidence Schema 版本；
- 模型和 Prompt 配置摘要；
- 项目 Agent 配置摘要；
- 制品和部署上下文摘要。

### Reviewer 响应契约

每条候选返回一个对象，而不是两个松散列表：

```json
{
  "fingerprint": "agent|...",
  "decision": "ACCEPTED",
  "reasonCode": "EVIDENCE_SUPPORTS_RISK",
  "reason": "配置字面量和危险开关形成直接证据",
  "confidence": 0.91
}
```

主平台必须验证：

- fingerprint 属于请求；
- 每个被发送候选恰好一个决策；
- decision 枚举合法；
- reason 长度和内容经过清洗；
- 响应总量不超过请求量；
- Schema 版本兼容；
- 未发送候选自动标为 `UNREVIEWED`。

### 统一授权边界

建议新增 `SecurityAgentAuthorizationService`：

```text
canViewProjectAgent(projectId, principal)
canRunProjectAgent(projectId, principal)
canVerifyProjectFinding(projectId, findingId, principal)
canManageGlobalModel(principal)
canExportAgentEvidence(projectId, principal)
```

默认权限：

| 权限 | SUPER_ADMIN | ADMIN | USER |
| --- | --- | --- | --- |
| `security-agent:view` | 是 | 是 | 按项目范围 |
| `security-agent:run` | 是 | 可授予 | 否 |
| `security-agent:verify` | 是 | 可授予 | 否 |
| `security-agent:evidence:export` | 是 | 可授予 | 否 |
| `system:security-agent-model:manage` | 是 | 可单独授予 | 否 |

全局 `/api/security-agent/**` 兼容接口应逐步标记弃用，并仅允许 SUPER_ADMIN；前端和普通 API
全部使用项目作用域接口。

| 维度 | 影响 | 依据 | 验证计划 |
| --- | --- | --- | --- |
| 安全 | 保留完整决策历史并建立最小权限项目边界 | 源码推导，高置信 | 跨项目矩阵测试和审计日志检查。 |
| 性能 | 每个候选增加一到数条决策记录 | 假设，中置信 | 对 10K 候选批量写和索引查询基准。 |
| 内存 | 请求内决策映射有界 | 假设，高置信 | maxCandidates 上限测试。 |
| 可靠性 | 可从不可变候选重建 Finding | 提案推导，高置信 | 删除物化视图后重建演练。 |
| 运维 | 指标和审计能力显著增强 | 提案推导，高置信 | 建 Reviewer 推翻率和版本分布报表。 |
| 迁移 | 需要表迁移和双写 | 提案推导，中置信 | 先双写、对账，再切读。 |
| 回滚 | 保留旧快照表一段时间可回退 | 提案推导，高置信 | 回退读路径演练。 |

## 变更台账

| Change | Before | After | Security consequence | Cost |
| --- | --- | --- | --- | --- |
| 候选保存 | 仅 accepted | 全部不可变候选 | 不丢失证据 | 增加存储 |
| 模型决策 | 列表过滤 | 逐候选决策记录 | 可审计和评估 | 新表和 Schema |
| 运行复现 | 当前配置隐式使用 | Run Snapshot | 可重放模型与规则结果 | 配置摘要管理 |
| 元数据查询 | 解析 evidence JSON | 独立列和索引 | 支持质量报表 | 数据迁移 |
| API 授权 | `isAuthenticated()` | 权限 + 项目范围 | 防止跨项目读取/触发 | 授权服务 |
| 全局 API | 普通已登录可访问 | 管理员兼容接口/逐步下线 | 缩小攻击面 | 客户端迁移 |

## 迁移和验收

推荐工作包：

1. 新增操作权限和 `SecurityAgentAuthorizationService`，先保护现有 API。
2. 新增 Candidate、Review Attempt、Review Decision、Run Snapshot 表。
3. 现有执行链双写旧 `security_agent_findings` 和新 Ledger。
4. Reviewer 改为逐候选决策 Schema，并做严格输入输出校验。
5. Project Finding 改为从 Candidate + 最新有效 Decision/Verification 物化。
6. 建立人工确认回写和模型/规则质量报表。
7. 下线普通用户可访问的全局兼容 API。

验收标准：

- 任何 Reviewer 驳回候选仍可在审计视图中查询；
- 未知、重复、冲突 fingerprint 响应被拒绝并记录能力缺口；
- 任一 Finding 可追溯到 artifact、rule、evidence、review 和 verification 版本；
- 普通用户不能枚举其他项目的 run、finding 或 evidence；
- Agent 重跑不因模型配置变化而覆盖旧决策；
- API Key、Secret 和原始敏感证据不进入 Decision reason 或日志。

## 推荐

我推荐选项 2，并把 API 授权收紧作为第一个可独立发布的 P0 工作包。若短期无法完成 Ledger
迁移，也应立即实施选项 1 的权限和 Reviewer 响应校验；这两项不需要等待语义 Worker。

