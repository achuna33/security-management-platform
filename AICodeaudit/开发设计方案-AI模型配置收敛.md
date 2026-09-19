# 开发设计方案：AI 模型配置收敛（一处注册表 + 用途绑定）

> **实施记录（2026-09-19，T1–T8 已全部开发完成）**
> - 后端：注册表/绑定实体与表（ddl-auto 自动建表）、`AiModelRouter`（5 用途×协议约束×稳定错误码）、`AiProviderRegistryService`（CRUD/测试连接/审计日志）、V2 幂等迁移器、四条适配链路（SharedModelConfigStore / ModelConfigController / LocalRagEmbeddingService / NativeAgentReadinessService）、SecurityAgent 四元组收编（Agent 参数与 sidecar 推送语义不变）、`/api/system/ai-providers*` API（ADMIN 专属）。
> - 前端：新「模型与密钥」页（tab=ai-providers，条目 CRUD+测试+用途分配）；旧 ai-model 页降级为迁移说明；Security Agent 页保留复核策略、模型区跳转；技能引擎页保留采样/灰度、模型区跳转；AI 配置总览改为绑定关系视图（列收敛/本地时间/协议友好名，走查 P1 问题随之消解）。
> - 验证：后端 424 项单测全绿（含新增 Router 解析矩阵、迁移幂等、注册表安全测试 3 类 18 项）；前端 tsc/eslint（触及文件零告警）/vite build 全过。唯一失败 `CsharpAnalysisWorkerClientTest` 为本机 dotnet 路径环境问题，与本方案无关。
> - **偏差与遗留**：① 旧 `LLM_PROVIDER_*` 中性键迁移后置 disabled（保留值支撑版本回滚，红线①；密文彻底清空待稳定期执行）；② 环境变量页对系统密文行的隐藏未做（键已 disabled，展示层过滤留下期）；③ `/api/system/ai-config/overview` 旧聚合 API 保留兼容，其 SecurityAgent 行仍读旧表（前端已不再消费该 API）；④ 端到端手工验证需重启后端进程后进行（当前 8082 为 IDE 启动的旧构建）。

## 决议信息

| 项 | 内容 |
|----|------|
| 议题 | AI 模型/密钥配置从 3 处独立配置面收敛为「模型注册表（多条目）+ 用途绑定」 |
| 审阅结论 | 战略会 ✅ 通过（卡根/诺曼/福勒/施奈尔/林纳斯/费瑟斯/沃格尔，2026-09-19）；本方案为阶段 C 细设计产物 |
| 闸门历史 | 立项 ▶️（战略会）· 终审 ✅（战略会）· 阶段 C 组装后经费瑟斯复查 ✅ |
| 决议日期 | 2026-09-19 |
| 方案基线 | `feat/audit-ux-terminology-remediation` 分支现状（SharedModelConfigStore V1 已落地） |
| 红线确认 | ① 迁移期不断供 ② 密钥 AES-GCM 加密 + ADMIN 权限 ③ 旧入口兼容期只读/转发、不双写 ④ 决策基于实测（已完成代码侦察） |

## 一、方案概述

**目标**：管理员在「一处」完成全部 AI 上游配置；密钥只录一次；改一把 key 的影响面（哪些用途受影响）可见可预期。

**范围**：backend 模块新增模型注册表与用途绑定，收编 3 处独立配置面（AI 模型配置 / Security Agent 模型 / 技能检测引擎 DEDICATED 模式）的**模型四元组**（protocol/endpoint/apiKey/modelName）；各消费方的**用途级专属参数**原地保留。前端新增「模型与密钥」设置页，旧设置页降级重定向，「AI 配置总览」改造为绑定关系视图。

**约束**：
- "一处配置"= 一个配置入口（注册表可多条目），不是全局唯一配置记录——不同用途绑定不同条目是合法形态；
- Security Agent Sidecar 当前仅支持 DASHSCOPE 协议，绑定层必须保留协议约束校验；
- `/api/ai-audit/model-config` 契约保持不变（AIAudit.tsx / AgentModelSetupModal / VulnerabilityAiAuditDrawer 三个消费方零改动）；
- 兼容期旧 env_variables 中性键读路径不拆（SkillEngine SHARED 链路零改动），迁移器幂等跑完后只读弃用。

**不做清单**：项目级模型覆盖（预留维度）、调用计量/成本分摊、对象存储/Webhook 凭证并入、Dify 插件市场方法清理（仅标记废弃）。

## 二、需求与验收标准（唐·诺曼）

### 2.1 MoSCoW 功能表

| 优先级 | 功能 | 用户价值 |
|--------|------|----------|
| Must | 模型注册表：条目 CRUD（名称/协议/Endpoint/API Key/启用状态）+ 服务端测试连接 | 密钥只录一次 |
| Must | 用途绑定：5 个用途（审计 LLM / RAG 生成 / RAG 嵌入 / Security Agent / 技能检测引擎）各自绑定到条目并选择该用途使用的模型名 | "用的时候规划密钥用途" |
| Must | 「模型与密钥」单一设置页承载上述两块 | 一处配置 |
| Must | 存量自动迁移：识别 env_variables / SecurityAgentModelConfig / SkillEngineConfig 中的既有配置转为条目+绑定 | 升级无感 |
| Should | 绑定变更影响提示（"该条目被 N 个用途引用"） | 改 key 前知道影响谁 |
| Should | 旧设置页保留入口但降级为"跳转到新页 + 用途级参数" | 不破坏老习惯 |
| Won't（本期） | 项目级覆盖、调用计量、非 AI 凭证并入 | 见战略会 Won't |

### 2.2 核心用户流程

1. 管理员进入 设置 → 模型与密钥 → 新建条目（选协议 → 填 Endpoint → 填 Key → 测试连接 → 保存）。
2. 在"用途分配"区为每个用途选择条目 + 模型名；Security Agent 用途选择非 DASHSCOPE 条目时立即提示并阻止保存。
3. 改 Key：编辑条目 → 保存 → 所有绑定该条目的用途下次解析即用新 Key；页面提示受影响用途清单。

异常路径：绑定缺失时各消费方报错必须指路到新页（沿用 §7.6 快速失败 + 稳定错误码风格，不静默降级）。

### 2.3 验收标准

- [ ] 管理员在「模型与密钥」页可完成全部 AI 上游配置，无需访问其他配置页
- [ ] 同一密钥仅存一份（多用途引用同一 entry，DB 无重复密文）
- [ ] 修改条目 Key 后，绑定它的用途下一次解析即用新 Key（回归：审计 + SKILL SHARED）
- [ ] SECURITY_AGENT 绑定非 DASHSCOPE 条目被拒绝，错误信息说明原因
- [ ] 迁移器幂等：连续执行两次结果一致；迁移后旧读路径（中性键）与注册表一致
- [ ] sidecar reconcile 在收敛后行为不变（定时对比 + 推送，现有语义保留）
- [ ] `/api/ai-audit/model-config` GET/PUT 契约与响应结构不变（前端零改动验证）
- [ ] 所有绑定缺失场景的错误信息指向新设置页
- [ ] 上次走查的 P1 问题（列拥挤/UTC 时间/Provider 裸枚举）随总览页改造消解

## 三、系统设计（马丁·福勒）

### 3.1 架构与模块

```
┌─ 前端 ────────────────────────────────────────────┐
│ 设置→模型与密钥（新页：注册表 + 用途分配两区）        │
│ 旧页 ai-model/security-agent-model/skill-engine：  │
│   降级（用途级参数保留 + 模型区跳转新页）             │
│ AI 配置总览 → 改为「绑定关系视图」                    │
└──────────────┬────────────────────────────────────┘
               │ /api/system/ai-providers, /api/system/ai-purpose-bindings
┌─ backend ────▼────────────────────────────────────┐
│ AiProviderRegistryService（新）  AiModelRouter（新） │
│  entry/binding CRUD + test        resolve(purpose) │
│  变更审计日志                     快速失败+稳定错误码 │
│ ── 适配层（接口不变，数据源切换）─────────────────── │
│ SharedModelConfigStore ──► 读注册表(AUDIT_LLM 绑定)  │
│ SecurityAgentModelSettingsService ──► 读 Router     │
│ ModelConfigController ──► 读写绑定 model_name       │
│ LocalRagEmbeddingService ──► Router(RAG_EMBEDDING)  │
│ 迁移器 AiProviderRegistryMigrationRunner（V2，幂等） │
└────────────────────────────────────────────────────┘
```

| 模块 | 职责 | 关键接口 | 依赖 | 复杂度 |
|------|------|----------|------|--------|
| AiProviderRegistryService | 条目/绑定 CRUD、测试连接、变更审计日志 | `listEntries/create/update/delete/test` | EnvVariable 旧键读取（仅迁移） | 中 |
| AiModelRouter | 用途→条目解析，协议约束校验，快速失败 | `resolve(AiPurpose)` → ResolvedModelConfig | Registry | 中 |
| SharedModelConfigStore（改） | 对外读接口不变；内部改从注册表读 | `readShared/readAuditModel`（不变） | Registry | 低 |
| SecurityAgentModelSettingsService（改） | 模型四元组改读 Router；Agent 专属参数与 sidecar 推送不动 | `reconcileIfNeeded`（不变） | Router, SidecarClient | 中 |
| ModelConfigController（改） | 契约不变；读写映射到绑定 model_name | HTTP 契约不变 | Registry | 低 |
| LocalRagEmbeddingService（改） | 弃用 `DIFY_EMBEDDING_MODEL` 直读，改 Router | `embeddingModelName()`（不变） | Router | 低 |
| AiProviderRegistryMigrationRunner | 存量三处 → 条目+绑定，幂等 + V2 状态标记 | 启动执行 | Registry, 旧三处存储 | 中 |

### 3.2 数据模型

**ai_provider_entry（模型注册表条目）**

| 字段 | 类型 | 约束 | 说明 |
|------|------|------|------|
| id | BIGINT | PK, auto | |
| entry_name | VARCHAR(100) | UNIQUE, NOT NULL | 显示名（如 "DeepSeek 生产"） |
| protocol | VARCHAR(32) | NOT NULL | OPENAI_COMPATIBLE / DASHSCOPE / ANTHROPIC（复用 LlmProtocol） |
| provider_alias | VARCHAR(128) | | 原始 provider 标识（匹配/展示用） |
| endpoint | VARCHAR(512) | NOT NULL | |
| api_key_encrypted | VARCHAR(1024) | | AES-GCM 密文（SecurityAgentSecretCipher） |
| enabled | BOOLEAN | NOT NULL, default true | 禁用条目解析即失败 |
| last_test_status / last_test_at / last_test_message | | | 测试连接结果 |
| created_at / updated_at | | | |

**ai_purpose_binding（用途绑定）**

| 字段 | 类型 | 约束 | 说明 |
|------|------|------|------|
| purpose | VARCHAR(32) | PK | AUDIT_LLM / RAG_LLM / RAG_EMBEDDING / SECURITY_AGENT / SKILL_ENGINE |
| entry_id | BIGINT | FK → ai_provider_entry, NOT NULL | |
| model_name | VARCHAR(128) | NOT NULL | 该用途实际使用的模型（"用的时候选模型"） |
| enabled | BOOLEAN | NOT NULL | |
| updated_at / updated_by | | | 变更审计 |

设计要点：**模型名在绑定上、不在条目上**——条目 = 供应商凭据+端点（账号级），模型 = 用途级选择（同一供应商下不同用途可用不同模型）。这正是"配置一次、用处分派"的落点。

用途级专属参数**不入注册表**、原地保留：SKILL_ENGINE 的 temperature/maxTokens/灰度项目留在 `skill_engine_config`；SECURITY_AGENT 的 temperature/failOpen/maxCandidates/minConfidence/includeEvidence/modelEnabled 留在 `security_agent_model_config`。

### 3.3 接口契约（新）

| 接口 | 方法 | 入参 | 出参 | 错误处理 | 鉴权 |
|------|------|------|------|----------|------|
| /api/system/ai-providers | GET | - | 条目列表（key 仅 masked 摘要，MaskingUtil） | - | ADMIN/SUPER_ADMIN |
| /api/system/ai-providers | POST | {entryName, protocol, providerAlias?, endpoint, apiKey?} | 创建条目 | 名称重复 409 | 同上 |
| /api/system/ai-providers/{id} | PUT | 同上（apiKey 可空=不变；clearApiKey 布尔） | 更新 | 被绑定时提示受影响用途（不阻止） | 同上 |
| /api/system/ai-providers/{id} | DELETE | - | - | 仍被绑定 409 + 用途清单 | 同上 |
| /api/system/ai-providers/{id}/test | POST | - | {success, message, latencyMs} | 服务端发起 | 同上 |
| /api/system/ai-purpose-bindings | GET | - | 5 用途绑定 + 条目摘要 + 引用计数 | - | 同上 |
| /api/system/ai-purpose-bindings/{purpose} | PUT | {entryId, modelName, enabled} | 更新绑定 | 协议不满足用途（如 SECURITY_AGENT 非 DASHSCOPE）422 + 说明 | 同上 |

兼容契约（响应结构不变）：
- `GET/PUT /api/system/ai-model/settings`：读改为聚合注册表；写转发为"更新 AUDIT_LLM/RAG 绑定 + 条目"（阶段二随旧页下线）。
- `GET/PUT /api/ai-audit/model-config`：`llmModelAudit` ↔ AUDIT_LLM.model_name；`llmModelRag` ↔ RAG_LLM.model_name；`embeddingModel/Provider` ↔ RAG_EMBEDDING。
- `/api/system/ai-config/overview`：entries 数据源改为注册表+绑定（总览页随 T7 改造）。

### 3.4 关键时序与边界

**解析时序（每次消费时解析，不缓存明文）**：
`resolve(purpose)` → 查绑定（缺失→稳定错误码+指路新页）→ 查条目（disabled/缺失→失败）→ 协议约束校验（SECURITY_AGENT 要求 DASHSCOPE）→ 解密 Key（失败→"凭据已失效请重新保存"，沿用 SHARED_KEY_DECRYPT_FAILED 风格）→ 返回 ResolvedModelConfig。

**sidecar 推送（保持现状语义）**：Reconciler 60s 定时 `status()` 比对 → 差异则 `update(toRuntime)`；toRuntime 的模型四元组来自 `resolve(SECURITY_AGENT)`，Agent 专属参数仍读 `security_agent_model_config`。绑定解析失败时 reconcile 跳过本轮并 log.warn（不推送半配置）。

**迁移时序**：启动 → 检查 V2 状态标记 → 未迁移则：① LLM_PROVIDER_* 中性键 → entry("共享模型-迁移") + AUDIT_LLM/RAG_LLM 绑定；② SecurityAgentModelConfig → entry("Security Agent-迁移", DASHSCOPE) + SECURITY_AGENT 绑定；③ skill_engine_config DEDICATED 且字段完整 → entry("技能引擎直连-迁移") + SKILL_ENGINE 绑定，skillModelSource 改 SHARED（直连降级为逃生门）；④ DIFY_EMBEDDING_* → RAG_EMBEDDING 绑定（无凭据则仅 model_name，entry 复用①）→ 写 V2 标记 → 幂等（已迁移则跳过）。迁移后旧 `LLM_PROVIDER_API_KEY_ENC` 值清空并 disabled（避免双份密文残留）。

**并发/失败**：注册表写入事务性；Key 解密失败不阻断其他用途；测试连接超时 10s。

### 3.5 技术决策记录（ADR）

| # | 决策 | 备选方案 | 选择理由 | 可逆性 |
|---|------|----------|----------|--------|
| ADR-1 | 模型名放绑定、条目只存凭据+端点 | 条目上存模型名 | 同一供应商多用途不同模型是现状真实需求（deepseek 审计 + qwen 评审）；条目=账号、绑定=用途选模型 | 中 |
| ADR-2 | 独立 ai_provider_entry 表为权威，弃 env_variables 承载 AI 凭据 | 继续 env_variables 中性键扩展多条目 | env_variables 是用户可见的通用配置面，密文混在其中已造成暴露面；表结构支撑 FK/约束/审计 | 低（数据迁移，迁移器保证回退路径） |
| ADR-3 | 旧入口兼容期"读聚合/写转发"，不双写 | 双写同步 | V1 的 Dify→中性键迁移付过双写一致性的税；单一权威写入口 | 高 |
| ADR-4 | SECURITY_AGENT 绑定保留 DASHSCOPE-only 校验 | 放开任意协议 | sidecar 运行时仅实现 DASHSCOPE；放开会在运行时才失败。sidecar 支持多协议后此约束放开（校验在绑定层，改一处） | 高 |
| ADR-5 | SkillEngine DEDICATED 保留为逃生门并迁移为 SHARED 默认 | 强制删除 DEDICATED | 特殊网关/隔离网络场景需要直连逃生门；skillModelSource 机制已存在，保留成本为零 | 高 |
| ADR-6 | 复用 SecurityAgentSecretCipher（AES-GCM）与 LlmProtocol | 新建加密/协议体系 | 密钥轮换与协议解析已验证，避免两套密文体系 | 高 |

## 四、安全设计（布鲁斯·施奈尔）

| 机制 | 设计 | 验收 |
|------|------|------|
| 密钥存储 | AES-GCM 密文（SecurityAgentSecretCipher），明文仅解析瞬间在内存 | [ ] DB 与日志无明文；旧 env 密文迁移后清空 |
| 访问控制 | 注册表/绑定 API 全部 `@PreAuthorize hasAnyAuthority('ROLE_SUPER_ADMIN','ROLE_ADMIN')` | [ ] 匿名/普通用户 403 用例（参照 AiConfigOverviewControllerSecurityTest 模式） |
| 回显 | API 仅返回 masked 摘要（MaskingUtil 三级掩码）；无明文查看/下载端点 | [ ] 响应体断言无明文 |
| 测试连接 | 服务端发起，前端永不全量回显 Key | [ ] 抓包/代码走查 |
| 变更审计 | entry/binding 写操作记录：操作人、对象、受影响用途清单 | [ ] 日志含 required 字段 |
| 残留清理 | 迁移后 LLM_PROVIDER_API_KEY_ENC 置空+disabled；env 页对 ai_ 系统键隐藏密文行 | [ ] 迁移后查询验证 |

## 五、实施计划（林纳斯·托瓦兹）

### 5.1 任务拆解

| # | 任务 | 模块 | 工作量(人天) | 依赖 | DoD |
|---|------|------|------|------|-----|
| T1 | ai_provider_entry / ai_purpose_binding 实体+表+Repository；V2 迁移器（幂等） | backend | 1.5 | - | 迁移单测：存量三处→条目+绑定，跑两次一致；旧密文清理 |
| T2 | AiProviderRegistryService（CRUD/test/审计日志）+ AiModelRouter（resolve+协议约束+错误码） | backend | 2.0 | T1 | 解析矩阵单测（purpose×状态×协议）；Key 不落日志 |
| T3 | 适配层：SharedModelConfigStore 读注册表；ModelConfigController 读写映射绑定；LocalRagEmbeddingService、NativeAgentReadinessService 切绑定读路径 | backend | 2.0 | T2 | 契约回归测试（model-config GET/PUT 结构不变）；SkillEngine SHARED 调用链路零改动验证；readiness 显示绑定后模型名 |
| T4 | SecurityAgent 收编：service 模型四元组改读 Router，Agent 参数+sidecar 推送不动 | backend | 1.5 | T2 | reconcile 行为回归（含解析失败跳过+warn） |
| T5 | 注册表/绑定 Controller + 安全测试（403/匿名/回显掩码） | backend | 1.0 | T2 | 安全测试全绿 |
| T6 | 前端「模型与密钱」页（注册表区+用途分配区+测试连接） | frontend | 1.5 | T5 | 新页可完成全部配置；SECURITY_AGENT 非 DASHSCOPE 前端即拦截 |
| T7 | 旧三页降级（模型区跳新页、用途参数保留）+ AI 配置总览改绑定视图 | frontend | 1.5 | T6 | 总览页回答"哪个用途用哪个条目哪个模型"；上次走查 P1 问题消解 |
| T8 | 回归（审计页/技能引擎/Agent 设置/环境变量页）+ 文档更新 + 旧 Dify 插件市场方法标记 @Deprecated | 全栈 | 1.0 | T3,T4,T7 | 回归清单全过；docs 更新 |

### 5.2 里程碑与关键路径

| 里程碑 | 内容 | 任务 | 预计 |
|--------|------|------|------|
| M1 后端权威就绪 | 注册表+路由+迁移+收编+API | T1→T2→(T3∥T4∥T5) | 第 1 周 |
| M2 前端切换 | 新页+旧页降级+总览改造 | T6→T7 | 第 2 周初 |
| M3 收尾 | 回归+文档 | T8 | 第 2 周中 |

总工作量 **12 人天**（战略会粗估 4–7 天的诚实上调：侦察后新增 embedding/readiness 适配、契约回归、总览改造与旧页降级；置信度 ±30%）。关键路径：T1→T2→T3→T6→T7→T8。

### 5.3 测试计划

| 层级 | 范围 | 通过标准 | 自动化 |
|------|------|----------|--------|
| 单元 | Router 解析矩阵（5 用途×绑定缺失/条目禁用/协议不符/解密失败）、迁移器幂等、Masking 回显 | 全分支覆盖错误码 | JUnit |
| 契约回归 | /api/ai-audit/model-config、/api/system/ai-model/settings、skill-engine/resolved 响应结构 | 与改造前快照一致 | MockMvc |
| 安全 | 注册表 API 权限矩阵、明文不回显 | 403/掩码断言 | MockMvc（SecurityTest） |
| 端到端 | 新页配置→审计调用→SKILL SHARED→sidecar reconcile | 全链路通 | 手工+现有集成测试 |

### 5.4 分支与发布

- 分支：`feat/ai-provider-registry`（自 `feat/audit-ux-terminology-remediation` 切出，先合当前分支未提交改动或基于其提交点）。
- 灰度：迁移器幂等支持回退（V2 标记不删旧数据，回滚版本后旧读路径仍可用——T3 适配层保留旧键 fallback 读取，条目缺失时降级读中性键）。
- 回滚触发：迁移后任一消费方解析失败率上升或 sidecar 不同步。

## 六、影响面复查（迈克尔·费瑟斯）

> **复查结论：✅ 影响面完整**。战略会预判的 7 处 🔴 均已落入第三/五章；复查新发现 4 项（2 🔴 2 🟡）已补入方案（见下表加 ★ 行）。

| # | 波及对象 | 类型 | 等级 | 方案覆盖 | 证据 |
|---|----------|------|------|----------|------|
| 1 | SharedModelConfigResolver / SkillEngineInvoker（SHARED 链路） | 行为 | 🔴 | T3 适配层接口不变，零改动 | SharedModelConfigResolver.java:49 |
| 2 | SecurityAgentModelSettingsService + Reconciler + sidecar 推送 | 行为 | 🔴 | T4（四元组切 Router，推送语义不动） | SecurityAgentModelSettingsService.java:98-113 |
| 3 | ModelConfigController 3 个前端消费方（AIAudit.tsx / AgentModelSetupModal / VulnerabilityAiAuditDrawer） | 契约 | 🔴 | T3 契约回归 | ModelConfigController.java:38-75 |
| 4 | AiModelSettingsService（1897 行，含双写与 Dify 遗留） | 行为 | 🔴 | T3 写转发 + T8 @Deprecated 插件市场方法 | AiModelSettingsService.java:113,261,402-447 |
| 5 | 前端 3 个设置页 + AiConfigOverviewPanel + 6 个 collector | UI/数据 | 🔴 | T7（总览改绑定视图） | settings/*.tsx, aiconfig/*Collector.java |
| 6 | ★ LocalRagEmbeddingService 直读 DIFY_EMBEDDING_MODEL | 行为 | 🔴 | T3 切 Router（复查新增） | LocalRagEmbeddingService.java:46 |
| 7 | AiConfigOverviewControllerSecurityTest 等既有测试 | 测试 | 🟡 | T5/T8 回归范围 | test/ 目录 |
| 8 | ★ 环境变量页对 LLM_PROVIDER_API_KEY_ENC 密文行的暴露 | 安全 | 🟡 | 第四章残留清理（迁移后清空+隐藏） | EnvVariableController.java |
| 9 | ★ NativeAgentReadinessService 直读 DIFY_LLM_MODEL_AUDIT/RAG 旧键（不走 Store 适配层，迁移后会读到陈旧值） | 行为 | 🔴 | T3（readiness 读路径切绑定，复查升级为 🔴） | NativeAgentReadinessService.java:29-46 |
| 10 | 文档（php-sast-phase2 等含配置说明） | 文档 | 🟢 | T8 | docs/ |

**建议修改顺序**（与任务依赖一致）：契约（purpose 枚举/绑定模型）→ 数据（表+迁移）→ 行为（Router+适配层）→ 下游（sidecar/审计链路）→ UI → 测试文档。

**回归范围**：审计任务发起→AI 复核全链路、SKILL SHARED/DEDICATED 双模式、Security Agent 定时 reconcile、环境变量页、总览页。

## 七、风险登记

| 风险 | 等级 | 应对 | 跟进 |
|------|------|------|------|
| SecurityAgent sidecar 隐性依赖未暴露（侦察基于静态阅读） | 🟡 | T4 前先跑一次 sidecar 联调基线 | M1 |
| 迁移器对脏数据（半配置/空 key）的分类遗漏 | 🟡 | 迁移单测覆盖"半配置"用例；不可迁移项落日志不阻断 | T1 |
| 前端旧页降级后老用户找不到入口 | 🟢 | 旧页保留跳转横幅一个版本周期 | T7 |
| 工作量上调（11.5d vs 战略估 4-7d） | 🟡 | M1 后按实际速率校准 M2/M3；可先只交付 M1+T6（最小可用） | 每里程碑 |

## 附录

- 决议速览：战略会 ✅（方向：一处注册表+用途绑定；Won't 见 2.1）→ 本方案细设计 8 任务 11.5 人天，两里程碑交付。
- 各方意见：见 2026-09-19 两次会议记录（走查会 + 收敛决策会）。
- 行动项：本方案 T1–T8 即行动项清单；P0 前置（purpose 枚举 + Reconciler 侦察）已在本方案定稿中完成。
