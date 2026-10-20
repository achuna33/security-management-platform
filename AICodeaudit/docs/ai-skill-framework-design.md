# AI 审计「技能流」可插拔框架设计方案

> **历史说明（2026-10）**：本文档为设计史留存。Dify 已拆除，v1.3/v1.4 描述的
> `skillMode=DIFY/SKILL` 双模式与项目灰度已收敛为单模式 `SKILL`（直连模型 Provider）；
> §1、§12/§12.4 等 DIFY 分支均为历史设计，不代表当前实现。

> 以 Dify 工作流为主干（Trunk），技能包（Skill Pack）为可插拔能力包。
> 版本：v1.4（2026-09-01）｜实施分支：`codex/incremental-scan-v2`
> v1.2：ZIP 技能包导入与 Python 脚本执行（pre_audit 钩子）。
> v1.3：独立技能检测引擎（skillMode=DIFY/SKILL 双模式，SKILL 直连 Provider 不依赖 Dify）。
> v1.4：模型配置复用落地——共享配置源（AI 模型配置页双写中性键）+ 请求级模型覆盖 + skillModelSource 来源切换，
> 详见 [skill-engine-model-config-design.md](skill-engine-model-config-design.md)。

---

## 1. 背景与现状

### 1.1 当前 Dify 集成形态

| 组件 | 现状 | 位置 |
|---|---|---|
| 主干工作流 | 每项目一个「AI代码审计应用」advanced-chat：start → 条件分支(RAG) → 知识检索 → 审计 LLM → answer | `backend/src/main/resources/AI代码审计应用.template.yml` |
| 运行时调用 | `DifyStreamClient` SSE 调 `/v1/chat-messages`，inputs 仅 `Model_LEVEL` / `llm_model` / `audit_token` | `utils/DifyStreamClient.java` |
| 生命周期 | `ProjectDifyWorkflowService.ensureReady` + `DifyWorkflowSyncService`（Console API：DSL 导入/发布/发 key） | `audit/ai/ProjectDifyWorkflowService.java` |
| DSL 变体 | 双 flavor 整体换模板：`DSL_FLAVOR_DEFAULT` / `DSL_FLAVOR_SUPPLEMENT`（补码闭环） | `service/DifyWorkflowSyncService.java` |
| 工具回调 | Dify http-request 节点回调 `POST /api/ai-audit/supplement-methods`（`audit_token` 鉴权 + `SupplementInDifyPolicy` 项目灰度） | `controller/SupplementMethodController.java` |
| 答案契约 | 16 字段严格 JSON，由 Dify 侧「组装严格JSON」节点与后端 `AiAuditAnswerParser` 双端对齐 | `audit/ai/AiAuditAnswerParser.java` |

### 1.2 现状问题

1. **能力变化无处安放**：审计规则散落在 `AuditPromptDefaults` 常量、`env_variables.Audit_prompt` 模板、Orchestrator 硬编码分支（SCA / 调用链、FULL_ONCE / SEGMENTED）。
2. **flavor 是整体替换而非可插拔**：补码闭环复制了一份 1192 行的完整模板，两份模板已出现漂移风险（见 `docs/AI审计问题待办处理.md` 的 DSL 输入不一致问题）。
3. **无法按语言/缺陷类型定制审计深度**：Java 与 PHP、SQL 注入与 SCA 组件漏洞共用同一套提示词骨架。
4. **新增能力（如修复建议增强、特定框架规则）必须改后端代码或改 DSL 模板**，无法按项目灰度。

### 1.3 可复用的既有接缝

- **Engine SPI 注册模式**：`StaticAnalysisEngine` + `StaticAnalysisEngineRegistry`（Spring 注入 + 编码去重）→ 技能注册中心直接复刻。
- **项目级灰度模式**：`SupplementInDifyPolicy`（全局开关 + 项目白名单）→ 项目级技能配置的先例。
- **短 TTL token 工具回调**：`AuditSupplementTokenService` / `AuditSupplementRuntimeStore` → L2 工具技能鉴权的基础。
- **DSL 全自动生命周期**：模板渲染 → Console 导入 → 发布 → 发 key 已全自动，L3 组装器可全程复用。

## 2. 目标与非目标

**目标**

1. Dify 工作流保持**主干地位与稳定契约**（现有节点结构、16 字段答案契约不变）。
2. 审计能力以**技能包**为单位独立声明、独立版本化、按项目/语言/缺陷类型**可插拔**。
3. 阶段一**零 Dify 变更、零存量行为变更**：技能集为空时全链路输出与现状逐字节一致。
4. 存量能力（旁路补码、RAG 分支）有明确、低风险的迁移路径。

**非目标（本版不做）**

- 不做在线技能市场（Dify marketplace 式检索/一键安装远端仓库；本版已支持 ZIP 包导入，见第 11 节）。
- 不做 LLM 自主选择技能的 Agent 化路由（确定性优先，后续可选）。
- 不改动 `SupplementInDifyPolicy` 现有行为（补码迁移在阶段二完成前并存）。

## 3. 核心概念模型

```
                    ┌────────────────────────────────────────────┐
                    │        Dify 主干工作流（Trunk，稳定）         │
                    │  start(Model_LEVEL/llm_model/audit_token/  │
                    │        skill_manifest) → 分支 → 审计 LLM    │
                    │        → 结构化输出 → answer                │
                    └───────▲──────────────▲───────────▲─────────┘
                            │ L1 注入       │ L2 回调    │ L3 组装(阶段三)
                    ┌───────┴──────┐ ┌─────┴─────┐ ┌───┴──────────┐
                    │ L1 提示词技能  │ │ L2 工具技能 │ │ L3 流程技能    │
                    │ prompt 片段   │ │ 后端 HTTP  │ │ Dify 子流程    │
                    │ 后端拼装注入   │ │ 工具端点    │ │ DSL 片段拼装   │
                    └──────────────┘ └───────────┘ └──────────────┘
                            ▲               ▲              ▲
                            └────── 技能清单 manifest（YAML，统一声明） ──────┘
```

### 3.1 主干工作流（Trunk）

Dify 中稳定的通用审计 chatflow。职责收敛为「收证据 → 调 LLM → 结构化输出」。所有能力差异由技能包注入：

- **输入变量**（阶段一起发送、阶段三在 DSL 中显式声明）：`skill_manifest`——启用技能的 JSON 清单（id/name/tier/version/tools），未启用技能时不发送（与现状一致）。
- 主干不感知具体技能，只消费统一格式的技能段与工具协议。

### 3.2 技能包（Skill Pack）与三层承载

| 层级 | 承载方式 | 生效机制 | 生效时机 | 适用 |
|---|---|---|---|---|
| **L1 PROMPT 提示词技能** | manifest 内 `promptSection` 规则片段 | 后端 `SkillPromptComposer` 以 `<audit_skill>` 段拼入首轮 prompt | 即时（下一次审计） | 语言/框架/缺陷类型专项规则 |
| **L2 TOOL 工具技能** | manifest 声明工具 + 后端 HTTP 端点 | Dify http-request 节点或模型按 `requested_methods` 类协议回调 | 即时（端点常在） | 取数型能力：补码、调用链查询、归档检索 |
| **L3 FLOW 流程技能** | manifest 引用 Dify 子流程 DSL 片段 | `SkillDslComposer` 在 `ensureReady` 时拼入主干 DSL 并发布 | 技能变更后重同步 | 流程型能力：补码再审闭环、结构化提取、RAG 检索 |

**选型依据**：审计流水线要求可复现与确定性，因此主干采用**确定性结构 + 同步期组装**，而非 Agent 节点运行时自选工具。L2 的运行时动态性由「模型按协议声明需求 → 后端/工作流确定性响应」实现（补码闭环已验证该模式）。

### 3.3 技能解析规则

```
启用技能集 = { m ∈ 注册中心 | 触发匹配(m.triggers, 输入上下文)
                        ∧ (项目配置覆盖(m) ?: m.enabledByDefault) }
输出按 (m.order, m.id) 稳定排序
```

- **触发匹配**（`SkillTriggers.matches`）：`languages`（经 `LanguageCodes` 归一化别名组匹配）、`defectTypes`（大小写不敏感，双向 contains）、`engines`（引擎编码精确匹配）；任一维度缺省 = 通配。
- **项目覆盖**：`project_skill_config` 表按 `(project_id, skill_id)` 覆盖默认开关；无记录则取 manifest 的 `enabledByDefault`。
- **失败开放**：技能解析异常时按空技能集继续，绝不阻断审计主链路。

## 4. 技能清单 Schema（manifest）

`backend/src/main/resources/skills/*.yml`，一个文件一个技能：

```yaml
id: lang-java-rules            # 必填，全局唯一，kebab-case
name: Java 审计增强规则          # 展示名
version: 1.0.0
tier: PROMPT                   # PROMPT | TOOL | FLOW（缺省 PROMPT）
description: Java 语言专项污点/注入审计规则增强
enabledByDefault: true         # 项目未覆盖时的默认开关
order: 100                     # 排序权重，小者在前
triggers:                      # 每个维度缺省即通配
  languages: [java]            # 经 LanguageCodes 别名组匹配：java源码/java字节码/all 均命中
  defectTypes: []              # 缺陷类型关键词，双向 contains
  engines: []                  # AnalysisEngineCodes 编码
promptSection: |               # L1：注入首轮 prompt 的规则段（PROMPT 必填，其余可选）
  - 附加规则一...
tools:                         # L2：工具声明（TOOL 技能填写）
  - name: fetch_methods
    description: 按方法签名取回源码
    endpoint: /api/ai-audit/skill-tools/code-supplement/fetch_methods
author: 安全团队               # 可选：作者/来源（导入包溯源展示）
scripts:                       # 技能自带 Python 脚本（详见第 11 节）
  - name: enrich               # 技能内唯一
    entry: scripts/enrich.py   # 相对技能包根目录（禁止绝对路径与 ..）
    description: 审计前确定性特征识别
    language: python           # 预留，当前仅 python
    timeoutSeconds: 30         # 缺省用 ai.skill.script-default-timeout-seconds，上限钳制 300
    hook: pre_audit            # manual（缺省）仅手动/接口运行；pre_audit 审计首轮自动执行
flowDsl: null                  # L3（阶段三）：子流程 DSL 片段引用，本版预留
```

解析与校验：`SkillManifestParser`（snakeyaml → Map → 强类型绑定）；id 缺失、tier 非法、PROMPT 技能无 promptSection 均在启动期快速失败。

## 5. 后端架构

### 5.1 新增组件（包 `audit/ai/skill/`）

```
audit/ai/skill/
├── SkillTier.java             # 层级枚举 PROMPT/TOOL/FLOW
├── SkillManifest.java         # 技能清单强类型模型
├── SkillTriggers.java         # 触发条件 + matches(language, defectType, engineCode)
├── SkillToolDecl.java         # L2 工具声明（name/description/endpoint）
├── SkillManifestParser.java   # YAML → SkillManifest（校验 + 默认值）
├── SkillResolutionInput.java  # 解析输入（projectId/language/defectType/engineCode）
├── ResolvedSkill.java         # 解析结果（manifest + 是否项目覆盖）
├── BuiltinSkillLoader.java    # classpath:skills/*.yml 加载
├── AuditSkillRegistry.java    # 注册中心 + resolve()（触发匹配 + 项目覆盖 + 排序；内置+导入合并热加载）
├── SkillPromptComposer.java   # compose() 提示词段（含脚本 hints/data 渲染）+ buildManifestJson() inputs
├── SkillScriptRunner.java     # Python 脚本执行器（python3 -I、超时强杀、输出截断、失败开放）
├── SkillScriptDecl.java       # 脚本声明（entry/timeout/hook）
├── SkillScriptOutcome.java    # 脚本执行结果（status/hints/dataJson/stderr/duration）
├── SkillPackageService.java   # ZIP 技能包导入/卸载/加载（zip-slip 防护、溯源元数据）
└── ProjectSkillConfigService.java  # 项目级配置读写
```

实体与仓储：`entity/ProjectSkillConfig`（表 `project_skill_config`）+ `ProjectSkillConfigRepository`；DDL 同步追加至 `resources/schema.sql`（`spring.sql.init.mode=always` 于 docker profile 执行；本地 dev 由 `ddl-auto=update` 建表）。

```
project_skill_config(
  id BIGINT PK AUTO_INCREMENT,
  project_id BIGINT NOT NULL,
  skill_id VARCHAR(64) NOT NULL,
  enabled BOOLEAN NOT NULL,
  params_json MEDIUMTEXT NULL,          -- 预留：技能参数化
  create_time/update_time TIMESTAMP,
  UNIQUE KEY uk_project_skill (project_id, skill_id)
)
```

### 5.2 Orchestrator 接入点（最小侵入）

`HitDefectAuditOrchestrator`（新增注入 `AuditSkillRegistry` + `SkillPromptComposer`）：

1. **解析**：`auditOne` 入口对每个缺陷解析一次 `resolveSkills(projectId, vuln)`（SCA 缺陷 defectType 固定为 `SCA`；语言取 `ProjectConfigDTO.language`），结果贯穿 SCA / FULL_ONCE / SEGMENTED 三条路径。
2. **Prompt 注入**：仅**首轮 prompt** 末尾追加技能段（FULL_ONCE 的 iteration 0、SEGMENTED 的 round 0、SCA 的一次性 prompt）；后续补码轮依赖会话历史不重复注入，避免 token 浪费与规则漂移。
3. **Inputs**：技能集非空时 `inputs["skill_manifest"] = [...]`（紧凑 JSON）；为空时不发送（未在 DSL 声明的 inputs 会被 Dify 静默忽略，阶段零 DSL 变更）。
4. **日志**：`AiAuditLogEventType.SKILL_RESOLVED` 记录命中的技能 id 列表，随 `AiAuditLogService` 落库可追溯。
5. **结构化补全轮（structured repair）不注入**技能段。

### 5.3 管理接口（`AuditSkillController`）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/ai-audit/skills` | 全部内置技能清单（含 promptSection 全文）；`?projectId=&language=&defectType=&engineCode=` 时附带 resolve 结果与项目覆盖状态 |
| GET | `/api/ai-audit/skills/{id}` | 单个技能详情 |
| GET | `/api/ai-audit/skills/preview` | 注入预览（试算）：返回将注入首轮 prompt 的技能段原文、字符数与 skill_manifest JSON；不落库、不触发审计 |
| PUT | `/api/ai-audit/skills/{id}/config` | 项目级开关：body `{projectId, enabled}`；enabled=null 还原默认 |
| PUT | `/api/ai-audit/skills/configs/batch` | 项目级批量开关：body `{projectId, skillIds, enabled}` |
| POST | `/api/ai-audit/skills/import?force=` | 导入 ZIP 技能包（multipart file），成功后注册中心热加载 |
| DELETE | `/api/ai-audit/skills/{id}/import` | 卸载导入技能包（内置技能不可卸载） |
| POST | `/api/ai-audit/skills/{id}/scripts/{name}/run` | 脚本试运行：body 任意 JSON 作为 stdin 上下文，返回 stdout 解析结果 |

走默认 JWT 认证（与 `/api/ai-audit/*` 其余接口一致）。

## 6. 运行时协议

### 6.1 Prompt 注入格式（首轮 prompt 末尾）

```
## 审计技能（可插拔能力包）
以下技能与基础审计模板同等生效，逐条遵守：
<audit_skill id="lang-java-rules" name="Java 审计增强规则" tier="PROMPT">
（promptSection 内容）
</audit_skill>
<audit_skill id="code-supplement" name="按需补码" tier="TOOL">
（promptSection 内容）
可用工具：
- fetch_methods: 按方法签名取回源码（/api/ai-audit/skill-tools/...）
</audit_skill>
（可选：若模型可在最终 JSON 附带 "skills_used": ["技能id"] 字段）
```

### 6.2 skill_manifest inputs（阶段三主干显式声明后消费）

```json
[{"id":"lang-java-rules","name":"Java 审计增强规则","tier":"PROMPT","version":"1.0.0","tools":[]}]
```

### 6.3 L2 工具回调协议（阶段二泛化，本版定义）

- 统一网关：`POST /api/ai-audit/skill-tools/{skillId}/{toolName}`，permitAll + 鉴权沿用 `audit_token`（泛化为 `SkillInvocationTokenService`）。
- 请求体：`{"skillToken": "...", "args": {...}}`；响应：`{"status": "success|failed", "data": {...}}`。
- 补码技能的工具即现 `SupplementMethodService` 的取码能力，接口语义不变。

### 6.4 答案契约扩展（向后兼容）

`AiAuditAnswerParser.ParsedAiAnswer` 新增 `skillsUsed`（宽松解析 `"skills_used"` / `"skills"` 数组中的 id 字符串），16 字段主契约不动；无该字段时为空列表。

## 7. 存量能力迁移路径

### 7.1 旁路补码 → 首个 L2 技能（阶段二）

1. `code-supplement` manifest 已在阶段一注册（`enabledByDefault: false`，过渡态：提示词段独立生效，执行仍走 `SupplementInDifyPolicy` 既有链路）。
2. 阶段二：`AuditSupplementTokenService` 泛化为 `SkillInvocationTokenService`；`SupplementMethodController` 迁至 `/api/ai-audit/skill-tools/code-supplement/fetch_methods`；`SupplementInDifyPolicy` 的项目灰度语义收编为 `project_skill_config` 中该技能的开关；删除独立 policy 类。回归基线：`SupplementMethodParityTest` 全绿。

### 7.2 RAG 分支 → L3 技能（阶段三）

1. 知识检索节点 + dataset 绑定抽为 `rag-knowledge` 技能的 DSL 片段；`REPLACE_BY_SYSTEM_DATASET_ID` 渲染逻辑移入 `SkillDslComposer`。
2. 主干模板改造为「稳定技能槽」结构：条件分支(RAG) 退化为 L3 技能槽位的一个实例；per-project DSL 由「主干模板 + 启用的 L3 技能片段」渲染（`config/dify-dsl/` 渲染产物格式不变，Console 导入/发布/发 key 链路零改动）。
3. L3 技能启停 → `ensureReady` 强制重同步（复用 `forceSupplementTemplateSync` 同款机制，泛化为 `skillFingerprint(projectId)` 对比）。

## 8. 管理界面

设置页「审计技能」面板（`frontend/src/pages/settings/AuditSkillSettings.tsx`）：

- **统计概览**：技能总数 / 生效启用数 / 当前试算命中数。
- **技能表格**：id/名称/层级 Tag（L1 蓝、L2 橙、L3 紫）/ 版本 / 触发条件 / 工具声明 / 默认开关 / 命中标记；支持层级筛选与名称/ID 搜索。
- **项目插拔**：选择项目后逐技能 Switch 开/拔、「还原默认」去除覆盖；「批量启用/停用」按当前筛选批量生效（调 batch 端点）。
- **技能详情抽屉**：manifest 元数据（版本/层级/排序/触发条件/作者/导入溯源）、L2 工具端点、
  脚本声明（entry/hook/超时，可一键「运行测试」）、规则全文（promptSection）。
- **ZIP 导入/卸载**：「导入技能(ZIP)」上传（可选覆盖同 ID）；导入技能标记「导入」Tag 并可卸载；
  顶部显示 Python 运行时状态（命令 + 执行开关）。
- **注入预览弹窗**：按试算条件展示将注入首轮 prompt 的技能段原文与 skill_manifest inputs（调 preview 端点），插拔效果可见即可验。
- 审计过程可见性：技能段随 `onPromptSent` 进入前端思维面板；L3 技能节点标题经 Dify `node_started/finished` 事件已在 `AIThinkingPanel` 自然展示。

## 9. 分阶段路线图

| 阶段 | 范围 | 验收标准 |
|---|---|---|
| **一（本次）** | 技能模型/注册/解析/composer + L1 端到端 + 4 个内置技能 + 项目配置 + 管理 API + 前端面板 + 答案 `skills` 段 | ① 技能为空时 prompt 与 inputs 与主干合并前逐字节一致（单测断言）；② Java/PHP/SCA 项目命中对应技能且 `<audit_skill>` 段出现于首轮 prompt；③ 项目开关覆盖生效；④ `AiAuditLogRecord.SKILL_RESOLVED` 落库 |
| **二** | L2 泛化：token 网关 + skill-tools 统一入口 + 补码迁移 + policy 退役 | 补码 ParityTest 全绿；Dify 侧仅改 http-request 节点 URL |
| **三** | L3 组装：SkillDslComposer + 主干技能槽化 + RAG 迁移 | per-project DSL 渲染产物结构稳定；技能启停触发重同步；Console 导入/发布链路零改动 |

## 10. 风险与对策

| 风险 | 对策 |
|---|---|
| 技能段污染既有 prompt 语义 | 仅首轮注入、固定 XML 风格包裹、空技能零输出；语言规则技能先以「增强」措辞而非改写三条件裁决 |
| prompt 超长（技能叠加） | manifest 静态审计 promptSection 长度；composer 预算上限（超限截断并告警日志）；技能数量按 order 收敛 |
| 注册中心启动失败阻断审计 | 解析失败快速失败（启动期暴露配置错误），但运行期 resolve 异常按空集放行 |
| `project_skill_config` 与 `env_variables` 双源配置混淆 | 技能配置只进新表；文档明示 `Audit_prompt` 仍管基础模板 |
| **导入包脚本 = 服务端任意代码执行** | 仅管理员可导入（JWT）；仅导入可信来源 ZIP；`python3 -I` 隔离模式；超时/输出钳制；全局执行开关可一键关闭；导入溯源（sha256）落盘可审计；生产建议最小权限账户运行 |
| pre_audit 钩子拖慢审计 | 每技能仅一个钩子、超时上限 300s（默认 60s）、上下文字段截断、失败开放不重试；高耗时脚本应声明 manual 钩子仅手动使用 |
| L2/L3 泛化破坏补码现网灰度 | 阶段二前 policy 与技能配置并存互不干扰；迁移以 ParityTest 为门禁 |

## 11. 技能包 ZIP 导入与 Python 脚本执行（v1.2）

### 11.1 ZIP 包格式

```
skill.zip
├── skill.yml            # 必需；位于压缩包根或唯一一级子目录
└── scripts/             # 可选；Python 脚本（可带辅助文件）
    └── enrich.py
```

- 导入：`POST /api/ai-audit/skills/import`（multipart，`force=true` 覆盖同 id 导入包）；安装到
  `config/skills/<skillId>/`（可用 `ai.skill.package-dir` 重定向），并写入 `skill-import-meta.json`
  溯源（zip sha256 / 文件数 / 原始文件名 / 导入时间）。
- 卸载：`DELETE /api/ai-audit/skills/{id}/import`；内置技能不可卸载。
- 防护：zip-slip 条目校验（canonical 路径必须落在安装目录内）、包 ≤20MB、条目 ≤300、单文件 ≤8MB、
  清单强校验、脚本 entry 存在性与穿越校验、id 与内置/已导入冲突检查；导入/卸载后注册中心热加载（无需重启）。
- 示例包：`docs/skill-package-example/`（`cd skill-package-example && zip -r ../sqli-deep-rules.zip .`）。

### 11.2 Python 执行模型（SkillScriptRunner）

**契约**：`python3 -I <entry>`（`-I` 隔离模式：忽略 PYTHON* 环境变量与用户 site），工作目录为技能包根。
stdin 传入 JSON 上下文，stdout 必须输出 JSON：

```json
{"status": "success", "hints": ["确定性提示行", ...], "data": {"任意": "JSON"}}
```

失败：`{"status": "failed", "message": "原因"}`；调试信息写 stderr（会被截断捕获用于排障）。

**稳定性与安全**：超时强杀（清单 `timeoutSeconds`，缺省 60s，钳制 ≤300s）；stdout ≤256KB、stderr ≤16KB、
data ≤4KB 截断；全局开关 `ai.skill.script-execution-enabled`（关闭后钩子与试运行直接返回失败原因）；
Python 命令可配置 `ai.skill.python-command`。

**信任边界**：技能包脚本等同服务端代码——导入接口仅管理员可访问（JWT），只应导入可信来源的 ZIP；
生产部署建议配合最小权限运行账户与技能包白名单分发流程。

### 11.3 pre_audit 钩子（脚本 × 审计链路的结合点）

脚本声明 `hook: pre_audit` 且技能命中时，`HitDefectAuditOrchestrator` 在**首轮 prompt 组装前**执行
（每技能取第一个钩子；FULL_ONCE / SEGMENTED 首轮与 SCA 单发三条路径一致）：

```
stdin 上下文（字段按需裁剪，单字段 ≤ ai.skill.script-context-max-chars，缺省 8000）：
{skillId, script, hook, projectId, defectId, defectType, language, slink, stack, codeBlocks}
```

执行成功 → `hints` 逐行、`data` 紧凑 JSON 渲染进该技能的 `<audit_skill>` 段（标注「脚本分析结果（确定性）」），
随首轮 prompt 注入 Dify 主干；执行失败/超时 → **跳过增强继续审计**（失败开放），仅记录告警日志。
脚本亦可随时经 `POST .../scripts/{name}/run` 在控制台用自定义 JSON 试运行验证。

由此，Python 能力以「确定性预处理」身份参与技能运行：无需改动 Dify 主干与 L2 网关即可让技能包自带
可执行逻辑（特征识别、情报比对、本地校验器等），其输出与提示词规则同段生效、可追溯（SKILL_RESOLVED 日志
+ 技能段原文随 prompt 落库）。

## 12. 独立技能检测引擎（skillMode=DIFY/SKILL，v1.3）

> 历史说明（2026-10）：Dify 已拆除，双模式与项目灰度已收敛为单模式 `SKILL`；本节及 §12.4 的 DIFY 分支仅作设计史保留。

### 12.1 动机与结论

Dify 在审计链路中仅承担 **LLM 传输层**（补码循环/分段/结构化修复/进度上报均为后端驱动且 Provider 无关）。
因此引入双执行模式，把传输层做成可插拔 SPI，技能流（规则/脚本/工具/多轮循环）在两种模式下完全一致：

```
HitDefectAuditOrchestrator ── invokeLlmStream（按 skillMode 分发）
        ├─ skillMode=DIFY  → 现有 DifyStreamClient（行为零变化，默认）
        └─ skillMode=SKILL → AuditLlmClient 直连 Provider（OpenAI 兼容/DashScope/Anthropic）
                              ↑ 会话历史回放（ai_chat_messages）替代 Dify conversation
```

### 12.2 生效规则与配置

- 单例配置 `skill_engine_config`（表）+ 启动缺省 `ai.audit.skill-mode`（默认 DIFY）；
  解析顺序：全局 `skillMode=SKILL` → 全部 SKILL；`DIFY` 且项目 ∈ `skill_gray_project_ids_csv` 灰度名单 → 该项目 SKILL；否则 DIFY。
- SKILL 直连参数：`skillProtocol`（OPENAI_COMPATIBLE/DASHSCOPE/ANTHROPIC）、`skillEndpoint`、`skillApiKeyEncrypted`
  （AES-GCM，复用 SecurityAgentSecretCipher）、`skillModel`、`skillTemperature`、`skillMaxTokens`。
- 管理 API：`GET/PUT /api/ai-audit/skill-engine/config`、`POST /test`（1-token 探活并记录结果）、
  `GET /models`（OpenAI 兼容 `GET /models` 拉取）；设置页「技能检测引擎」卡（模式/灰度/协议/凭据/测试/模型列表）。
- 路由失败开放：配置读取异常一律回落 DIFY，保证未配置/故障时与现状一致。

### 12.3 引擎组件（包 `audit/ai/engine/`）

| 组件 | 职责 |
|---|---|
| `AuditSkillMode`/`LlmProtocol` | 模式与协议枚举 |
| `AuditLlmClient` SPI + `AbstractSseLlmClient` | 传输契约（messages/model/temperature/maxTokens/timeout）+ SSE 骨架（超时断流/取消/错误分类复用 DifyStreamClient 静态方法） |
| `OpenAiCompatibleLlmClient` | `/chat/completions` SSE（delta.content/reasoning_content、[DONE]） |
| `DashScopeLlmClient` | 原生 generation（X-DashScope-SSE、incremental_output、finish_reason=stop） |
| `AnthropicLlmClient` | `/v1/messages`（x-api-key、text_delta/thinking_delta、message_stop、max_tokens 必填默认 8192、system 抽取） |
| `SkillModeRouter` | 按项目解析生效模式（失败开放 DIFY） |
| `SkillEngineConfigService` | 单例配置读写（加密/掩码/灰度解析） |
| `AuditChatHistoryReplayer` | 最近 N 条（默认 12，单条 6000 字符截断）user/assistant 消息回放，替代 Dify 服务端会话 |
| `SkillEngineInvoker` | 组装（历史+prompt）→ 直连流式 → `<think>` 切分 + 限流退避重试 → 聚合结果 |

编解码为纯函数（`engine/codec/`），三协议各自可单测。

### 12.4 skillMode 行为差异

| 能力 | skillMode=DIFY | skillMode=SKILL |
|---|---|---|
| 技能规则/层级、pre_audit 脚本 | 注入首轮 prompt | 相同（引擎无关） |
| 多轮补码/分段/结构化修复 | 后端循环（或 Dify 闭环） | 后端循环（历史回放保持同会话语义） |
| Dify 依赖（ensureReady/DSL/inputs/audit_token） | 需要 | 完全跳过 |
| 严格 JSON 组装 | Dify 侧 parameter-extractor | 后端宽松解析 + 结构化修复（已具备） |
| RAG 知识检索 | Dify dataset | 阶段一不支持（保持 DIFY 或停用） |
| 会话 | Dify conversation_id | ai_chat_messages 回放 |
| SSE 进度 | reporter 事件流 | 完全一致（前端零改动） |

### 12.5 阶段二展望

- 模型配置复用：Dify 配置本地化共享（中性键双写 + 协议映射 + 请求级模型覆盖），详见
  [skill-engine-model-config-design.md](skill-engine-model-config-design.md)。
- 交互聊天 stream-chat 支持 SKILL（多轮回放已具备）；RAG 原生（embedding + 向量检索，脱离 Dify dataset）。
- 引擎运行指标（协议/模型/时延/失败率）与按 skillMode 的审计日志标记。
- Dify 退役条件：全部项目 SKILL 稳定运行后，移除 DifyLlmClient 与 DSL 同步链路。

## 13. 与既有文档的关系

- `docs/ai-audit-supplement-closed-loop-dev-plan.md`：补码闭环 → 阶段二迁移对象。
- `docs/ai-audit-current-flow.md`：本方案在其上叠加技能层，主干链路不变。
- `docs/AI审计问题待办处理.md`：P4（DSL 输入不一致）在阶段三主干槽化时一并消除（inputs 声明由组装器统一生成）。
