# AI 审计按需补码闭环：Dify 流程化开发方案

> **历史说明（2026-10）**：Dify 已从运行时、安装与打包链拆除，补码现由自建 Agent 的进程内 `supplement_methods` 工具完成。本文档为 Dify 时代的开发方案，文中 Dify DSL/应用/脚本相关的命令与路径均不可再执行，仅供追溯。
>
> **文档类型**：开发方案 / 技术设计  
> **文档状态**：提案（待评审）  
> **过渡策略**：**平滑过渡**——并行建设新能力，**先不动现网补码逻辑**；全部功能迁移完成并完成功能/回归测试后，再一次性切换  
> **适用范围**：AICodeaudit 批量/单条 AI 审计、Dify Chatflow、按需方法取码（`requested_methods`）  
> **关联文档**：`docs/java-default-engine-interprocedural-taint-ai-audit-solution.md` §8.5；`docs/default-engine-quality-baseline.md`（补码合同）  
> **关联实现**：`HitDefectAuditOrchestrator`、`AiAuditAnswerParser`、`CallChainCodeExtractor`、`AuditPromptDefaults`；Dify 应用草稿「测试 batch-git」

---

## 0. 前提：平滑过渡（必须遵守）

本方案的首要前提不是「尽快改掉 Orchestrator」，而是 **生产补码路径零打扰，直到新路径可证明等价或更优**。

### 0.1 硬性约束

| # | 约束 | 说明 |
|---|------|------|
| P1 | **先不动现有逻辑** | `HitDefectAuditOrchestrator` 内现有 `resolveSupplementChunks` / FULL_ONCE·SEGMENTED 补码循环、调用次数与落库行为，在「切换日」之前**禁止行为性重构或默认改道** |
| P2 | **并行旁路建设** | 新服务、新 API、新 Dify 补码支路、新开关路径以**增量代码**方式落地；默认流量仍走旧路径 |
| P3 | **先迁完、先测完、再切换** | 仅当新路径功能测试 + 与旧路径对拍/回归通过后，才允许打开迁移开关或切换默认 |
| P4 | **可回滚** | 切换后若异常，关闭开关即可瞬间回到现网逻辑；不依赖紧急热修 Orchestrator |
| P5 | **禁止双写双循环** | 同一缺陷审计不得同时跑「Java 旧补码循环」与「Dify 新补码迭代」；切换是互斥的，不是叠加的 |

### 0.2 允许与不允许

| 阶段 | 允许 | 不允许 |
|------|------|--------|
| 建设期（切换前） | 新增 `SupplementMethodService` / API / 独立 Dify 草稿或未挂默认 Key 的应用；用测试项目、mock token 联调 | 删改/内联替换现网 `resolveSupplementChunks`；默认打开 `supplement-in-dify`；为「复用」强行改 Orchestrator 调用链 |
| 验证期 | 指定灰度项目开开关；对比结论与补码次数；功能测试清单打勾 | 全量默认切换；未完成对拍就删旧代码 |
| 切换期 | 变更默认配置 / 发布说明 / 观察窗口 | 无回滚预案的一次性删旧路径 |
| 稳定期（切换后） | 观察通过后，再评估删除旧循环（可选，另开清理任务） | 切换当日立刻删除旧实现 |

### 0.3 切换门禁（Cutover Checklist）

同时满足方可迁移默认流量：

1. 新路径功能测试清单 100% 通过（见第 7 章）；  
2. 旧路径回归套件仍全绿（证明建设期未误伤现网）；  
3. 灰度项目对拍无明显结构性劣化（人工复核率、补码失败码分布可解释）；  
4. 观测与回滚预案就绪（开关、文档、值班知晓）；  
5. 评审签字：同意进入切换窗口。

---

## 1. 背景与问题

### 1.1 业务问题

AI 审计首轮上下文受调用链预算、截断与证据闭包限制，模型经常需要查看**未完整嵌入 prompt 的中间方法**（帮助类、内部类、过滤函数等）才能判定污点三条件（Source → Sink → 无有效过滤）。

平台已定义按需补码合同：模型返回 `need_more_information` + `requested_methods`，后端取码后再用同一 `conversation_id` 复审。该闭环**逻辑正确且已在 Java 落地**，但：

1. **流程不可见**：补码循环藏在 `HitDefectAuditOrchestrator` 内，Dify 画布上只有「审计 → 提取 → 回复」，看不到「要码 → 取码 → 再审」；
2. **职责边界模糊**：产品/实施侧容易误以为「配好参数提取器 = 补码已闭环」；
3. **扩展成本高**：若要在 Chatflow 中换模型、调轮次、加人工确认节点，必须改 Java，而不是改 Dify。

### 1.2 当前实现摘要（基线）

| 环节 | 现状归属 | 关键类/节点 |
|------|----------|-------------|
| 拼装首轮 `Audit_prompt` + 证据 | Java | `AuditPromptBuilder` / `HitDefectAuditOrchestrator` |
| FULL_ONCE / SEGMENTED 发送策略 | Java | `CallChainSendModeSelector` |
| Dify 单次推理 | Dify | 代码审计大模型（`sys.query` 透传） |
| 结构化字段提取（16 字段） | Dify 草稿 | 参数提取器 + 组装严格 JSON |
| 解析 `requested_methods` | Java | `AiAuditAnswerParser` |
| 证据闭包内取码 / 内部类回退 | Java | `resolveSupplementChunks` / `loadMethodBlockFromArchiveFallback` |
| 同会话再发「按需补充代码」 | Java | Orchestrator 循环 + `DifyStreamClient` |
| 最终落库与证据护栏 | Java | `persistAuditAnswer` |

Dify 草稿已具备：RAG/审计分流、审计 LLM、16 字段参数提取、组装 JSON、直接回复。  
**尚未具备**：补码判定分支、调用取码服务、迭代再审。

### 1.3 方案目标

1. 形成可评审、可排期的**补码闭环流程化**开发方案；  
2. 在**平滑过渡前提**下，并行建设取码服务与 Dify 可见编排，避免两套签名匹配长期分叉；  
3. 明确与 SEGMENTED、前端多轮展示、安全边界的关系；  
4. 文末对比「现状实现 vs 本方案」利弊，支撑 Go / No-Go。

**非目标（本方案不做）**：

- 建设期内改写或替换现网 Orchestrator 补码主路径；  
- 在 Dify 内复刻整套 SEGMENTED 分批发送；  
- 允许按方法名全项目任意取码；  
- 用置信度百分比放宽污点三条件。

---

## 2. 设计原则

1. **平滑过渡优先**：见第 0 章；现网逻辑冻结，新路径旁路验证，达标后再迁。  
2. **取码在平台，编排可上浮**：源码归档、签名消歧、证据闭包校验必须留在后端；Chatflow 只负责分支与迭代可见性。  
3. **单一补码服务（切换后）**：`SupplementMethodService` 最终同时服务新路径；建设期允许与旧方法**逻辑对等拷贝/抽取到新类**，但旧方法体保留不动直至切换后清理。  
4. **Answer 永远是严格 JSON**：对外 `answer` 通道保持 16 字段合约，兼容 `AiAuditAnswerParser`。  
5. **默认兼容、显式切换**：`ai.audit.supplement-in-dify=false` 为唯一默认；切换是变更默认值或项目级覆盖，不是隐式生效。  
6. **失败显式**：找不到 / 歧义 / 闭包外 → 明确文案或 `需要人工复核`，禁止静默当「不是漏洞」。

---

## 3. 目标架构

```
【建设期 / 默认】现网路径（冻结，不改行为）
  HitDefectAuditOrchestrator
    → 现有 resolveSupplementChunks 循环
    → Dify 薄调用（或现有草稿）
    → AiAuditAnswerParser → 落库

【建设期 / 旁路】新路径（仅测试项目或显式开关）
  独立 Dify 补码 Chatflow + Supplement API + SupplementMethodService
  （不承接默认批量审计流量）

【切换后】互斥二选一
  supplement-in-dify=false → 仍走现网（或切换后短期保留作回滚）
  supplement-in-dify=true  → Dify 迭代补码 + Supplement API
                             SEGMENTED 批推进仍在 Java
```

目标态组件关系（切换完成后）：

```
┌──────────────────────── Dify Chatflow（可见编排）────────────────────────┐
│ Start(Model_LEVEL, llm_model, project_id, defect_id, audit_token)         │
│   → IF RAG → 知识库 LLM → Answer                                          │
│   → ELSE → 审计 LLM → 参数提取(16)                                        │
│              → IF 需要补码？                                              │
│                   NO  → 组装 JSON → Answer                                │
│                   YES → Loop(≤N)                                          │
│                           → HTTP Supplement Tool                          │
│                           → 补码再审 LLM                                  │
│                           → 参数提取 → 回到 IF / 退出 Loop                 │
│                         → 组装 JSON → Answer                              │
└──────────────────────────────────────────────────────────────────────────┘
                                      │
                                      ▼
┌──────────────────────── 平台 Supplement API ─────────────────────────────┐
│ POST /api/ai-audit/supplement-methods                                     │
│ 鉴权: audit_token（短时 HMAC）                                            │
│ 实现: SupplementMethodService                                             │
│ 约束: 证据闭包白名单 · 单轮 ≤8 · 已发送去重 · 内部类 $ 回退                │
└──────────────────────────────────────────────────────────────────────────┘
```

> **注意**：建设期**不要**把架构图理解成「Phase1 就改 Orchestrator 改调新服务」。对现网而言，新服务在切换前只是旁路依赖。

---

## 4. 功能范围

### 4.1 In Scope

| ID | 能力 | 说明 |
|----|------|------|
| F1 | 补码服务旁路实现 | **新增** `SupplementMethodService`（从现逻辑对等迁移/拷贝），**不替换** Orchestrator 内旧方法 |
| F2 | Supplement HTTP API | 供新 Dify 路径与手工联调；默认审计不调用 |
| F3 | Audit Session Token | 仅新路径使用；旧路径不依赖 |
| F4 | Dify 补码支路 | 在独立草稿/灰度应用上建设；未切换前不挂默认生产 Key |
| F5 | 开关与灰度 | `ai.audit.supplement-in-dify` 默认 false；项目级覆盖 |
| F6 | 观测 | 新路径指标与对话落库；旧路径保持现有观测 |
| F7 | 功能测试 + 对拍 | 新路径测完 + 旧路径回归绿 + 对拍通过 → 才切换 |
| F8 | 切换与回滚 | 变更默认/灰度；异常关开关回旧路径 |

### 4.2 Out of Scope（本期）

| ID | 说明 |
|----|------|
| O1 | 在 Dify 内实现 SEGMENTED「下一批帧」自动推进 |
| O2 | 人工 HITL 审批节点（可列为后续增强） |
| O3 | 更换污点三条件 / JSON 字段合约 |
| O4 | 多租户跨项目共享取码缓存 |

---

## 5. 详细设计

### 5.1 补码触发合同（保持不变）

模型输出需同时满足：

```text
need_more_information = true
status = processing
requested_methods.length ≥ 1
information_request_reason 非空
```

兼容旧字段：`method`（单签名）→ 视为单元素 `requested_methods`。

区分两种 `processing`：

| 形态 | 含义 | 本方案处理 |
|------|------|------------|
| methods 非空 | 点名补码 | Dify 补码支路 / Supplement API |
| `还不确定～` 且 methods 空 | 要下一批分段帧 | **仍由 Java SEGMENTED** 处理 |

### 5.2 SupplementMethodService

**输入**

- `projectId`, `defectId`（或预热好的 `CallChainAuditContext` + `ProjectArchiveSession`）
- `requestedMethods: List<String>`
- `alreadySupplemented: Set<String>`
- 可选 `reason`

**处理步骤**（与现网一致）

1. 合并 `requested_methods` / `method`，去空；  
2. 截断至最多 8 个；  
3. 对每个 hint：`resolveFrameByMethodHint`；  
4. 未命中 → `buildFallbackSignatureCandidates` + 归档直读（内部类 `$`）；  
5. 命中则 `loadFullMethodBlock` → `buildSupplementCodeBlocks`；  
6. 已发送签名跳过；  
7. 失败写入明确 `MISSING / AMBIGUOUS / OUT_OF_CLOSURE / ALREADY_SENT`。

**输出**

```json
{
  "ok": true,
  "supplementText": "## 按需补充代码\n...",
  "items": [
    {
      "requested": "...",
      "resolvedSignature": "...",
      "status": "FOUND|MISSING|AMBIGUOUS|OUT_OF_CLOSURE|ALREADY_SENT",
      "message": "..."
    }
  ],
  "quota": { "maxPerRound": 8, "sentThisRound": 2, "totalSent": 5 }
}
```

### 5.3 HTTP API

`POST /api/ai-audit/supplement-methods`

**鉴权**：`audit_token`（HMAC：`projectId|defectId|exp|nonce`，TTL 建议与单缺陷审计超时同级，如 15–30 分钟）。

**安全**

- Token 校验失败 → 401；  
- defect 不属于 project → 403；  
- 签名不在证据闭包 → `OUT_OF_CLOSURE`，不读源码；  
- 审计日志记录请求签名列表与结果码（不含完整源码明文落非审计库，或按现有 `ai_chat_messages` 策略）。

### 5.4 Audit Session

首轮审计开始时由 Java 写入（Redis 或本地缓存）：

```text
audit:{token} → {
  projectId, defectId, systemId,
  archiveSessionKey,
  closureSignatures[],
  supplementedSignatures[],
  createdAt, expiresAt
}
```

Dify HTTP 只传 `audit_token` + `requested_methods`，不传整包源码。

### 5.5 Dify Chatflow 节点（补码版）

在现有「测试 batch-git」草稿上扩展：

```
用户输入
  + project_id, defect_id, audit_token
     │
条件分支 (Model_LEVEL ∋ RAG)
  ├─ TRUE  → 知识库生成大模型 → 直接回复
  └─ FALSE → 代码审计大模型 (memory=50)
                → 参数提取器 (16 字段)
                → 条件分支「是否点名补码」
                     ├─ 否 → 组装严格JSON → 直接回复
                     └─ 是 → 迭代(max=ai.audit.max-iterations, 默认 2)
                              → HTTP supplement-methods
                              → 模板拼「## 按需补充代码」+ 再审指令
                              → 补码再审大模型
                              → 参数提取器
                              → 回到条件 / 退出迭代
                           → 组装严格JSON → 直接回复
```

**再审提示词要点**

- 结合补充代码按污点三条件给结论；  
- 优先 `status=success`；  
- 仍缺方法可继续 `requested_methods`；  
- **禁止编造未提供的代码**；  
- 超迭代仍不足 → `需要人工复核`。

**组装节点**

- 提取成功：输出 canonical 16 字段 JSON；  
- 提取失败：回退审计/再审原文，保证后端可解析。

### 5.6 Orchestrator 与切换策略（平滑过渡）

建设期对 `HitDefectAuditOrchestrator` 的要求：

| 动作 | 建设期 | 切换日及以后 |
|------|--------|--------------|
| 现有 `resolveSupplementChunks` 循环 | **保持原样，继续服务默认流量** | 开关 false 时仍可用（回滚）；稳定后可选删除 |
| 新增 `if (supplementInDify)` 分支 | 可提前合入，但默认 false，**仅测试/灰度调用** | true 时走「单次 Dify + 信任最终 JSON」 |
| 改为一律调用新 Service / 删除旧方法 | **禁止** | 仅 Phase E 清理任务，另回归 |

| 配置 | 行为 |
|------|------|
| `supplement-in-dify=false`（**唯一默认，建设期强制**） | 完全现网逻辑：Java 循环补码；**不**改调新 Service；不依赖新 API |
| `supplement-in-dify=true`（仅灰度 / Phase D 后） | 首轮带 `audit_token` 进新 Chatflow；Java **不再**因 `needsMoreInformation` 自循环；SEGMENTED 批推进仍在 Java |

超时、结构化修复（`STRUCTURED_REPAIR_PROMPT`）在切换前继续留在 Java 旧路径；新路径须在 Phase C 单独覆盖等价兜底。**切换前不得删旧兜底。**

### 5.7 前端与可观测性

保持 §8.5.2：

- 每轮 user prompt 写 `ai_chat_messages` + SSE `prompt`；  
- 补码轮气泡展示「AI 请求更多方法信息」+ 签名列表；  
- 完整方法体放原始内容，默认折叠。

若补码迭代在 Dify 内完成，后端需在 Supplement API 与/或 workflow 回调处**补记**中间轮消息，否则 UI 只见首尾两轮。

---

## 6. 开发计划与里程碑

> **总原则**：Phase A–C 只做旁路与验证；**Phase D 才是迁移切换**。任一阶段不得以「重构方便」为由改默认现网行为。

### Phase A — 文档与基线冻结（0.5d）

- [x] 本方案评审（含第 0 章平滑过渡前提）  
- [x] 冻结 JSON 合约与失败原因码枚举（`SupplementMethodStatus` + 16 字段 PE）  
- [x] 确认默认开关恒为 `false`，直至 Cutover Checklist 通过  
- [x] 指定联调/灰度项目（Dify「测试 batch-git」`0e43b1ad-…`；与生产默认流量隔离）  

### Phase B — 旁路能力建设（后端 + Dify，约 3–4d）**【不碰现网主路径】**

| 任务 | 产出 | 验收 |
|------|------|------|
| 新增 `SupplementMethodService` | 对等实现 + 单测 | **不修改** Orchestrator 旧方法体；旧回归全绿 ✅ |
| `POST .../supplement-methods` + Token | 仅新路径使用 | 单测联调路径通过；默认批量审计零调用 ✅ |
| 独立/灰度 Dify 应用补码支路 | IF+HTTP+迭代+再审 | 草案脚本 `apply-supplement-loop-flow.mjs`；**未** publish / **未**切默认 🟡 |
| 可选：Orchestrator 增加 `if (flag)` 空壳分支 | flag 默认 false | 建设期刻意不加，避免误触现网（切换留 Phase D） |

### Phase C — 功能测试与对拍（约 2d）**【仍不切换默认】**

| 任务 | 产出 | 验收 |
|------|------|------|
| 新路径功能测试清单 | 用例执行记录 | 第 7 章新路径用例 100% 通过 |
| 旧路径回归 | CI/手工 | 证明建设期未误伤现网 |
| 灰度项目对拍 | false vs true 报告 | 无不可接受的结构性劣化 |
| 观测与回滚演练 | 关开关恢复旧路径 | 演练通过 |

### Phase D — 迁移切换（0.5–1d）**【唯一允许改变默认流量的阶段】**

| 任务 | 产出 | 验收 |
|------|------|------|
| Cutover Checklist 签字 | 第 0.3 节打勾 | 五项全满足 |
| 项目级或全局打开新路径 | 变更单 + 观察窗口 | 可回滚；异常立即关开关 |
| 发布说明 | 告知补码编排位置变化 | 值班知晓 |

### Phase E — 稳定后清理（可选，另排期）

- 观察窗口通过后，再评估：旧 `resolveSupplementChunks` 是否改为委托新 Service，或删除死代码；  
- **清理 ≠ 切换**；清理前仍须回归。

**建议排期**：A → B → C →（门禁）→ D →（可选）E；建设期约 **1–1.5 人周**，不含强行改现网。

---

## 7. 测试计划

### 7.1 单元 / 组件

- 签名：完整 JNI、`类.方法`、`Outer$Inner`、错误提示无 methods；  
- 闭包：relatedMethods 内/外；  
- 配额：>8 截断；重复签名去重；  
- 响应：`supplementText` 非空当且仅当至少一帧 FOUND。

### 7.2 集成

- **旧路径（建设期必跑）**：现网 FULL_ONCE/SEGMENTED/补码回归全绿，证明未误伤；  
- **新路径**：FULL_ONCE 点名补码 → 第二轮带方法体 → `success`；  
- 找不到方法 → 明确不可提供 → 最终 `需要人工复核`（非「不是漏洞」）；  
- `supplement-in-dify=true`（仅测试环境/灰度）时仅一次外层 chat，最终 JSON 可落库；  
- SEGMENTED：`还不确定` 且空 methods 时仍由 Java 推下一批（新旧路径均回归）。

### 7.3 对拍（Phase C 门禁）

同一批缺陷：默认旧路径 vs 灰度新路径，对比结论分布与补码次数（允许模型非确定性，看结构性差异）。**对拍通过前禁止 Phase D。**

---

## 8. 风险与缓解

| 风险 | 影响 | 缓解 |
|------|------|------|
| 建设期误改现网 | 生产回归 | 第 0 章硬约束；PR 禁止改 `resolveSupplementChunks` 行为；旧回归必跑 |
| 过早切换 | 未测完上线 | Cutover Checklist；默认 false |
| Dify 迭代超时 / 双 LLM 成本 | 时延↑、费用↑ | max=2；灰度观察；可回滚 |
| 中间轮未落库 | 前端「丢轮」 | Phase C 前完成消息落库验收 |
| Token 泄露可读源码 | 安全 | 短 TTL + 闭包白名单；建设期 API 不挂公网无鉴权 |
| 与 SEGMENTED 职责混淆 | 错误推进 | 文档明确：Dify 只做点名补码 |
| 双循环叠加 | 重复补码 | P5：开关互斥，禁止同时开启 |

---

## 9. 验收标准（Definition of Done）

**建设期完成（可进入 Phase C）：**

1. 旧路径行为与改方案前一致（自动化回归通过）；  
2. 新路径可独立跑通点名补码闭环；  
3. 默认配置下新 API 调用量为 0。

**切换完成（Phase D）：**

4. Cutover Checklist 五项全勾；  
5. 模型请求证据闭包内方法时，新路径下一轮出现完整方法体或明确失败原因；  
6. 闭包外 / 歧义签名不落库为「不是漏洞」；  
7. 最终 `answer` 可被 `AiAuditAnswerParser` 解析为 16 字段严格 JSON；  
8. 关开关可回滚至旧路径；  
9. 本文档评审结论记录（通过 / 有条件通过 / 驳回）。

---

## 10. 与现在实现的利弊分析

以下对比对象：

- **现状（A）**：补码闭环全在 `HitDefectAuditOrchestrator`；Dify 为薄路由 +（草稿已有）参数提取/组装 JSON。  
- **本方案目标态（B）**：取码服务旁路建设 + Dify 可见补码迭代；**经测试门禁后再切换**；Java 保留 SEGMENTED；建设期现网路径冻结。

### 10.1 对照表

| 维度 | 现状 A | 本方案 B | 谁更好 |
|------|--------|----------|--------|
| **正确性 / 安全取码** | 已实现闭包校验、内部类、配额、去重 | 同一套服务，行为可对齐 | 持平（B 若分叉实现会变差） |
| **流程可解释性** | 画布看不到补码 | 画布可见 IF/HTTP/迭代 | **B** |
| **产品可配置性** | 改轮次/模型多走发版 | Chatflow 可调节点与提示 | **B** |
| **运行复杂度** | 单侧循环，路径清晰 | Dify 迭代 + HTTP + Token + 双模式开关 | **A** |
| **时延与成本** | 每轮一次 Dify LLM | 补码路径可能多一次「再审 LLM」+ PE | **A** |
| **可观测性** | SSE/消息已打通 | 需额外把 Tool 中间轮写入消息表 | 短期 **A**，做完 Phase C 观测验收后持平 |
| **与 SEGMENTED 协同** | 同一 Orchestrator 内统一调度 | 点名补码上浮后，分段仍在 Java，边界要守 | **A**（更不易踩坑） |
| **故障面** | Dify 挂则整段失败 | 多 HTTP/Token/迭代失败模式 | **A** |
| **研发债** | 编排逻辑集中但偏「黑盒」 | 服务清晰，但多一层部署与开关 | 长期 **B**，短期 **A** |
| **落地风险** | 已生产验证 | 若违背平滑过渡、过早切默认则高；遵守第 0 章则可控 | 遵守前提时 **持平偏 A** |
| **平滑过渡** | 无需迁移 | 建设期旁路 + 测完再切 + 可回滚 | **B（按第 0 章执行时）** |

### 10.2 现状 A 的优势

1. **已经跑通**：§8.5 合同、抗污染解析、内部类取码、前端多轮展示均已有实战验证。  
2. **控制集中**：超时、`max-iterations`、SEGMENTED、补码插入、结构化修复在同一状态机，推理路径少。  
3. **成本可预期**：每缺陷 Dify 调用次数主要由 Orchestrator 计数，无 Chatflow 内隐式二次 LLM。  
4. **安全边界清晰**：取码从不离开 JVM，无对外 Supplement HTTP 攻击面。

### 10.3 现状 A 的劣势

1. **对实施不透明**：Dify 侧「参数提取器」易被理解为已含补码，实际只提取字段。  
2. **编排僵硬**：换补码提示、加人工确认、按租户改迭代策略都要改 Java。  
3. **职责叙事困难**：对外讲「AI 工作流」时，真实智能编排大半在后端。

### 10.4 本方案 B 的优势

1. **流程资产化**：补码成为 Chatflow 一等公民，便于演示、培训与按客户定制。  
2. **取码复用**：服务化后，单条调试、批量审计、未来 Agent Tool 共用一套实现。  
3. **演进空间**：后续可加 HITL、补码专用模型、失败告警节点，而不膨胀 Orchestrator。  
4. **与当前草稿衔接自然**：已有 16 字段提取与组装 JSON，补码支路可在旁路应用增量建设，不推翻现网。

### 10.5 本方案 B 的劣势

1. **系统变复杂**：Token、HTTP、迭代、双模式，运维与排障链路变长。  
2. **成本与时延可能上升**：Dify 内「再审 LLM + 参数提取」叠加。  
3. **一致性风险**：若未遵守互斥开关、Orchestrator 与 Chatflow 两套循环同时开启，会重复补码或抢 conversation（第 0 章 P5 禁止）。  
4. **观测缺口**：若 Phase C 前未完成消息落库验收，用户侧会感觉「AI 要了码但对话里没有第二轮」。  
5. **SEGMENTED 仍无法完全流程化**：真正的「下一批帧」仍依赖 Java，画布闭环不完整，需管理预期。
6. **建设期双轨成本**：平滑过渡要求新旧并存一段时间，有短期维护成本；换来的是生产零打扰与可回滚（第 0 章权衡）。

### 10.6 结论与建议

| 问题 | 建议 |
|------|------|
| 是否立刻改现网 Orchestrator / 切 Dify？ | **否**。第 0 章前提：先不动现有逻辑。 |
| 建设期做什么？ | **旁路**：新 Service + API + 灰度 Dify（Phase B），默认流量仍走 A。 |
| 何时迁移？ | **全部功能迁到新路径并完成功能测试/对拍（Phase C）之后**，经 Cutover Checklist 再 Phase D 切换。 |
| 推荐决策 | **有条件通过（平滑过渡）**：并行建设 → 测完 → 再切换 → 可回滚；稳定后再可选清理旧代码（Phase E）。 |

**一句话**：现状实现继续扛生产；新方案在旁路长到「可证明可用」之前，不替换旧闭环。平滑过渡的核心是 **先并行、后切换，而不是边重构边切流量**。

---

## 11. 附录

### 11.1 关键配置项（拟增）

| Key | 默认 | 含义 |
|-----|------|------|
| `ai.audit.supplement-in-dify` | `false` | 是否由 Dify 迭代点名补码；建设期禁止改默认 |
| `ai.audit.supplement-in-dify-project-ids` | （空） | 灰度项目白名单；全局 false 时仅列表内启用 |
| `ai.audit.max-iterations` | `2` | 点名补码最大轮次（现有） |
| `ai.audit.supplement-token-ttl-seconds` | `1800` | audit_token 有效期 |

### 11.2 备用模版与流程切换（方案 A）

> **2026-10 更新**：`scripts/dify-supplement-loop/` 已随 Dify 拆除、发布链清理一并删除，下述命令与路径均为历史记录，不可再执行；现网补码走自建 Agent 进程内工具。

- 默认创建仍用 `AI代码审计应用.template.yml`；补码备用模版为 `AI代码审计应用.supplement.template.yml`。  
- 固化：`EXPORT_DSL=1 node scripts/dify-supplement-loop/apply-supplement-loop-flow.mjs`（不 publish）。  
- 白名单项目 ensure 强制按备用模版重同步，就绪态带 `dslFlavor=supplement`。  
- 操作清单见 `scripts/dify-supplement-loop/README-switch-test.md`（文件已删除，仅存历史名称）。

### 11.3 关键代码锚点

- `HitDefectAuditOrchestrator.resolveSupplementChunks`（**建设期冻结**）  
- `HitDefectAuditOrchestrator.loadMethodBlockFromArchiveFallback`  
- `CallChainCodeExtractor.buildSupplementCodeBlocks` / `loadFullMethodBlock`  
- `AiAuditAnswerParser.needsMoreInformation` / `requestedMethods`  
- `AuditPromptDefaults`（`requested_methods` 合同）  
- `DifyWorkflowSyncService.resolveSourceDsl` / `ProjectDifyWorkflowService.ensureReady`（白名单强制备用模版）  
- Dify 草稿应用：`0e43b1ad-31c3-4453-8be9-5053f75cf9d6`（测试 batch-git；建设期作旁路，不替默认 Key）

### 11.4 修订记录

| 日期 | 作者 | 说明 |
|------|------|------|
| 2026-08-28 | AI 协助起草 | 初稿：补码闭环流程化开发方案 + 与现状利弊分析 |
| 2026-08-31 | AI 协助 | 方案 A：备用补码模版 + 白名单流程切换对拍步骤 |
| 2026-08-28 | AI 协助修订 | 增加第 0 章平滑过渡前提；阶段改为旁路建设→测完→再切换；禁止建设期改现网主路径 |
