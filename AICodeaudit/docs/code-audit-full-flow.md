# 代码审计全流程逻辑梳理

本文档描述 AICodeaudit 从 **SAST 扫描** → **AI 知识库（RAG）** → **调用链 AI 漏洞判定** 的端到端逻辑，并附内置引擎与 CodeQL 两条 SAST 路径的专项说明。

相关文档：

- [AI 审计现有流程](ai-audit-current-flow.md)
- [CodeQL 集成状态](codeql-integration-status.md)

---

## 1. 总体认知

产品上的三段式流程在工程上需注意：

1. **SAST 与知识库无自动串联**：知识库在 `AIAudit.tsx` 中由用户手动「创建/重建」，不随自动化审计触发。
2. **调用链 AI 判定**：后端 `GET /api/ai-audit/hit-defects` 按 `call_graph` 组装调用链上下文，交技能引擎（SKILL 驱动、AI 模型执行）审计；前端在漏洞审计/漏洞列表页可触发「批量 AI 审计」，并展示 `ai_audit_conclusion`。

```mermaid
flowchart TB
  subgraph phase0 [前置]
    Config[项目配置 ProjectConfig]
    Upload[上传代码包 fileUuid]
    Config --> Upload
  end

  subgraph phase1 [阶段一 SAST]
    Parse[Neo4j 调用图解析]
    AutoAudit[POST auto-audit]
    VulnDB[(vulnerabilities)]
    Upload --> Parse
    Parse --> AutoAudit
    AutoAudit --> VulnDB
  end

  subgraph phase2 [阶段二 知识库 手动]
    RAGCreate[RAG create-stream]
    LLM_MD[LLM 多轮生成 kb MD]
    DifyKB[Dify Dataset 上传]
    DSL[Dify 工作流 DSL 同步]
    Upload --> LLM_MD
    RAGCreate --> LLM_MD --> DifyKB --> DSL
  end

  subgraph phase3 [阶段三 AI 判定]
    HitFilter[筛选 hit=true 漏洞]
    ChainExtract[解析 call_graph]
    SkillEngine[技能引擎 SKILL 直连模型]
    AIResult[ai_audit_result / ai_audit_conclusion]
    VulnDB --> HitFilter
    HitFilter --> ChainExtract --> SkillEngine --> AIResult
    DifyKB -.->|检索增强| SkillEngine
  end

  phase0 --> phase1
  phase1 --> phase2
  phase2 --> phase3
```

**推荐操作顺序**：配置上传 → 发起扫描（内置 SAST）→ AI 审计页「创建知识库」→ 漏洞审计「批量 AI 审计」或 AI 对话复核。

---

## 2. 阶段零：前置条件

| 项 | 存储 | 作用 |
|----|------|------|
| `projects` + `project_configs` | MySQL | 系统/版本、引擎、语言、`file_uuid` |
| 代码包 | 磁盘 `{uploadPath}/{fileUuid}` | SAST、污点、RAG、AI 读源码的统一来源 |
| Neo4j | 图数据库 | 内置引擎规则匹配（`:Method` `-[:CALLS]->`） |

入口：`ProjectConfig.tsx` 保存配置；`SystemProjects.tsx`「开始审计」跳转缺陷审计（不执行 SAST）。

---

## 3. 阶段一：SAST 扫描

### 3.1 前端编排（Phase C 之后）

- 页面：`frontend/src/pages/CodeAuditPage.tsx`
- 按钮：「自动化审计」→ `handleStartAutoAudit`
- 工具：`frontend/src/utils/scanTaskProgress.ts`

顺序：

1. `GET /api/sast-rules/check-vulnerabilities`
2. 用户确认覆盖时：`POST /api/scan-tasks` 携带 `overwrite: true`（流水线 PREPARE 阶段清理旧漏洞与 Neo4j 图）
3. 轮询 `GET /api/audit-tasks/{taskId}/progress` 直至 `success` / `failed` / `timeout` / `cancelled`
4. 读取 `GET /api/audit-tasks/{taskId}` 的 `resultSummary.ruleGroupCount` 展示成功消息

进度 UI：单条进度条，按 stage 映射 `[1/2]`（`PARSE_CALLGRAPH`）与 `[2/2]`（`SAST_SCAN`）。

### 3.1.1 已废弃 API（仍可用，响应含 `deprecated`）

| 接口 | 替代 |
|------|------|
| `GET /api/neo4j/save-method-call-graph` | `POST /api/scan-tasks`（单独重建图时仍可用本接口） |
| `GET /api/neo4j/parse-progress` | `GET /api/audit-tasks/{id}/progress` |
| `POST /api/sast-rules/auto-audit` | `POST /api/scan-tasks` |
| `GET /api/sast-rules/codeql-progress` | `GET /api/audit-tasks/{id}/progress` |

### 3.2 后端入口

统一入口：`ScanPipelineService.createScanTask` → `AuditTaskProcessor` → `ScanPipelineWorker`

| engine | 执行器 |
|--------|--------|
| `CODEQL` | `CodeQlEngine.executeForTask` |
| `INTERNAL` | `SastRuleNeo4jEngine.executeForTask` |

Legacy 桥接：`SastRuleController.startAutoAudit` 内部仍委托 `ScanPipelineService`（已 `@Deprecated`）。

### 3.3 产出

- MySQL `vulnerabilities`：`call_graph`、`slink`、`hit`、`status=open` 等
- Neo4j：调用图 +（内置引擎）污点阶段 CPG 子图

---

## 附录 A：内置引擎专项（Neo4j + 污点）

```mermaid
sequenceDiagram
  participant Rules as sast_rules
  participant Neo4j as CALLS图
  participant Engine as SastRuleNeo4jEngine
  participant Taint as StainTrackingEngine
  participant MySQL as vulnerabilities

  Rules->>Engine: pattern
  Engine->>Neo4j: Cypher 多跳匹配
  Neo4j-->>Engine: relationship x->y->z
  Engine->>Taint: parse
  Taint-->>Engine: taintHitMap
  Engine->>MySQL: 单次写入 hit
```

- **规则匹配**：在 `:Method` 图上按 `pattern` 扩展 `CALLS`；Java 源码用 regex，字节码用 `logicalId`。
- **污点**：`StainTrackingEngine.parse` 沿链读 ZIP 内类/反编译，建 CPG → `hit` true/false。
- **`hit` 语义**：污点是否到达 Sink；`false` 默认不进入 `hit-defects`（除非 env `Hit_faile_to_ai=YES`）。

关键类：

- `backend/.../audit/SastRuleNeo4jEngine.java`
- `backend/.../audit/cpg/StainTrackingEngine.java`
- `backend/.../neo4j/service/MethodCallGraphService.java`

---

## 附录 B：CodeQL 专项

- **不依赖** Neo4j 规则匹配与 `StainTrackingEngine`。
- 流程：解压 → `database create` → `database analyze` → SARIF → `CodeQlFindingMapper`。
- **`call_graph`**：常为简化 `x->z`，兼容 `hit-defects` 解析器。
- **`hit`**：落库恒为 `true`，直接进入 AI 候选集。
- 进度：`audit_tasks.progress_percent/stage` + `GET /api/audit-tasks/{id}/progress`

关键类：

- `backend/.../audit/codeql/CodeQlEngine.java`
- `backend/.../audit/codeql/CodeQlFindingMapper.java`

**注意**：前端自动化审计前仍会跑 Neo4j 解析（即使用 CodeQL），用于调用图展示；CodeQL 扫描本身不读该图。

---

## 4. 阶段二：AI 知识库（RAG）

- 页面：`AIAudit.tsx` 左侧「系统知识库」
- **手动触发**：`create-stream` / `rebuild-stream` / `upload-stream` / `resume-stream`
- 服务：`RagKnowledgeBaseService`

| 子阶段 | 输出 |
|--------|------|
| 读 ZIP（`fileUuid`） | 源码/文档片段 |
| 种子 MD | `kb/kb-{projectId}.md` |
| 语义 5 轮（默认） | 增强 MD + checkpoint |
| 上传 Dify | `rag_dataset_id`, `dify_doc_id` |
| DSL 同步 | `dify_api_key`, `dify_dsl_app_id` |

RAG **不读取** `vulnerabilities`；为 **项目级聊天** 提供检索上下文，非逐条漏洞判定输入。

---

## 5. 阶段三：调用链 AI 判定

### 5.1 后端 `hit-defects`

- `GET /api/ai-audit/hit-defects?projectId=&userId=`（SSE）
- 筛选：`hit=true`（或 `Hit_faile_to_ai=YES` 时含 `hit=false`），且 `call_graph` 非空
- 提示词占位符：`{Type}` `{Slink}` `{RulePattern}` `{Stack}` `{Code}` `{CodeBlocks}`（见 `AuditPromptDefaults`）
- 调用链代码：`CallChainCodeExtractor` 按 `call_graph.relationship` 顺序解析节点（类/方法/行号/签名），从项目 ZIP 提取 methodBlock；预算策略默认 `ai.audit.code-priority-mode=sink-centric`
- AI 按需补码：`status=processing` 时 `method` 填完整 JNI 签名；后端 `resolveFrameByMethodHint` 匹配链帧，**累积**追加到下一轮「补充代码」；项目内无实现（如 JDK 类）则置空并返回说明
- 落库：`ai_audit_result`、`ai_audit_conclusion`（来自 JSON `is_vulnerable`）

| `ai_audit_conclusion` | 含义 |
|-----------------------|------|
| `存在漏洞！` | AI 认为可利用 |
| `不是漏洞！` | 误报/不可利用 |
| `还不确定～` | 需更多信息 |

### 5.2 前端接入

- Hook：`frontend/src/hooks/useHitDefectsAudit.ts`
- 入口：漏洞审计页「批量 AI 审计」、漏洞列表「批量 AI 审计」
- 流式输出：Layout 全局 AI 抽屉（`openAIPanel` + `appendStreamThinking/Answer`）
- 列表展示：`aiAuditConclusion` 列 / 「已审查」标签

### 5.3 字段分层

| 字段 | 层级 |
|------|------|
| `hit` | 污点/CodeQL 静态层 |
| `ai_audit_conclusion` | AI 判定层 |
| `status` | 人工 open/fixed/ignored |

---

## 6. API 对照

| 阶段 | 关键 API |
|------|----------|
| 配置 | `POST /api/project-configs` |
| SAST | `POST /api/scan-tasks`, `GET /api/audit-tasks/{id}/progress` |
| 知识库 | `ai-audit/rag/create-stream` 等 |
| 缺陷列表 | `GET /api/defects` |
| 批量 AI | `GET /api/ai-audit/hit-defects` |
| AI 对话 | `GET /api/ai-audit/chat` |

---

## 7. 实现差异摘要

1. 知识库需手动创建，不随 SAST 自动触发。
2. `audit_completed` 表示 SAST 完成，非 AI 审完。
3. CodeQL 与内置引擎在 `hit`、污点、`call_graph` 形态上不同（见附录 A/B）。
4. `hit-defects` 与 RAG 聊天是两条 AI 路径，可组合使用。
