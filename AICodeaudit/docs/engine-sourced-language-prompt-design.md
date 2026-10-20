# 扫描引擎方言契约 + Composer 提示词方案

> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时设计留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。

- 日期: 2026-09-11
- 状态: **已落地（方言契约 + Composer 权威源）**；否决「开审 HTTP 拉全文 language_spec」
- 文档类型: 架构 / 技术设计
- 适用范围: AI 审计语言维提示词供给；与 call-chain 节点发送同路径
- 术语约定:
  - **扫描引擎** = 各语言 SAST Worker（`GO_DEEP` / `JAVA_DEEP` 等）
  - **不是** `security-agent-verifier`，也不是 Dify/LLM Agent
- 关联文档:
  - ~~`docs/multi-language-dify-audit-dsl-design.md`~~（原文为 Dify 时代多语言 DSL/槽位拓扑设计，已随 Dify 拆除删除；本文修订其「引擎不拥有 prompt」为「引擎不拥有 prose，可声明方言」）
  - `contracts/worker-v1/schema/capabilities-response.schema.json`（可选 `auditDialect`）
  - `docs/audit-prompt-template.md`

---

## 0. 一句话结论

**Dify 仍一套语言无关拓扑；`language` / `language_spec` 槽不变。**  
语言维提示词正文的**权威源仍是 backend**（`LanguageSpecComposer` + `skills/lang-*-rules.yml` + `AuditPromptDefaults` 签名段）。  
扫描引擎只声明**结构化审计方言** `auditDialect`（`signatureDialect` / `supplementFence` / `engineVersion` 等），**禁止**在 capabilities 或其它 Worker API 返回 `languageSpec` 全文。  
backend 在组装并发送调用链节点时：用 finding 语言 + 证据上的 engine/version（及可选 capabilities 方言）解析 `AuditDialect` → Composer 按方言选段 → 写入 Dify 槽。

**不做**：按语言复制 Dify 应用；不向引擎 HTTP 拉取提示词正文；不把主模板下放到引擎。

---

## 1. 为何否决「引擎供给全文 prompt」

| 问题 | 说明 |
|---|---|
| 职责混杂 | 引擎深模块应是 AST/污点/调用图；LLM 散文编辑权绑在 SAST 发版上，迭代同频成本高 |
| 双写不消失 | 引擎 md + Composer 回落在迁移期仍双源；静态 prose 不值得开审 RPC |
| Java compat | 内嵌 JVM 无独立 Worker 时「权威在引擎」叙事落空 |
| 与已拍板纪律冲突 | 槽位方案明确：提示词归 skill/composer |

引擎与审计的真实耦合点是**机器契约**（签名方言、补码围栏、logicalId 前缀、引擎版本），不是整段自然语言规则。

---

## 2. 职责边界

| 层 | 拥有 | 不拥有 |
|---|---|---|
| **L1 Dify** | 审计状态机、16 字段、补码环 | 语言百科、主模板 |
| **L2 Backend Composer** | `language_spec` 全文、主模板、请求级漏洞技能 | 可执行污点规则 |
| **L3 扫描引擎** | evidence、调用图、`auditDialect` 机器字段 | LLM 提示词正文 |

---

## 3. 数据流

```
finding + call graph + FindingEvidence(engine, engineVersion)
        │
        ▼
CallChainCodeExtractor
  language = AuditLanguageResolver.detect(...)
  auditDialect = AuditDialectResolver.resolve(language, evidence)
        │
        ▼
HitDefectAuditOrchestrator（发节点 / 开审）
  LanguageSlotPolicy 灰度准入
  language_spec = LanguageSpecComposer.compose(auditDialect)   ★ 权威正文
  inputs.language / inputs.language_spec → Dify
  补码围栏 = ctx.supplementFence()  （来自方言）
```

可选增强（非开审热路径）：`GET /worker/v1/capabilities` 返回同构 `auditDialect`，供 Inspect / 运维观测与契约对拍；**审计热路径以 finding 证据 + 内置方言目录为准**，不依赖开审时再打 Worker。

---

## 4. `auditDialect` 契约

### 4.1 字段

| 字段 | 含义 | 示例 |
|---|---|---|
| `language` | 短码 | `go` / `java` / `php` |
| `engine` | 引擎码 | `GO_DEEP` / `JAVA_DEEP` |
| `engineVersion` | 引擎版本 | `go-deep-ast/0.3.0` |
| `signatureDialect` | 签名选段键 | `go-logical-v1` / `jni-v1` / `php-logical-v1` / `default-v1` |
| `supplementFence` | Markdown 围栏 | `go` / `java` / `php` |
| `logicalIdPrefix` | 逻辑签名前缀 | `go:`；Java 可为 null |

**禁止**携带 `languageSpec` / prompt 正文。

### 4.2 capabilities 落点

- Go：`go-analysis-worker` `GET /worker/v1/capabilities`
- Java：`java-analysis-worker` `GET /worker/v1/capabilities`（新增）
- fixture：`contracts/worker-v1/fixtures/capabilities-{go,java}.json`

### 4.3 backend 解析

`AuditDialectResolver`：language 短码 → 内置目录填 dialect；evidence.engine / engineVersion 补全观测字段。  
未知语言 → `default-v1` + 中立签名段。

`LanguageSpecComposer.compose(AuditDialect)`：按 `signatureDialect` 选 `SIGNATURE_SPEC_*`，再挂 `lang-*` 技能 `promptSection`。

---

## 5. 灰度与观测

沿用既有：

```properties
ai.audit.language-spec-in-inputs=false
ai.audit.language-slot-project-ids=
ai.audit.language-overrides=
```

日志建议：`language=… signatureDialect=… engine=… engineVersion=… promptSource=composer`。

---

## 6. 与槽位方案的关系

| 项 | 槽位方案原文 | 本文 |
|---|---|---|
| Dify 拓扑 | 一套 + 双槽 | **不变** |
| prose 权威源 | skills + Composer | **不变** |
| 「引擎不拥有 prompt」 | 全文禁止 | **修订为**：不拥有 prose；可声明 `auditDialect` |
| 发节点取提示词 | Composer | **不变**（按方言选段） |

---

## 7. 非目标

- 不实现 `GET /worker/v1/audit-prompt` 全文接口
- 不按语言复制 chatflow
- 不改 16 字段协议
- 不把漏洞类型技能下放到扫描引擎
