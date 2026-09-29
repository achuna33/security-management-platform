# S1 · 链级数据模型与链身份 Schema

| 字段 | 值 |
|------|----|
| 台账 | TODO-069 |
| Phase | 0（地基） |
| 依赖 | 无（全族第一个） |
| 承接 | INV-7（链身份归一化）、母方案 KD3/KD7 的数据层前提 |
| 状态 | Draft |
| 硬约束 | backend / backend-scan-orch 仅 JDK 8 |

## 1. Overview

为「一个引擎」全族定义**唯一**的链路数据模型：canonical method key、链归一化、chainId、等价类键、判定模型、边类型枚举，及其持久化。此后 SAST 链（节点序列）、图枚举结果、LLM 输出的链（结构化叙述）三者在进入比较/合并/落库前，都必须先过同一套归一化。**本方案不改变任何现有审计行为**——只加模型、归一化器、存储与读写 Service，链字段为空时系统表现与现状完全一致。

## 2. 背景与问题

- 现状 finding 是「点 + 证据」：`SecurityAgentCandidate`（module/ruleKey/ruleVersion/fingerprint/…/evidenceJson）与 `FindingEvidencePersistenceService` 的证据明细，都没有「到该 sink 的调用链全集」这个一等公民。
- SAST 各引擎的链表示各异（节点序列、路径列表、taint 步骤），LLM 输出倾向叙述性路径。没有 canonical 形态，INV-4 的「⊇ 比较」无从计算（母方案 KD3 第三条反对理由）。

## 3. Goals / Non-Goals

**Goals**
- G1 canonical 模型：`AuditChain` / `AuditChainEdge` / `ChainVerdict`（Java 模型 + JSON Schema 双形态）。
- G2 归一化与身份：`ChainNormalizer`（环折叠、自环剔除、方法键归一）、chainId、等价类键的**单一实现**。
- G3 持久化：链级明细落库（关系库），finding 1—N chains 关联；存量 finding 无链不炸。
- G4 存量回放门槛：用 Java/PHP/C# 三引擎真实 finding 链回放归一化，作为验收硬指标。

**Non-Goals**
- 不做 Neo4j 图侧建模（S3）。
- 不改 prompt/输出契约（S2）。
- 不做 UI 展示（随 S2 一并出最小展示）。

## 4. 设计

### 4.1 数据模型（新增包 `backend-scan-orch/.../analysis/chain/model/`）

```java
// 方法引用：全族唯一身份键 = file#method(参数类型列表)
// file 用仓库相对路径 + 大小写归一（Windows/大小写敏感文件系统差异）
MethodRef { String file; String method; List<String> paramTypes; int line; }

AuditChainEdge {
    MethodRef from; MethodRef to;
    EdgeKind kind;        // STATIC_CALL/DYNAMIC_DISPATCH/REFLECTION/ROUTE_BINDING/
                          // CALLBACK_REG/STORAGE_MEDIATED/EVAL_INCLUDE/AGENT_INFERRED
    EdgeOrigin origin;    // SAST_SEEDED / LLM_PROPOSED
    EvidenceRef evidence; // file:line + snippet hash；SAST_SEEDED 可为规则内证
}

AuditChain {
    String chainId;             // hash(sinkRef + 归一化边序列)，跨来源稳定
    MethodRef sink; String ruleKey; String ruleVersion;
    List<AuditChainEdge> edges; // 入口→sink 有序
    EntryPoint entry;           // type: HTTP_ROUTE/MQ_LISTENER/CRON/CLI/RPC/INTERNAL/UNKNOWN + ref
    String eqClassKey;          // hash(入口族 + sanitizer 集 + sinkRef)
    CoverageNote coverage;      // COMPLETE / BOUNDED(reason, bound)
    ChainSource source;         // SAST / LLM / HYBRID
}

ChainVerdict {
    String chainId; Verdict verdict;   // CONFIRMED / REFUTED / INCONCLUSIVE
    RefuteReason refuteReason;         // SANITIZER_ON_ALL_PATHS/UNREACHABLE_ENTRY/TAINT_LOSS/OTHER
    List<EvidenceRef> evidenceRefs;    // 否决必须引用证据（KD4 逃生门的字段化）
    String note;                       // 模型自由叙述（人读）
}
```

### 4.2 归一化规则（`ChainNormalizer`，唯一实现点）

1. 方法键归一：参数类型去掉包名前缀歧义（同名短名冲突时保留全限定）、泛型擦除、可变参数折叠为数组。
2. 路径归一：重复节点折叠为回边标记（`A→B→C→B→D` 归一为 `A→B→C→D` + backEdge 记录）；自环剔除；等价但顺序无关的并行调用保持字典序稳定输出。
3. chainId = SHA-256(sinkRef ‖ 逐边归一化键)，**不含**行号（行号随版本漂移，进证据不进身份）；行号变化只导致证据刷新，不导致「链消失」。
4. 等价类键 = hash(入口族 type + 入口 ref 前缀族, sanitizer 集合 id 集合, sinkRef)。sanitizer 集来自引擎已识别的净化点（复用各引擎净化器标记，不新增识别逻辑）。

### 4.3 持久化（`analysis/chain/store/`）

- 新表（DDL 草案，实施 PR 对齐既有 schema 约定）：
  - `audit_chain`：id, chain_id, finding_id(FK), sink_ref, rule_key, rule_version, entry_type, entry_ref, eq_class_key, coverage_json, source, created_at
  - `audit_chain_edge`：chain_pk(FK), seq, from_ref, to_ref, kind, origin, evidence_json
  - `audit_chain_verdict`：chain_pk(FK), verdict, refute_reason, evidence_refs_json, note, model, created_at
- 读写 Service：`AuditChainStoreService`（写：按 finding 幂等 upsert，chain_id 冲突时取证据更全者；读：按 finding / 按 sink / 按 eq_class）。
- `FindingEvidencePersistenceService` 增加链级明细挂载点（finding 证据 → chains 摘要），不动其现有证据结构。
- 兼容：存量 finding 无链 → 查询返回空集合；所有消费方（报告、运营页）对空集合走现状渲染。

### 4.4 JSON Schema（对外契约形态）

`contracts/` 下新增 `audit-chain.schema.json`（S2 的 LLM 输出、S3 的枚举输出、S5 的组装输出共用），字段与 4.1 一一对应；S2 起所有跨进程传递必须通过 schema 校验。

## 5. 实施顺序（PR 拆分）

- **PR-1**：model + ChainNormalizer + 单测（归一化矩阵：同链异构表示 → 同 chainId；异链 → 异 chainId；行号漂移 → 同 chainId）。
- **PR-2**：DDL + AuditChainStoreService + FindingEvidencePersistenceService 挂载 + 存量兼容测试。
- **PR-3**：audit-chain.schema.json + 三方适配器骨架（SAST 节点序列 → AuditChain；先做 Java Deep 与 PHP 两个引擎，C# 随验证补齐）。

## 6. 验收标准

- [ ] INV-7 归一化单测全绿：SAST 节点序列、图枚举路径、LLM 结构化输出三种输入，表示同一条链时 chainId 相同。
- [ ] 存量回放：Java/PHP/C# 各 ≥20 条真实 finding 链回放归一化零异常、chainId 稳定（同输入重放 id 不变）。
- [ ] 空 chains 的 finding 在报告页、漏洞运营页表现与现状一致（回归通过）。
- [ ] JDK 8 编译通过（backend、backend-scan-orch）。
- [ ] 台账回写 TODO-069。

## 7. 风险与对策

| 风险 | 对策 |
|------|------|
| 方法键归一化与某引擎表示对不齐（如 PHP 数组形参、C# 命名参数） | PR-3 适配器逐引擎验证；归一化器保留引擎级钩子（engine codec），钩子内差异不上泄到 chainId |
| chainId 不含行号导致「同一链不同证据」合并争议 | 证据合并取并集、时间戳最新；chainPk 与 chainId 分离，证据演进不破坏身份 |
| 等价类键中 sanitizer 集不可得（部分引擎无净化标记） | 该维度置 `UNKNOWN` 并计入类键；宁可类多（多审代表元）不可类错（漏审等价类） |

## 8. 关联

- 母方案：`docs/SAST与LLM一体化审计引擎目标方案.md` §4 KD3/KD7、§5 INV-7。
- 后继：S2（输出契约消费本模型）、S3（图侧节点身份对齐 4.2-1）。
