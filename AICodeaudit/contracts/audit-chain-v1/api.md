# audit-chain-v1 · 审计链契约

| 字段 | 值 |
|------|----|
| 版本 | v1（2026-09-24，S1/TODO-069 PR-3 引入） |
| Schema | `schema/audit-chain.schema.json`、`schema/chain-verdict.schema.json`（draft-07） |
| 黄金 | `fixtures/audit-chain.sample.json`、`fixtures/chain-verdict.sample.json` |
| 一致性测试 | `backend-scan-orch` `AuditChainContractConformanceTest`（JSON 树比对；`-Dcontract.update=true` 重生成黄金） |
| Java 载体 | `analysis.chain.model.AuditChain` / `ChainVerdict`（Jackson camelCase 序列化即本契约） |

## 用途

一个引擎全族的链路一等公民对外契约，三方共用一份：

1. **S2 链级审计输出**：LLM 输出的 `chains[]`/`verdicts[]` 元素即本契约（chainId 回填）；
2. **S3 图枚举**：`UnionGraphChainEnumerator` 的输出即本契约（含 coverage 硬义务）；
3. **S5 组装输出**：等价类折叠后的代表元链与继承判定。

## 不变量（破坏即 major 版本升级）

- `chainId = SHA-256(sinkRef + 归一化边序列)`，**行号不进身份**；sinkRef 一律取**链末节点规范键**（terminal 口径，TODO-153/PR-A）：`terminalKey` → 末边 `to` →（单节点）sink；同一条链跨来源（SAST 节点序列 / 图枚举 / LLM 结构化输出）归一化后 chainId 相同（INV-7）。
- `methodRef.identityKey`（可选）：引擎原生稳定键（worker v2 / JVM logicalId）；非空时优先于 `file#method(params)` 参与身份计算（只进身份不进展示）。
- `edges` 已归一化（自环剔除、环折叠；折叠留痕进 `backEdges`，不进身份）。
- `coverage` 在 GRAPH 枚举模式下缺失即校验失败（S5 验收口径）；BOUNDED 必须携带 boundKind。
- `ChainVerdict.REFUTED` 必须携带 `refuteReason` 与至少一条 `evidenceRefs`（枚举层/判定层拆分，母方案 KD4 逃生门；`AuditChainStoreService.attachVerdict` 落库时强制）。

## 生命周期

- 字段**只加不删**；枚举只增不改值。
- 模型有意变更时：同步 schema → `-Dcontract.update=true` 重生成黄金 → 两文件随同一 PR 评审提交。
