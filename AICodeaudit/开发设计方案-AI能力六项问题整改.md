# AI 能力六项问题整改开发方案

| 字段 | 值 |
|------|----|
| 文档标题 | AI 能力六项问题整改开发方案（双流统一 / 覆盖诚实 / 双引擎互证 / 评测基线 / 范围移交 / 断链治理） |
| 日期 | 2026-10-20 |
| 状态 | 评审通过（2026-10-21）；已登记台账 TODO-159~164（见 §12），开工顺序 A1→A2 |
| 主工程 | `AICodeaudit/` |
| 关联文档 | `docs/SAST与LLM一体化审计引擎目标方案.md`（母方案）、`docs/一个引擎分方案/00-总览与拆分.md`（S1~S10）、`AICodeaudit/benchmark-precision-recall-基线实施方案.md`（TODO-076）、`AICodeaudit/自建Agent体系设计开发方案.md`、`docs/AI审计问题待办处理.md`（P11 口径等）、`contracts/feature-flags.md` |
| 复用的既有开关 | `ai.audit.plan-enabled`、`ai.audit.chain-fusion-mode`、`ai.audit.agent-runtime`、`ai.audit.chain-enum-source` 等（见 §7） |
| 总估算 | 约 48–63 人日；1.5 人并行 ≈ 9–11 周（不含模型采购/额度等待） |

> **一句话**：本方案不改引擎架构，而是把已有 S1~S10、链融合（TODO-153）、基准（TODO-076）按“六项能力问题”重新排期收口，并补三处缺口——**单一 finding 契约（含 source）、巡检覆盖可证伪声明、双引擎互证**——再按“先统一、再测量、后扩范围”的顺序打开范围定义权移交与断链治理。

---

## 0. 结论先行

| 问题 | 工作包 | 交付物 | 默认开关 | 估算 |
|------|--------|--------|----------|------|
| P1 两条发现路径分治（已有二值 source，缺 HYBRID/合并/下游维度） | **A1 发现来源三值化与跨引擎合并** | 复用 `discoverySource` 扩 `HYBRID` + 链身份级合并 + 台账/导出/统计维度（无 DDL） | `ai.audit.cross-stream-merge-enabled`（false→试点开） | 5–7 人日 |
| P2 覆盖声明不可证伪（原因/界缺失、两套口径） | **A2 覆盖口径统一与预算硬绑定** | `PARTIAL + bound{reason,界}` 结构化扩展 + 预算触顶硬绑定 + 报告/导出强制声明 | `ai.audit.scope-report-enabled`（false→灰度） | 4–6 人日 |
| P3 双引擎互证不闭环 | **A5 双引擎互证（LLM 源复核策略 + SAST 传感器 + hybrid）** | LLM 源专用上下文/证据策略 + `run_sast_rules` 传感器 + hybrid 合并与冲突队列 | `ai.audit.crosscheck-mode=OFF\|SAMPLE\|FULL`（默认 OFF） | 8–10 人日 |
| P4 发现质量无基线 | **A4 评测基线与 CI 门禁** | `baseline.json` + CI 基准 job + LLM record/replay + 多语言种子语料 | 不适用（测试基建，`ai.audit.benchmark-replay=true` 仅测试） | 12–16 人日 |
| P5 范围定义权仍在 SAST | **A3 计划器真跑（S6 收口）** | `plan-enabled` 试点 + 六源真项目验证 + `LLM_FINDING` 源 | `ai.audit.plan-enabled`（false→试点开） | 6–8 人日 |
| P6 结构性断链 | **A6 断链桥接与量化治理** | 桥接规则包（反射/路由/回调/MQ）+ 断链率指标 + SHADOW→ENFORCE 观察 | `ai.audit.chain-bridge-enabled`（false） | 12–18 人日 |

**路线**：M0 环境与口径冻结 → M1（A1+A2 统一与诚实）→ M2（A4 测量 + A3 试点）→ M3（A5 互证 + A6 断链）→ M4 母方案 TODO-078 收口评审。

---

## 1. 问题定义与现状证据

> 判定标准：只把“代码/开关/文档可核对”的差异算问题；已在其他台账推进的事项不重复立项，只引用。

### P1 两条 AI 发现路径分治（已有二值 source，缺三值与合并）

- **现状（先纠正）**：发现来源**已经有了**——`Vulnerability.discoverySource`（`discovery_source`，空视为 SAST），落库时按引擎白名单派生（`FindingEvidencePersistenceService`：`AnalysisEngineCodes.isSastEngine` → `SAST`，`AI_MEM` 等 AI 通道 → `LLM`，单测 `discoverySourceFollowsSastWhitelistNotAiBlacklist`），缺陷审计台账也有「来源」列（`DefectAudit.tsx`）与默认值兜底（`DefectController`）。
- **真正的缺口**：
  1. **没有 `HYBRID`**：同一 sink 被 SAST 与巡检同时命中时会留下两条独立行，链身份级合并缺失（现有只有 TODO-066 的末端指纹 dedup 兜底），双证据无法叠加；
  2. **下游维度不全**：`discoverySource` 主要出现在缺陷审计页；漏洞台账列表/导出/统计/报告没有按来源出维度，无法回答“巡检发现了多少、被复核否了多少”；
  3. **口径未按来源区分**：置信度词表、覆盖声明、评测指标没有“按来源”的双口径，导致 SAST 与 LLM 的精度/召回混算。
- **后果**：S1~S10 的 G3「单一 finding 契约」只完成了“二值标注”，没有完成“一条流”；对外报告无法按来源声明能力边界。

### P2 覆盖声明不可证伪（原因/界缺失、两套口径）

- **现状（比“没有覆盖信息”更准确）**：巡检的结构化覆盖摘要**已经存在**——`AuditSummaryValidator` 校验 `status ∈ {COMPLETE, PARTIAL}`、`inventory/coverage` 计数、`unresolved/exclusions/limitations/reviewPasses/passLedger`；引擎按 `AnalysisCompleteness.COMPLETE/PARTIAL` 落 `analysis_runs.audit_summary_json`，未闭合时发 `AI_MEM_COVERAGE_MISSING/PARTIAL` 告警（`AiMemStaticAnalysisEngine`），前端任务详情也有状态 Tag（`AuditTasks.tsx`）。
- **真正的缺口有三处**：
  1. **原因与界缺失**：`PARTIAL` 不区分“预算触顶（文件数/轮次/token/时间）”与“模型自报未闭合”，也没有结构化的 `bound`（读了多少/漏了多少/上限多少），无法对外解释“为什么只审了一部分”；
  2. **COMPLETE 未与预算硬绑定**：`status` 由模型在 `auditSummary` 中自报 + 结构校验，**未校验运行期预算是否触顶**，理论上可自报 COMPLETE；
  3. **两套覆盖口径并存**：批次侧 S7 `CoverageLedger`（单元/深度/跳过原因）与巡检侧 `auditSummary`（文件/入口/分支/链）互不对应，项目级报告没有统一的覆盖声明；报告/导出也不强制携带。
- **后果**：对外“AI 巡检过这个项目”仍不可证伪；大仓库必然漏检，但用户/销售/报告无法区分“没洞”与“没看”。违背仓库既有的引擎诚实度纪律（不得宣称未实现的高精度，“部分失败勿伪装零漏洞”）。

### P3 双引擎互证不闭环

- **现状**：两条流在数据层同一张 `vulnerabilities` 表，`batchAudit` 的候选是项目全量漏洞（`selectCandidates` 只按可信度/范围过滤），因此**巡检 finding 若落在候选阈值内，会被批量审计“顺带”复核一次**——但这是退化路径而非设计：
  1. LLM 源单元无调用链，`materializePaths` 走 `syntheticVariant`（整漏洞单路径）兜底；批量审计的上下文策略（FULL_ONCE / SEGMENTED / SCA）围绕 SAST 链设计，**LLM 源单元没有专用的证据投递策略**，复核质量未定义、未度量；
  2. 反方向完全缺失：SAST 结果没有作为巡检传感器（母方案 KD2 规划的 `run_sast_rules(scope)` / `query_call_graph` 尚未实现，巡检现有工具只有 `read/grep/find/audit_pass/submit_findings`）；
  3. 同 sink 双源命中不产生 `HYBRID`，证据不叠加，冲突（一方报一方否）无处理队列；复核结论也不回标来源，无法统计“巡检发现被复核后有多少被否”。
- **后果**：巡检的语义发现与 SAST 的证据锚点无法互相校准；误报/漏报各自背锅；交叉复核的成本与收益无法评估。

### P4 发现质量无量化基线

- **现状**：OWASP Benchmark 198 例分层样本 + `expectedresults-1.2.csv` 已入库（`backend-scan-orch/src/test/resources/benchmark/`），`BenchmarkMetrics`、`BenchmarkExpectedResults`、`RegexSinkBenchmarkRunnerTest`、`/api/ai-audit/benchmark/latest`、`BenchmarkReport.tsx` 已有；但**缺三样**：`baseline.json` golden、CI 门禁 job、LLM 场景的 record/replay 夹具（真跑依赖实时模型，非确定性）。
- **后果**：TODO-076 的 G5「自由巡检 vs 守门人的召回差」无法落档；对外无一个可引用的 precision/recall 数字；每次优化只能靠个案实证（buildadmin 对比等）。

### P5 范围定义权仍在 SAST

- **现状**：S6 计划器代码已深接线（`AuditPlan/AuditPlanUnit`、六源 `SAST_FINDING / ENTRYPOINT / TRUST_BOUNDARY / CALLGRAPH_NEIGHBORHOOD / HIGH_RISK_HEURISTIC / INCREMENTAL_DIFF`、INV-1 守门、计划页），但 `ai.audit.plan-enabled` 默认 `false`、`plan-mode=SAST_ONLY`；TODO-074 残留写明“SAST_ONLY 真批等价冒烟 + STRUCTURED 真项目六源验证”仍卡环境门槛。
- **后果**：母方案 G1「范围倒置」未生效，召回上限仍由 SAST 候选生成决定；巡检发现（`LLM` 来源）也没有进入计划单元的枚举。

### P6 结构性断链

- **现状**：母方案 §2.2 病根 2 列出的断链类型（接口多态分发、反射、框架路由、事件回调、MQ/定时入口、存储介质中转、PHP include/eval）仍在；边类型枚举已预留 `REFLECTION / ROUTE_BINDING / CALLBACK_REG / STORAGE_MEDIATED / EVAL_INCLUDE / AGENT_INFERRED`，链融合 `ai.audit.chain-fusion-mode` 默认 `SHADOW`（TODO-153 PR-D），但**没有按边类型的桥接规则包，也没有断链率指标**。
- **后果**：模型提不出边的地方仍然断，链级漏报不可量化；SHADOW 永远无法转 ENFORCE。

---

## 2. 目标与非目标

### Goals

- **G-1（单一契约）**：所有发现（SAST / 巡检 / 混合）走一条 finding 流，带 `source`，下游（漏洞运营、报告、导出、统计）不区分引擎。
- **G-2（可证伪覆盖）**：任何“AI 审过”都必须带 `COMPLETE` 或 `PARTIAL + bound{reason, 界}`，否则不得出现在报告/对客材料。
- **G-3（双向互证）**：巡检发现能被批量审计复核；SAST 结果能作为巡检传感器；同 sink 双源产出 `HYBRID` 并保留双证据。
- **G-4（可复现评测）**：基准可在 CI 重跑且结果可复现（离线口径确定性 + LLM 口径 record/replay），阈值回退即红。
- **G-5（范围移交）**：试点项目上 `plan-enabled` 打开，六源真项目验证通过，`LLM_FINDING` 进入计划枚举，SAST 降格为必选传感器。
- **G-6（断链可量化）**：断链率成为项目级指标，按边类型分批治理并有基线对照。

### Non-Goals

- 不重写 SAST / 污点引擎；不做多模型投票、在线学习、自动修洞。
- 不恢复 RAG（自建 Agent 方案已定本期暂停）。
- 不在本方案内承诺对外精度数字——本方案只交付“能测量”，数字以基准报告为准。
- 不替换既有 S1~S10 的设计；本方案只做收口、补缺、排期（§12 明确映射）。
- 不改变 P11 三值终局口径（另项待业务确认；本方案的 `source` 与结论枚举正交）。

---

## 3. 统一不变量（本方案新增，验收以机器可检验为准）

| 编号 | 不变量 | 检验方式 |
|------|--------|----------|
| INV-A1 | 每条 finding 的 `discoverySource ∈ {SAST, LLM, HYBRID}`（空值按 SAST）；`HYBRID` 只能由合并服务写入 | 契约测试 + 合并单测 + 存量分布统计 |
| INV-A2 | “已覆盖”只在 `COMPLETE` 下成立；`PARTIAL` 必须带 `bound.reason` 与界（文件数/轮次/token/时间），且出现在报告 | 预算触顶构造用例 + 报告渲染断言 |
| INV-A3 | 巡检/审计的运行产物可离线复现：记录 `model id + snapshot id + response hash`，replay 夹具命中则结果一致 | record/replay 测试（byte-identical） |
| INV-A4 | 交叉复核不得降低 SAST 必选处置：`mandatory` 单元处置率仍 100% | INV-1 守门 + 计划页断言 |
| INV-A5 | 断链修复必须带证据（`re-grep` 可复核），不得模型自述 | S4 边级证据守门 + 负例测试 |
| INV-A6 | 双流合并幂等：同输入重复合并结果不变，且不丢原 finding 指纹 | 幂等单测 + 指纹集对拍 |

---

## 4. 路线与依赖

```
M0 环境与口径（1 周）
  ├─ 模型可用性/额度/快照机制；基准语料标注人力；flag 盘点；台账登记
  ▼
M1 A1 单一契约 ──► A2 覆盖声明            （统一与诚实：先让"是什么/审了多少"可描述）
  │                    │
  ▼                    ▼
M2 A4 评测基线（并行可行）  A3 计划器试点   （测量与移交：先能测，再敢扩）
  │                    │
  ▼                    ▼
M3 A5 双引擎互证  ──►  A6 断链桥接        （扩张：互证与断链，均以 A1/A2 为前置）
  ▼
M4 母方案 TODO-078 收口评审（G5 召回差落档，正负都收）
```

**为什么这个顺序**：

1. 没有 `source` 与覆盖声明，A4 的指标算不清（P1/P2 是测量前置）；
2. 评测基线（A4）不依赖 A1，可提前并行，用来给 A3/A5/A6 提供“是否变好”的裁判；
3. A5 互证本质是“扩大 LLM 源单元处置 + 引入 SAST 传感器”，必须等 A1 契约与 A3 计划枚举就位，否则只是把两套流再复制一遍；
4. A6 断链桥接会引入新的边与链，必须等 S3/S4/S5 稳定 + 基准可量化，否则“修断链”无法证明不降精度。

---

## 5. 工作包详解

### A1 发现来源三值化与跨引擎合并

**解决**：P1。**前置**：无（可最先开工）。**边界**：复用既有 `discoverySource`，**不新增列、不做 DDL**；只补三值、合并、下游维度。

**设计要点**

1. **枚举扩展**：`discoverySource ∈ {SAST, LLM, HYBRID}`（列已是 VARCHAR，容量足够，无需迁移）；`HYBRID` **只能由合并服务写入**，引擎侧仍只产出 `SAST`/`LLM`；空值语义保持“视为 SAST”（不破坏存量）。
2. **跨引擎合并规则**（复用 S1 链身份）：同项目内 `sinkRef（file#method + 参数签名）` 相同视为同一候选；`chainId` 相同 → 合并（证据取并集，`discoverySource=HYBRID`）；同 sink 不同链 → `VARIANT_OF`（保留两条、台账折叠展示）；无链 → 按 `file+line+sink` 指纹合并。
3. **下游维度补全**：漏洞台账列表/导出/统计/报告增加 `discoverySource` 过滤与列（`DefectAudit` 已有列复用）；`BenchmarkReport`、批次报告按来源出双口径（`bySource` 已存在于 eval 口径，复用）。
4. **置信度与覆盖口径分离**：置信度词表继续用统一刻度（TODO-060 已规划跨引擎对齐），但统计与报告分来源展示，避免 SAST/LLM 混算。
5. 合并是**写入/查询层规则**，不改引擎产出；先做“可读统计”，再开合并开关。

**改动清单**

- 后端：合并服务（建议 `analysis/merge/FindingMergeService`，依赖 S1 的 `ChainIdentity`）；`VulnerabilityServiceImpl`（写 `HYBRID`/保序）；`FindingEvidencePersistenceService`（保持二值派生，注释明确 HYBRID 只由合并写）；`VulnerabilityController`/导出/统计接口增加 `discoverySource` 过滤与列；`BenchmarkReportController` 按来源双口径。
- 前端：`ProjectVulnerabilityList.tsx` / `Vulnerabilities.tsx` 加「来源」列与筛选（`DefectAudit` 已有列对齐样式）；报告/导出来源维度。
- 契约：`contracts/feature-flags.md` 登记 `ai.audit.cross-stream-merge-enabled`；`VulnerabilityDTO` 契约测试锁定“旧字段不变、来源值只增”。
- 文档：README「AI 两大作用」补一句“巡检发现与 SAST 发现同流，来源可查”。

**验收标准**

1. 字段核对：确认 `discovery_source` 已存在（VARCHAR + 默认空=SAST），**无 DDL**；存量行来源分布可统计。
2. 构造同项目 SAST + AI_MEM 双源同 sink：合并为 1 行 `HYBRID`，证据叠加、指纹集不丢；不同链保留 `VARIANT_OF` 折叠展示。
3. 合并幂等：同输入重复执行，行数与指纹集不变（INV-A6）。
4. 下游：漏洞台账/导出/统计/报告均含来源维度且数值一致；旧 API 响应字段兼容。
5. 前端类型检查 + build 通过。

**估算**：5–7 人日。**风险**：合并误并 → 只做「同 sink 且同 chainId」的保守合并，`VARIANT_OF` 只折叠不合并数据；空值语义被误改 → 统一走 `resolveDiscoverySource()` 兜底。回滚 = 关 `cross-stream-merge-enabled`，`HYBRID` 行保留但只展示不合并。

---

### A2 覆盖口径统一与预算硬绑定

**解决**：P2。**前置**：无（A1 可并行，不阻塞）。**边界**：不重造覆盖体系——扩展既有 `auditSummary` / `AuditSummaryValidator` / `AnalysisCompleteness`，只补“原因与界、预算硬绑定、报告强制、两套口径对齐”。

**设计要点**

1. **schema 向后兼容扩展**：`auditSummary.status` 保持 `COMPLETE | PARTIAL`（不改既有枚举，避免前端/消费方破坏）；新增 `auditSummary.bound = { reason: BUDGET_FILES|BUDGET_TURNS|BUDGET_TOKENS|BUDGET_TIME|MODEL_SELF_PARTIAL, limit, used, filesConsidered, filesRead, filesSkipped, passesClosed, passesTotal }`；validator 对 `PARTIAL` **强制** bound（缺失即结构错误，回落 `AI_MEM_COVERAGE_MISSING` 告警口径）。
2. **预算硬绑定**：引擎收束时用 `AiMemRunContext`（token/时间）与 `AiMemEngineProperties`（files/turns）判定是否触顶；触顶则强制写 `PARTIAL + bound.reason`，**覆盖模型自报的 COMPLETE**。`COMPLETE` 的授予条件收紧为：passLedger 全关闭 + 预算未触顶 + validator 通过。
3. **两套口径对齐**：项目/批次报告分两段呈现——运行级 scope（`auditSummary`）+ 批次级台账（`CoverageLedger`）；`CoverageLedger.SkipReason`（`BUDGET_SAMPLE_UNSELECTED / BUDGET_DIFF_ONLY / CONTEXT_OVERFLOW / ENGINE_ERROR / SUPERSET_VIOLATION_HOLD`）与 `bound.reason` 建映射表，报告只读这两段，不做自由文本。
4. **出口强制**：批次报告、导出、任务详情、`/api/ai-audit/benchmark/latest` 均带 scope；无 scope 的旧任务显示「未声明覆盖（历史数据）」，**不得**显示为 COMPLETE。
5. **前端**：`AuditTasks.tsx` 现有状态 Tag 升级为「覆盖卡」（状态 + 原因 + 界 + 漏读/未闭合清单）；`AuditPlan.tsx` 的覆盖环与巡检 scope 分栏展示。

**改动清单**

- 后端：`AuditSummaryValidator`（bound 校验 + PARTIAL 强制）、`AiMemStaticAnalysisEngine`（预算触顶判定与覆盖写入）、`AiMemLlmAuditor`/`PiAgentAuditor`（透传 run context 预算）、`CoverageLedger`（reason 映射）、批次报告/导出服务、`BenchmarkReportController`（scope 透出）。
- 前端：`AuditTasks.tsx` 覆盖卡、`AgentRecords.tsx` 覆盖摘要、报告模板。
- 配置：`ai.audit.scope-report-enabled`（默认 false，灰度；关闭时展示等价现状，字段照写）。
- 文档：§10 口径模板；`docs/default-engine-quality-baseline.md` 增补覆盖基线。

**验收标准**

1. 三类用例：预算未触顶正常收束（`COMPLETE`）、`max-files` 触顶（`PARTIAL + BUDGET_FILES`）、模型自报未闭合（`PARTIAL + MODEL_SELF_PARTIAL`），断言 bound 字段完整且 validator 通过。
2. 对抗用例：预算触顶但模型自报 `COMPLETE` → 落库必须为 `PARTIAL`（INV-A2）。
3. 报告/导出/任务详情在 `PARTIAL` 时强制渲染原因与界，缺失即测试红。
4. 旧数据兼容：无 scope 的历史任务显示「未声明覆盖」，不得显示 `COMPLETE`。
5. 前端 `tsc` 0 错 + build 通过。

**估算**：4–6 人日。**风险**：schema 扩展影响 validator 既有消费方 → 新字段可选 + 先兼容读取；`status` 语义不变避免前端破坏。回滚 = 关开关（字段照写、展示回退）。

---

### A3 计划器真跑（S6 收口）

**解决**：P5。**前置**：A1（source）；A2 建议先完成（覆盖台账联动）。**范围边界**：只做 TODO-074 残留的“真批验证 + LLM 源接入”，不重做计划器设计。

**设计要点**

1. **真批等价冒烟**：`plan-enabled=true` + `plan-mode=SAST_ONLY`，在 1 个 Java 试点项目跑批，与现状（开关关闭）同输入对拍：批次结论、处置率、失败数一致（等价构造保证的现实验证）。
2. **六源真项目验证**：`plan-mode=STRUCTURED` 试点 2 个项目（建议 1 Java + 1 PHP/Go），验证 `mandatory` 处置率 100%、`INV-2 来源 ≥2 类`、计划页可查、批末覆盖报告完整；记录成本增量。
3. **LLM 源接入**：`AuditPlanOrigin` 增加 `LLM_FINDING`（巡检 finding 作为计划单元，非 mandatory）；计划单元到审计单元的映射沿用 `AuditBatchPlanCoordinator`；`LLM_FINDING` 单元在 A5 才接复核策略，本期只保证“枚举与台账可见”。
4. **回退**：`plan-mode=SAST_ONLY` 是等价回退；`plan-enabled=false` 是总回退；两者都要在试点记录里实测。

**改动清单**

- 后端：`AuditPlanOrigin`（+`LLM_FINDING`）、`AuditPlanSynthesizer`（LLM 源从 `vulnerabilities` 表 `discovery_source='LLM'` 取）、`AuditPlanService`、`HitDefectAuditOrchestrator` 接线回归；错误码复用现有 `PLAN_MANDATORY_INCOMPLETE`。
- 前端：`AuditPlan.tsx` 增加来源列（六源 + LLM）与筛选。
- 配置：`ai.audit.plan-enabled`（试点项目开）、`plan-mode`（SAST_ONLY 默认）。
- 文档：TODO-074 回写 + 试点记录落 `AICodeaudit/docs/`。

**验收标准**

1. SAST_ONLY 等价对拍：试点项目批次结果差异 = 0（结论/处置/失败数）。
2. STRUCTURED：`mandatory` 处置率 100%，来源 ≥2 类，计划页与覆盖报告数据一致。
3. 回退演练：关开关后同批结果与现状一致。
4. 回归：`HitDefectAuditOrchestratorCandidateTest` 等既有批次测试全绿。

**估算**：6–8 人日（主要成本是环境与对拍）。**风险**：真项目环境不稳 → 用固定制品快照 + 记录任务 ID；打开计划器可能提高批次失败率 → 先灰度、INV-1 守门、失败不置完成。

---

### A4 评测基线与 CI 门禁

> **实施权威指向（2026-10-23 合并裁决）**：本节为 A4 的需求定义与验收权威；实施细节（runner/夹具/批次/CI 接入/风险）以 `AICodeaudit/benchmark-precision-recall-基线实施方案.md` 为**实施母方案**（已并入本节 LLM 口径并更新实施现状：PR-A 已完成、PR-B 半完成，批次重排为 PR-B'~E），两文互引不另立口径。

**解决**：P4。**前置**：M0 模型环境；否则只能做离线口径。**范围**：不重写 benchmark 方案，落地其 PR-B 后半与 PR-C，并补 LLM 口径。

**设计要点**

1. **离线确定性基准**：`benchmark/baseline.json`（按 category 的 precision/recall/F1 + confusion matrix + 样本清单哈希）入库；`RegexSinkBenchmarkRunnerTest` 产出与 baseline 比对；新增 CI job（见 §9），阈值回退红。
2. **LLM 口径 record/replay**：为巡检/审计的模型调用加录制层（`AuditLlmClient` 装饰器，录制 `request hash → response` 到测试夹具，含 `model id + snapshot id`）；replay 命中时离线跑 GATEKEEPER vs PLAN+ROAM ×3 遍四指标（召回/误报/超集合规/成本），保证同夹具结果一致（INV-A3）。
3. **多语言种子语料**：Java（OWASP 198 例已有）、Go / PHP / Node 各 ≥15 例人工标注（含规则外类别：业务逻辑、框架误用、越权），`labels.schema` 已有 `source` 字段区分规则同源/独立；语料入库与标注 SOP 落文档。
4. **报告**：`BenchmarkReport.tsx` 增加“巡检 vs 守门人”对比、scope 口径、样本版本；数字可导出 JSON；对外材料只能引用报告页数字（§10）。
5. **环境门槛处理**：模型额度/中转站不稳定时，离线口径（1、2 的 replay）仍能在 CI 跑；live 冒烟降为周级任务，不作为放量门槛（与 AI 技能引擎分离方案的 record/replay 主口径一致）。

**改动清单**

- 测试基建：`backend-scan-orch/src/test/.../benchmark/`（runner + baseline 比对）、replay 夹具目录、`scripts/`（如已有 runner 脚本则扩展）。
- 后端：`BenchmarkMetrics` 扩展四指标落档；`BenchmarkReportController` 增加 scope/模式维度；`AuditLlmClient` 录制装饰器（测试 profile 专用，禁止在生产开启）。
- CI：`.github/workflows/ci.yml` 新增 `benchmark-regression` job（离线口径，PR 必跑）；`nightly-benchmark.yml`（live 冒烟，可选）。
- 配置：`ai.audit.benchmark-replay`（仅测试 profile）。
- 文档：`benchmark-precision-recall-基线实施方案.md` 状态更新；语料标注 SOP。

**验收标准**

1. CI 上 baseline 回退用例可复现红（构造一次改低阈值/改坏规则的提交验证门禁有效）。
2. replay 夹具下同输入两次运行结果字节级一致（INV-A3）。
3. 四指标报告页可导出 JSON，数字与 CI 产物一致；G5 召回差**正负都落档**。
4. 多语言种子语料抽检：标注一致性（双人复核）≥ 95%；规则外类别占比 ≥30%。
5. 基准 job 单次耗时可控（目标 <15 分钟离线口径）。

**估算**：12–16 人日（语料标注占 4–6）。**风险**：模型快照不可得 → 先用 replay 夹具（录制一次即可）；语料与规则同源偏差 → 规则外类别 + 独立标注 + 双口径 bySource；回滚：CI job 设 `continue-on-error` 观察期后再转硬门禁。

---

### A5 双引擎互证

**解决**：P3。**前置**：A1（source/合并基础）、A3（`LLM_FINDING` 枚举）、A4（测量裁判）。

**设计要点**

1. **方向一：LLM 源单元专用复核策略**（把“顺带发生”变成契约）。`source=LLM` 单元在审计目标上标注来源；无链单元走 `evidence-only` 上下文策略（复用 SCA/证据投递：file+line+证据摘要+覆盖事实；不伪造链、`{CodeBlocks}` 允许为空），输出 `CONFIRMED / REFUTED / INCONCLUSIVE`；结论写 finding 级处置，`ai_audit_log` 记 `recheck_of_llm_finding`。抽样：`ai.audit.crosscheck-mode=SAMPLE`（默认 OFF，试点 0.2），仅复核 `CANDIDATE`、`INCONCLUSIVE` 优先。
2. **方向二：SAST 传感器下沉到巡检**。实现 `run_sast_rules(scope)` 与 `get_finding(id)` 两个**只读**工具（巡检工具集新增；AI_MEM 当前不挂 `UnitScopedTools`，需按同一语义新增作用域白名单 + `SCOPE_DENIED` 留痕，禁止写盘/写库/HTTP 自调用），让巡检在审计单元内引用 SAST 行号/规则/污点摘要作为证据锚点。
3. **hybrid 合并与冲突队列**。同 sink（S1 链身份或 `file+line+sink` 指纹）双源命中 → 一条 finding、`source=HYBRID`、证据叠加（SAST 证据 + LLM 说明）；冲突（SAST 报/LLM 否或反之）**不自动否决**，进人工复核队列并保留双方理由。
4. **成本闸**。复用 `CoverageLedger` 预算与 `DepthSuggestion` 分层；互证不得突破批次 token 预算；`FULL` 仅限小项目或显式选择。

**改动清单**

- 后端：`PiAgentTools`（+`run_sast_rules`/`get_finding`，只读 + scope guard + receipt，schema 与 `audit_pass` 同一门禁）、`AgentToolbox` 注册、巡检提示词/技能包更新。
- 审计侧：`HitDefectAuditOrchestrator` / 新增 `EvidenceOnlyAuditStrategy`（LLM 源上下文）、`AuditTarget` 加 source 标记、`crosscheck` 抽样与预算接线、hybrid 合并（A1 服务扩展）、冲突队列（复用漏洞运营状态/筛选）。
- 配置：`ai.audit.crosscheck-mode`、`ai.audit.crosscheck-sample-rate`；`contracts/feature-flags.md` 登记。
- 前端：台账 `HYBRID` 徽标 + 双证据展示；冲突队列筛选。
- 单测：工具越权/写操作拒绝、抽样确定性（固定 seed）、hybrid 幂等、冲突不自动否决、LLM 源审计上下文不伪造链。

**验收标准**

1. LLM 源单元抽样复核闭环：结论落库、日志可追溯、来源标注正确、证据投递不含伪造链。
2. 同 sink 双源合并为 1 行 `HYBRID`，双证据可展开；冲突进人工队列且不自动否决。
3. 巡检调用 SAST 传感器成功；越界/写操作被拒（`SCOPE_DENIED`）；工具调用计入预算。
4. 成本：试点批次 token 增幅 ≤20%；超限自动降级并记录原因。
5. 回归：既有批次测试与巡检测试全绿；INV-A4 断言通过。

**估算**：8–10 人日。**风险**：复核引入误否决 → 默认 OFF + 抽样 + 只复核 CANDIDATE；工具越权 → 只读 + scope guard + 负例测试；上下文成本 → 预算闸。

---

### A6 断链桥接与量化治理

**解决**：P6。**前置**：S3/S4/S5 稳定（已 [x] 或 [~]）、A4 可测量；A1/A2 用于报告口径。**策略**：按边类型分批，每批一个 PR，SHADOW 对拍后 ENFORCE。

**设计要点**

1. **断链率指标**（先量基线）：项目级 `断链率 = 未被任何入口可达 / 无法归属入口的链数 ÷ 总链数`，另有 `sink 无调用者链占比`、`链末节点无 CALLS 出边占比`；指标进批次报告与 `BenchmarkReport`，并作为 A6 每批的对照。
2. **桥接规则包**（按母方案边类型枚举，优先级）：
   - `ROUTE_BINDING`：Spring（`@RequestMapping/@GetMapping` 等）、ThinkPHP 斜杠路由（TODO-095 M2 已有部分）、Go 路由注册（`gin/echo/chi`）；
   - `REFLECTION`：常量字符串 → `Class.forName/Method.invoke`（保守：仅常量/可解析）；
   - `CALLBACK_REG`：事件监听、`addListener/on(`、Spring `ApplicationEvent`；
   - `STORAGE_MEDIATED`：DB/缓存中转污点（先只标边，不声称完整）；
   - `EVAL_INCLUDE` / MQ / 定时入口：作为 `EntryPoint` 来源进计划器（与 A3 的 ENTRYPOINT 源联动）。
3. **证据守门**：模型提边（`LLM_PROPOSED`）必须经 `re-grep` 机械复验（S4 已有），桥接规则产出的边标 `SAST_SEEDED`/`RULE_BRIDGED`；禁止规则边降级为模型自述（INV-A5）。
4. **推广**：`chain-fusion-mode` 从 `SHADOW` → `ENFORCE` 的观察期判据：SHADOW 对拍 missing 归零或可解释、诊断端点数据吻合、批次通过率不降。

**改动清单**

- 后端：桥接规则服务（建议 `analysis/chain/bridge/`，按边类型分 provider + SPI，便于逐批合入）；`ChainFusionSettings`/边写入路径；`EntryPoint` 来源接入计划器；断链率计算与报告字段。
- 配置：`ai.audit.chain-bridge-enabled` + `ai.audit.chain-bridge.types`（逗号列表，逐批开）；`contracts/feature-flags.md` 登记。
- 前端：项目/批次报告断链率卡；链图节点标注桥接来源（`RULE_BRIDGED`）。
- 文档：边类型与证据规则表；试点记录（SHADOW 对拍数据）。

**验收标准**

1. 2 个真实项目断链率基线（治理前）落档；每批桥接后下降幅度记录（目标由基线定，首期目标 ≥30% 相对下降，仅对已开类型的项目）。
2. 桥接边证据可复核（`re-grep` 命中率 100%）；负例：证据缺失的边不得入图。
3. SHADOW 对拍：missing 归零或可解释后才开 ENFORCE；ENFORCE 后批次通过率不降。
4. 回归：链契约/图枚举/边守门测试全绿；INV-A5 断言通过。

**估算**：12–18 人日（按 3 批计）。**风险**：幻觉边 → 证据守门 + SHADOW；边膨胀导致成本/可读性 → 断链率与链数双指标；桥接语义错 → 每批单独灰度、可关。

---

## 6. 里程碑与 DoD

| 里程碑 | 周期 | 内容 | 退出条件（证据） |
|--------|------|------|------------------|
| M0 环境与口径 | 第 1 周 | 模型额度/快照机制、replay 录制方案、语料标注人力、flag 与台账登记、`source`/scope 字段命名冻结 | 模型可用性确认；`baseline.json` 格式评审；TODO 登记（§12） |
| M1 统一与诚实 | 第 2–4 周 | A1 + A2 | 来源字段核对（无 DDL）；双引擎合并用例；COMPLETE/PARTIAL 三用例；前端展示截图；测试全绿 |
| M2 测量与移交 | 第 4–7 周 | A4 + A3 | CI 基准 job 红绿验证；replay 一致性；SAST_ONLY 等价对拍记录；六源试点报告 |
| M3 扩张 | 第 7–10 周 | A5 + A6 | 互证闭环用例；hybrid 合并；成本增幅报告；断链率基线与下降记录；SHADOW→ENFORCE 判据 |
| M4 收口 | 第 10–11 周 | 母方案 TODO-078 评审 + 对外口径发布 | G5 召回差报告（正负）+ 指标页；README/报告模板更新；发布检查清单签字 |

> 排期假设 1.5 人并行；A4 语料标注可与 A1/A2 并行，不占同一人力。若模型环境延迟，M2 的 live 口径后移，离线口径与 A3 不受影响。

---

## 7. 开关与灰度

| 开关 | 类型 | 默认 | 范围 | 回滚 |
|------|------|------|------|------|
| `ai.audit.cross-stream-merge-enabled` | 灰度（跨引擎合并/写 HYBRID） | `false` → 试点开 | 按项目 ID 列表 | 关后只展示不合并，数据不删 |
| `ai.audit.scope-report-enabled` | 灰度（覆盖声明与展示） | `false` | 全局 + 项目列表 | 关后字段仍写、前端不展示 |
| `ai.audit.crosscheck-mode` | 路由（OFF/SAMPLE/FULL） | `OFF` | 全局 + 项目 | 置 OFF 立即停 |
| `ai.audit.crosscheck-sample-rate` | 参数 | `0.0`（试点 0.2） | 全局 | 参数回 0 |
| `ai.audit.plan-enabled` | 灰度（S6，已存在） | `false` | 按项目 | 关回现状 |
| `ai.audit.chain-fusion-mode` | 灰度（已存在） | `SHADOW` | 全局 | 回 SHADOW |
| `ai.audit.chain-bridge-enabled` | 灰度（新） | `false` | 全局 + 类型列表 | 关 |
| `ai.audit.chain-bridge.types` | 参数（逐批开） | 空 | 全局 | 清空即停 |
| `ai.audit.benchmark-replay` | 测试专用 | 生产禁用 | test profile | 不适用 |

登记纪律：所有新开关在 `contracts/feature-flags.md` 对应段（§3/§4c）登记，含来源、负责人、退役条件；**默认关闭**，逐项目灰度。

---

## 8. 数据与迁移

**结论：本方案不需要新增 DB 列/迁移**（A1 复用既有 `discovery_source`；A2 scope 走既有 `analysis_runs.audit_summary_json`；A4 基线走仓库文件）：

- 来源字段：`vulnerabilities.discovery_source` 已存在（VARCHAR，空视为 SAST），落库派生逻辑与单测已在（`FindingEvidencePersistenceService#persist`、`discoverySourceFollowsSastWhitelistNotAiBlacklist`），本方案只扩展取值 `HYBRID`（合并服务写入）。若按来源做高频筛选，可另立可选迁移加索引 `(project_id, discovery_source)`——**非本期必需**，需 DBA 评估后开。
- 覆盖：scope 走既有 `analysis_runs.audit_summary_json`（AI_MEM 已落 auditSummary），不新建表。
- 基准基线：仓库文件 `benchmark/baseline.json`，避免 DB 迁移面。
- 兼容：`VulnerabilityDTO`/`DefectController` 的 `discoverySource` 旧语义不变；前端空值按 `SAST` 兜底；契约测试锁定“旧字段不变、取值只增”。
- 若后续选择加索引：按 `ddl-auto版本化迁移方案.md` 走 `V3__*.sql`，本方案不占号。

---

## 9. 评测与 CI 门禁

现有 CI（`.github/workflows/ci.yml`）为 build → scan-orch regression → backend regression → frontend → flyway → compose → OWASP 检查。新增：

1. `benchmark-regression`（PR 必跑，离线口径）：`mvn -pl backend-scan-orch -Dtest=RegexSinkBenchmarkRunnerTest test` + baseline 比对；阈值回退红；产物上传（JSON + 报告）。
2. `benchmark-nightly`（可选，live 口径）：record/replay 夹具优先；live 冒烟周级，失败不阻塞合并（仅告警）。
3. `eval-php`（可选）：复用 `eval/php-sast` 既有双口径，纳入同一报告页。

门禁纪律：基准 job 先在观察期用 `continue-on-error` 跑两周，数据稳定后转硬门禁；任何阈值调整必须走 PR 并在文档记录理由。

---

## 10. 对外口径与文档整改

1. **术语**：产品文案统一为「AI 巡检（预算内采样，可发现非 SAST 类问题）」与「AI 审计（对候选漏洞的判定与复核）」；README「两大作用」段补一句边界说明（避免“用了 SKILL 就能发现 SAST 漏的洞”的误读）。
2. **覆盖声明模板**（报告/对客材料必须二选一）：
   - “本次 AI 巡检为完整覆盖：8/8 审计 pass 关闭，预算未触顶（COMPLETE）。”
   - “本次 AI 巡检为部分覆盖：读取 24/1200 文件（PARTIAL: BUDGET_FILES），未覆盖部分不代表无漏洞。”
3. **能力声明纪律**：未过 A4 基线前，对外只表述“构造保证的覆盖率下界”，不宣称精度/召回数字；过基线后数字必须来自 `BenchmarkReport` 并可追溯到夹具与快照。
4. **文档更新点**：README、`docs/SAST与LLM一体化审计引擎目标方案.md`（回填实施状态）、`docs/一个引擎分方案/08-*.md`、`contracts/feature-flags.md`、`docs/AI审计问题待办处理.md`（关联 P11 口径）、引擎诚实度文档。

---

## 11. 风险登记册

| # | 风险 | 概率/影响 | 缓解 |
|---|------|-----------|------|
| R1 | 模型额度/中转站不稳，基准真跑与互证无法验收 | 高/高 | M0 先解决；replay 夹具离线跑；多供应商注册表已有（TODO-126）复用 |
| R2 | 跨引擎合并误并（同 sink 不同语义） | 中/高 | 只做同 sink+同 chainId 保守合并；VARIANT 只折叠；幂等与指纹对拍 |
| R3 | 打开计划器后批次失败率上升 | 中/高 | 先 SAST_ONLY 等价；STRUCTURED 试点；INV-1 守门；随时回退 |
| R4 | 互证成本失控 | 中/中 | 默认 OFF、抽样、只复核 CANDIDATE、预算闸（S7） |
| R5 | 断链桥接引入幻觉边/链膨胀 | 中/高 | 证据 re-grep 守门、SHADOW 对拍、按类型逐批开、可关 |
| R6 | 基准语料与规则同源，指标虚高 | 中/中 | 规则外类别 ≥30%、独立标注、bySource 双口径、报告注明口径 |
| R7 | A1 合并/HYBRID 影响存量展示与统计口径 | 中/高 | 不改旧行、只新增 HYBRID；统计双口径；合并幂等与指纹对拍 |
| R8 | 对外口径先行，承诺过度 | 中/中 | §10 发布检查清单；数字必须来自报告页 |

---

## 12. 台账登记（2026-10-21 已登记；原建议 154–159 与当日「去 Dify P0–P5」系列撞号，顺延为 159–164）

| 编号 | 标题 | 依赖 | 负责人 | 主要验收 |
|------|------|------|--------|----------|
| TODO-159 | A1 发现来源三值化与跨引擎合并 | 无 | ZCode 会话 | 双引擎合并 + HYBRID + 下游维度 + 兼容测试 |
| TODO-160 | A2 覆盖口径统一与预算硬绑定 | 无 | ZCode 会话 | COMPLETE/PARTIAL 三用例 + 预算临界用例 + 报告渲染 |
| TODO-161 | A3 计划器真跑（S6 收口） | 159 | ZCode 会话 | SAST_ONLY 等价 + 六源试点 |
| TODO-162 | A4 评测基线与 CI 门禁 | M0 环境（超 2 周降级 replay） | ZCode 会话 | CI 红绿 + replay 一致 + 语料（首期单人+20% 抽检双复核） |
| TODO-163 | A5 双引擎互证 | 159/161/162 | ZCode 会话 | 复核闭环 + hybrid + 冲突一律人工复核 + 成本 ≤20% + 传感器调用上限 |
| TODO-164 | A6 断链桥接与量化治理 | 162 | ZCode 会话 | 断链率基线/下降 + 证据守门 |

说明：本六项作为独立整改条目登记于 `TODO.md`（### TODO-159~164 段落，2026-10-21），含评审调整：A2 预算临界用例、A4 标注口径降级与 M0 B 计划、A5 传感器调用上限与冲突人工复核拍板。母方案 `TODO-078` 仍按原规则在 S8 验收（G5）后收口，不改变 S1~S10 既有拆分。

---

## 13. 开放问题（需拍板）

1. **互证默认策略**：`crosscheck-mode` 试点用 0.2 抽样还是全量小项目？成本上限多少（token/批次）？
2. **巡检预算**：`max-files=24 / max-turns=16` 是否对试点项目上调？上调后 COMPLETE 门槛是否改？
3. **精度公开**：基准数字是否对外（销售/客户）公开？决定语料规模与报告口径。
4. **快照与合规**：prompt/response 录制留存周期、脱敏规则（代码片段落库）谁批？
5. **hybrid 冲突处理**：SAST 报/LLM 否的冲突是否一律进人工复核，还是允许按置信度自动取舍？

---

## 附录 A 现状资产清单（本方案引用）

| 资产 | 位置 | 现状 | 本方案用途 |
|------|------|------|------------|
| 巡检运行时 | `analysis/aimem/PiAgentLoop`、`PiAgentTools` | Agent 循环 + read/grep/find/audit_pass/submit_findings | A2/A5 |
| 巡检持久化 | `AiMemFindingPersistenceService` | `engine=AI_MEM`、`CANDIDATE` | A1 source 派生 |
| 巡检预算 | `AiMemEngineProperties` | files/chars/turns/token/时长 | A2 scope |
| 覆盖台账 | `analysis/plan/CoverageLedger` | 三时点记账、跳过原因 | A2/A5 复用 |
| 计划器 | `AuditPlanUnit`、`AuditPlanOrigin`（六源） | 已接线，`plan-enabled=false` | A3 |
| 链融合 | `ChainFusionSettings`、`chain-fusion-mode=SHADOW` | SHADOW 观察中 | A6 |
| 基准 | `benchmark/cases`（198）、`BenchmarkMetrics`、`BenchmarkReport.tsx` | 无 baseline.json/CI job | A4 |
| 开关台账 | `contracts/feature-flags.md` | 已有格式与纪律 | 全部 |
| 来源字段 | `Vulnerability.discoverySource`、`FindingEvidencePersistenceService` | SAST/LLM 二值已落库、单测已锁 | A1 |

## 附录 B 验收命令（示例）

```bash
# 后端回归（按模块）
mvn -pl backend-scan-orch test
mvn -pl backend test

# 前端类型检查与构建
cd frontend && npx tsc --noEmit && npm run build

# 基准（A4 落地后）
mvn -pl backend-scan-orch -Dtest=RegexSinkBenchmarkRunnerTest test

# CI：新增 benchmark-regression job（见 §9）
```

## 附录 C 术语

- **source**：发现来源，`SAST / LLM / HYBRID`；由 engine 派生、持久化在 finding 上。
- **COMPLETE / PARTIAL + bound(reason, 界)**：AI 巡检覆盖声明；COMPLETE 需 pass 全关闭且预算未触顶，PARTIAL 必须带原因与界。
- **断链率**：项目级“链无法归属入口/不可达”的比例，用于 A6 前后对照。
- **hybrid**：同一 sink 被 SAST 与 LLM 同时命中的合并形态，证据叠加、冲突进人工队列。
- **replay 夹具**：录制模型请求/响应（含 model id + snapshot id）用于离线可复现评测。
