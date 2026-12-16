# TODO-250：链级证据闭环与早停条件整改（Chain Closure Gate）

> 状态：PR-1/2/3/4 全部落地（后端 + 前端）
> 起因：AVUL-SAST-00016652（项目 72，`org.jeecg.modules.jmreport.desreport.util.d:L51 ARBITRARY_FILE_WRITE`）
> 结论原则（已与负责人对齐）：**链未闭环，交付不终止；成本不作停止条件，只作诚实降级的护栏。**
>
> **落地注记（2026-12-10）**：
> - PR-1（Tier B）：`AuditChainStoreService.inheritWithinEqClass` + `ChainClosureGate` 骨架 + `persistAuditAnswer` 落库闸后接线（单插入点覆盖全部落库路径）。
> - PR-2（Tier A）：`globalRefutations` 输出/解析/注入段 + `GlobalRefutationVerifier` 服务端复验（一票否决）+ `inheritGlobalRefutation` 写落 + `GLOBAL_EVIDENCE_VERIFY_FAILED` 事件。
> - PR-3（Tier C）：`runChainClosureCompletionRound` 在 SEGMENTED 两处终局（主终局/点名补码终局）落库前执行——补发未发送批次帧 + 同会话追问链处置；`CHAIN_CLOSURE_SUPPLEMENTED`/`CHAIN_CLOSURE_DEGRADED`（blocker=FRAME_BUDGET/ROUND_BUDGET）事件。FULL_ONCE 不接入（帧已全量交付，帧发完仍不判的链属模型合法存疑，不触发不降级——§4.3 R2 区分点的实现口径）。
> - PR-4（前端）：`verdictView` 透传 `verdictInherited`/`representativeOf`；PathList 与链抽屉判定 tag 带「·继承」角标；链级「待处理」全部改名「AI 未判定」（PathList/AiConclusionCard/DefectAuditContent/TaskMonitor/BatchReportModal/chainDispositions 汇总文案）；`REVIEW_REASON_LABELS` 补 `CHAIN_CLOSURE_FRAME_BUDGET`/`CHAIN_CLOSURE_ROUND_BUDGET`/`GLOBAL_EVIDENCE_VERIFY_FAILED` 三码。
> - **设计决策**：§4.4 的 reason 后缀码按折中口径落地——DEGRADED 不回拉终局结论（漏洞级已是/否终局时不因链残留强制改复核，残留链在链面板与事件可见）；三码先入码表防裸显，台账级筛选如需再加。§5.2 的 `inconclusiveObtainable` 违规种类未实现，闭环消化率由 `CHAIN_CLOSURE_*` 事件观测。
> - 测试：scan-orch `AuditChainStoreServiceTest` 21 用例；backend 链契约/闭环回归 139 用例；前端全量 604 用例 + `tsc --noEmit` 零错。全绿。

---

## 1. 问题实证（AVUL-SAST-00016652 复盘）

该漏洞 13 帧路径（a→…→m）触发 SEGMENTED 分段（帧数 ≥ `ai.audit.segment.frame-threshold=8`），规划 7 批；
第 0 批只嵌「入口 + Sink + Sink 邻近 2 帧」，其余 9 个中间帧以签名桩进 prompt
（`CallChainCodeExtractor#formatCodeBlocks`：`（代码未嵌入本轮 prompt；需要时请 status=processing…）`）。

会话日志（`agent_conversation_log`，defect 161812）显示：

1. 模型在第 1 批即靠**全局性证据**得出漏洞级终局「不是漏洞！」：
   - `grep_source` 全库零命中 `ZipEntry|ZipInputStream|getNextEntry|unzip|ZipFile`；
   - `grep_source` 全库零命中 `saveImageLocation`（sink 关键参数无外部赋值点）；
   - `verify_no_callers` 确认 sink 调用方封闭。
2. 内层 Agent 图 3 轮后注入收束指令（`AgentGraphRunner.FINAL_TURN_CONVERGENCE_INSTRUCTION`：
   「请勿再请求非必要代码」），模型未再发起补码（`requested_methods=[]`）。
3. 分段循环按「有是/否终局 → 落库结束」提前退出（`HitDefectAuditOrchestrator` 早退分支），
   **批次 2–7 从未发送**。
4. 链契约落库：10 条链 = 9 REFUTED + 1 INCONCLUSIVE。唯一 INCONCLUSIVE 链（`30ba853a…`）
   的 note 如实写明：「该链包含 updateExportStatus/d/b/c 等**未交付中间帧**……按 INCONCLUSIVE 处理以区别于已直接证伪的链」。
5. 该 INCONCLUSIVE 链在前端呈「存疑（需人工复核）」，成为人工复核负担。

## 2. 根因（三层叠加，非单点故障）

| # | 层 | 缺陷 |
|---|---|---|
| R1 | 早停条件绑错标准 | 终局判定以**漏洞级**结论为闸（`HitDefectAuditOrchestrator` 早退：`parsed.hasFinalConclusion() && !parsed.shouldContinueSegmented()`），而链契约要求**链级**证据齐备。低成本标准当闸门卡高标准交付义务。 |
| R2 | 链契约只验「有 verdict」不验「证据可达」 | `ChainSupersetVerifier` 违规种类只有 `missing`（未处置）与 `refutedNoEvidence`（否决缺证据）；**INCONCLUSIVE 一律放行**——「因帧未交付而存疑」与「看过全部证据仍存疑」混在同一枚举值里，系统无法区分也不补救。 |
| R3 | 全局性证据无法继承到链级 | 模型的零命中证据在逻辑上支配全部链（类型前置条件全库缺失 ⇒ 任何链不可能成立），但落库侧 `persistChainVerdicts` 只写模型逐条回填的 `chains`，无继承通道；等价类继承字段（`verdict_inherited`/`representative_of`，S5）存在但落库侧从不自动补成员（折叠只在前端展示层 `foldChainDispositions`）。 |

推论：修复不是「多发批次」而是「**把停止条件改绑到链闭环标准，并给系统三条比全量发送便宜的闭环路径 + 一条诚实降级路径**」。

## 3. 目标 / 非目标

**目标**

- G1：漏洞级终局后不再无条件停发——若存在未闭环链（undisposed 或「证据缺口型 INCONCLUSIVE」）且证据可得，先走闭环补齐再落库。
- G2：全局确定性否决经**服务端独立复验**后可继承写落到未判定链（零 LLM 成本）。
- G3：等价类代表判定自动继承到同类未判定成员（零 LLM 成本）。
- G4：真撞预算护栏时，链级与漏洞级均**显式降级**（可区分的 reason 码），不再静默混入 INCONCLUSIVE。
- G5：AVUL-SAST-00016652 类场景复跑后：10/10 链 REFUTED（9 直接 + 1 继承），漏洞级结论不变，人工复核项消除。

**非目标**

- 不改变漏洞级结论聚合口径（`PathVerdictDeriver` 等）与台账人工裁量优先级。
- 不取消 SEGMENTED 分段与关键窗口策略本身（首批裁剪仍是对的，错的是闭环义务）。
- 不做跨漏洞/跨 finding 的证据继承（作用域限本漏洞的链集合）。

## 4. 方案总览：Chain Closure Gate（三级补齐 + 诚实降级）

落点：`HitDefectAuditOrchestrator` 终局早退分支与落库闸 `enforceChainContract` 之间，新增
`ChainClosureGate`（新类，`audit/ai/chaincontract/` 包）：

```
终局结论到达（现状直接 persist）
   │
   ▼
ChainClosureGate.evaluate(defectId, ctx, batches, supplementedSignatures)
   │  verdictSummary: undisposed==0 且 INCONCLUSIVE 均非「证据缺口型」→ PASS（现状行为）
   │
   ├─ Tier B：等价类代表继承（纯落库，零 LLM）
   │    同 eqClassKey 有判定代表、成员未判定 → 成员补写 verdict（inherited）
   ├─ Tier A：全局证据继承（服务端复验，零 LLM）
   │    模型终局答案携带 globalRefutations[]（pattern 零命中断言 + 佐证 file:line）
   │    → 服务端对每条断言独立 re-grep 复验 → 全部通过才批量写落 REFUTED(inherited)
   ├─ Tier C：定向补码轮（有界 LLM，默认 ≤2 轮）
   │    剩余缺口链 → 计算其节点对应的未交付帧 → supplement 管线一次注入
   │    → 追问一轮「仅对下列 chainId 回填 chains 处置」（镜像 tryChainContractRepair）
   └─ DEGRADED：以上穷尽仍缺口 → 写降级标记（note 追加 closureBlocker=*；
        漏洞级 reviewReason 追加 CHAIN_CLOSURE_* 码）→ 放行落库
```

### 4.1 Tier B：等价类成员继承（先行，纯落库侧）

`AuditChainStoreService` 新增 `inheritWithinEqClass(Long vulnerabilityId, String model)`：

- 读取本漏洞链行，按 `eq_class_key` 分组；组内取**最新有判定**者为代表；
- 无判定成员补写 `attachVerdict`：verdict/refuteReason 沿用代表，
  `verdict_inherited=1`、`representative_of=<代表 chainId>`，note 前缀「等价类继承自 <代表短 id>」；
- REFUTED 代表的证据引用原样复制（满足 KD4 逃生门校验）。

改动面小、无 LLM 成本，单独成 PR 先行（PR-1）。

### 4.2 Tier A：全局证据继承与服务端复验

**输出侧（模型）**：链契约注入段（`ChainContractPrompts#buildInjectionSection`）追加**纯格式性**说明
（合规审核点：只描述输出格式与义务，不含任何倾向性/暗示性用语）：

> 可选字段 `globalRefutations`：数组，每项 `{ "kind": "PATTERN_ABSENT", "pattern": "<正则>",
> "corpus": "project", "claim": "事实性一句话" }`——仅当你在本轮审计中以工具实际验证过
> 「该 pattern 在全库零命中」时输出；输出后系统将独立复验，未复验通过不生效。

`ChainContractAnswer` 增 `List<GlobalRefutation> globalRefutations`（kind/pattern/corpus/claim +
可选佐证 `evidenceRefs`）。

**复验侧（服务端，权威）**：新 `GlobalRefutationVerifier`（`chaincontract` 包）：

- 零命中断言：复用 `ArchiveSearchTools` 底层的项目制品 grep（与 `grep_source` 工具同源同口径，
  走 `ProjectArchiveSession`），服务端独立执行 pattern 检索；命中数 == 0 → 通过；
  **语料边界**：制品 zip 未覆盖的内容（外部 jar 内部类等）在 claim 中声明过 `corpus=project`
  的按项目语料复验，声明 `corpus=project+deps` 而语料不含依赖 → 直接判不通过（保守方向）。
- file:line 佐证（可选）：复用 `CodeStoreCodeSource#linesOf` 抽行比对。
- **通过条件从严**：`globalRefutations` 中**每一条**都复验通过，才允许批量继承；任一失败 →
  整组放弃继承（不做部分继承，防单条弱证据污染全量），记 `GLOBAL_EVIDENCE_VERIFY_FAILED`。

**写落侧**：`AuditChainStoreService` 新增 `inheritGlobalRefutation(Long vulnerabilityId,
GlobalRefutation verified, String model)`——对本漏洞**全部未判定链**（Tier B 之后仍空的）写
REFUTED：`refute_reason=OTHER`，`verdict_inherited=1`，note 记「全局证据继承：<claim>（pattern=<p>，服务端复验通过）」，
evidenceRefs 用复验产物（语料清单摘要行，file 填 `<project-artifact>` 占位 + 行号空——
KD4 校验在 `attachVerdict` 要求 REFUTED 带证据，此处给复验快照引用，见 §7 兼容说明）。

**风险评估**：错误的全局否决会把一个证据错误放大为整漏洞漏报，故复验从严 + 整组放弃 + 事件留痕
（`CHAIN_CLOSURE_INHERITED`，含 pattern 与复验计数），人工可在链详情看到继承来源并单独复核。

### 4.3 Tier C：定向补码轮（chain-disposition completion round）

Tier A/B 之后仍有缺口链时：

1. **缺口计算**：对每条缺口链取节点键 → 反查 `ctx.getChainFrames()` 中该节点的帧 →
   过滤「未在 supplementedSignatures 且 batches 中存在代码」的帧集合（复用分段循环已有的
   `filterSupplementedFrames` 口径）；全部帧已交付却仍 INCONCLUSIVE → 属「真存疑」，**不触发** Tier C
   （这是 R2 的区分点：只有「证据缺口型」才补）。
2. **注入**：缺口帧经 `SupplementMethodService` 管线一次注入（该路径每轮方法上限独立配置
   `ai.audit.chain-closure.supplement-methods-per-round`，默认 24 = 常规 8×3）。
3. **追问**：镜像 `tryChainContractRepair` 同会话追加一轮，指令为纯程序性收束
   （只列 chainId 清单 + 要求按链契约既有格式回填，**不含任何漏洞倾向性用语**——同 AGENTS.md 约束）。
4. **预算**：`ai.audit.chain-closure.max-rounds`（默认 2）；复用 `chainContractRepairRounds`
   计数通道；轮预算耗尽 → DEGRADED（`CHAIN_CLOSURE_ROUND_BUDGET`）。

### 4.4 诚实降级（DEGRADED）

- 链级：`audit_chain_verdict.note` 追加机器可读标记
  `closureBlocker=FRAME_DELIVERY_BUDGET | ROUND_BUDGET | CORPUS_LIMIT`（`ChainContractMarker`
  同风格的 HTML 注释段，不污染人读文本）。
- 漏洞级：`forcedReviewReason` 追加后缀码（v2 `主码[;后缀]` 形态）：
  - `CHAIN_CLOSURE_FRAME_BUDGET`：缺口帧超出补齐轮注入上限
  - `CHAIN_CLOSURE_ROUND_BUDGET`：补齐轮预算耗尽
  - `GLOBAL_EVIDENCE_VERIFY_FAILED`：全局证据复验未通过（未继承）
- 前端 `REVIEW_REASON_LABELS`（TODO-198 单一码表）同步三码中文释义
  （「链证据补齐受限-帧预算」「链证据补齐受限-轮预算」「全局证据复验未通过」）。
- 语义：降级 ≠ 存疑。降级链在 `verdictSummary` 新增 `evidenceBlocked` 计数单列，
  不与 INCONCLUSIVE 合并展示。

## 5. 早停条件与落库闸改造

### 5.1 `HitDefectAuditOrchestrator` 终局早退分支

现状（:2345 附近）：`parsed.hasFinalConclusion() && !parsed.shouldContinueSegmented()` →
`tryStructuredRepair`（不变）→ `persistAuditAnswer`。

改为：`tryStructuredRepair` 之后、`persistAuditAnswer` 之前插入：

```java
ChainClosureGate.Result closure = chainClosureGate.close(
        defectId, ctx, sendPlan, supplementedSignatures, chatSession, inputs, ...);
// Result: { PASS, CLOSED(inheritedN, supplementedN), DEGRADED(blocker, chains) }
// CLOSED/DEGRADED 均放行落库；llmCalls 累计 Tier C 实际轮数
```

- `chainClosureGate` 为 `@Autowired(required=false)` 可选装配（缺省 null → 行为与现状完全一致，
  对齐项目「可选装配、零行为漂移」惯例）。
- `Result.CLOSED` 的继承/补齐明细进 `persistAuditAnswer` 的审计日志载荷
  （`chainContractSummaryPayload` 扩展 `closure` 字段）。
- FULL_ONCE 路径：帧本就全量交付，「证据缺口型 INCONCLUSIVE」判定的输入依赖
  `ctx.contextTruncated` / `RELATED_METHOD_UNRESOLVED` 等既有信号，同样过闸（Tier A/B 适用，Tier C 不触发）。

### 5.2 落库闸 `enforceChainContract` 升级

- `ChainSupersetVerifier` 违规种类新增 `inconclusiveObtainable`：链 verdict=INCONCLUSIVE
  **且** ClosureGate 判定其缺口帧可得（Tier C 会处理的集合）——闭环门存在并处理过后，
  该种类只对「仍残留的可得性缺口」报违规（防回归）。
- 前端 `CHAIN_VIOLATION_KIND_LABELS` 同步：`inconclusiveObtainable: '存疑但证据可得（闭环门未消化）'`。

## 6. 配置项汇总（`application.properties`）

| 键 | 默认 | 说明 |
|---|---|---|
| `ai.audit.chain-closure.enabled` | `true` | 闭环门总开关（OFF = 现状行为，灰度回退用） |
| `ai.audit.chain-closure.max-rounds` | `2` | Tier C 定向补码轮上限 |
| `ai.audit.chain-closure.supplement-methods-per-round` | `24` | Tier C 每轮方法注入上限 |
| `ai.audit.chain-closure.global-inherit-enabled` | `true` | Tier A 开关（复验逻辑独立于模型输出） |
| `ai.audit.chain-closure.eq-inherit-enabled` | `true` | Tier B 开关 |

数据库：**无新表无 DDL**。`audit_chain_verdict` 复用（`verdict_inherited`/`representative_of` 已有，
note 追加标记）；reason 码走既有 `review_reason` 通道。

## 7. 兼容与边界

- **KD4 逃生门**：`attachVerdict` 强制 REFUTED 带 refuteReason + 至少一条 evidenceRefs。
  继承写落时 evidenceRefs 给「复验快照引用」（file=`<closure-verify>`、行号空）会破坏
  file:line 语义——改为：继承写落绕过 `attachVerdict` 的公共入口新增重载
  `attachInheritedVerdict(..., EvidenceRef verifySnapshot)`，校验规则同等（原因非空 + 证据非空），
  前端 `chainEvidenceText` 对 `lineStart` 空的引用已有兜底（只显文件名）。
- **20 行同 finding 场景**：本案例 finding 16652 下有 20 个 vulnerability 行（跨流合并/多审计单元），
  只有 161812 有链判定。闭环门按 vulnerabilityId 逐行处理，不跨行合并（非目标）；
  其余行的「待处理」链属链数据未回填的历史形态，不在本 TODO 范围（另立数据回填任务评估）。
- **多轮重审**：`attachVerdict` 是追加写、读取取最新——继承判定同样追加，重审后模型直接判定
  自然覆盖（写入序取尾），无覆盖冲突。
- **提示词合规（AGENTS.md 硬约束）**：本 TODO 新增的两段模型文案（globalRefutations 格式说明、
  Tier C 追问指令）只描述任务、格式与输出义务；评审时逐句核对本约束，
  禁止出现任何暗示「预期否决/预期漏洞」的表述。

## 8. 可观测性

- `ai_audit_logs` 事件（走 `recordChainContractEvent` 同通道）：
  - `CHAIN_CLOSURE_PASSED`（无需补齐）
  - `CHAIN_CLOSURE_INHERITED`（detail：eqN=等价类继承数、globalN=全局继承数、patterns）
  - `CHAIN_CLOSURE_SUPPLEMENTED`（detail：rounds、frames、llmCalls 增量）
  - `CHAIN_CLOSURE_DEGRADED`（detail：blocker、chainIds）
  - `GLOBAL_EVIDENCE_VERIFY_FAILED`（detail：失败 pattern 与命中数）
- `ChainEvidenceStatsService`（PR-6 观测面）口径扩展：闭环门消化数 / 降级数 / 继承占比。

## 9. 分期与测试

| PR | 内容 | 测试要求 |
|---|---|---|
| PR-1 | Tier B 等价类继承 + ClosureGate 骨架（默认 PASS-through）+ 事件 | 单测：分组继承、代表缺失不写、KD4 校验同等；装配测试（OFF 时零行为漂移） |
| PR-2 | Tier A：输出侧字段 + `GlobalRefutationVerifier` + 继承写落 | 单测：零命中通过/非零拒绝/语料边界拒绝/整组放弃；复验与模型自述解耦（模型说有、复验说无 → 拒绝） |
| PR-3 | Tier C 定向补码轮 + 早停条件改造 + 降级标记 + reason 码 | 单测：缺口帧计算（已交付不触发）、轮预算耗尽降级、FULL_ONCE 不触发 C；集成：SEGMENTED 早退后补齐路径 |
| PR-4 | 前端：REVIEW_REASON_LABELS 三码、CHAIN_VIOLATION_KIND_LABELS 新类、继承链「已否决（继承）」角标、PathList「待处理」改名「AI 未判定」（顺手项，上轮已对齐） | 组件测试沿用 `aiConclusionModel.test.ts` / `FindingDetailPanel.test.tsx` 模式 |
| 回归 | AVUL-SAST-00016652 场景 fixture 化（10 链 + 全局零命中证据 + 1 缺口链） | 断言：复跑后 10/10 REFUTED（1 条 inherited）、漏洞级结论不变、无新增人工复核项 |

## 10. 风险与权衡

- **token 增量**：Tier C 仅对「缺口链的未交付帧」付费（本案例 1 条链 × 若干帧，远小于原方案的全 6 批）；
  Tier A/B 零 LLM 成本。`max-rounds=2` 封顶，最坏退化 = 现状 + 2 轮局部补齐。
- **复验误判方向**：pattern 过窄（漏掉变体）→ 复验通过但证据弱 → 继承扩大化。缓解：整组放弃制 +
  继承链显式角标可人工单独复核 + 事件留痕可追溯。pattern 过宽（复验非零）→ 不继承 → 落回 Tier C/降级，
  保守方向正确。
- **与链契约 repair 轮的关系**：`runChainContractRepairRound` 解决「模型没回填 chains」（missing），
  ClosureGate 解决「回填了但证据没送到位」（inconclusiveObtainable）——两闸串联，语义不重叠；
  repair 轮预算与 Tier C 预算独立计数，防互相挤占。

## 11. 台账

- 本文档即 TODO-250 设计；落地时按 PR-1…PR-4 在提交信息引用（沿用 `TODO-xxx` 惯例）。
- 完成后回填：§9 回归项的实际执行记录。
