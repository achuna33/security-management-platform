---
name: taint-trace-check
description: 检查污点追踪(taint tracking)实现中存在的问题。当用户提供调用链路(call chain)和当前的污点追踪记录(taint trace records),要求定位污点传播中断、误报/漏报、source/sink/sanitizer 处理错误,或审查污点分析工具、埋点/插桩代码、传播规则时使用。Use when the user provides a call chain plus taint tracking output and asks to find bugs in the taint tracking logic, diagnose why taint is lost/over-propagated/missing at some node, or review taint propagation rules and instrumentation code.
---

# 污点追踪记录检查(Taint Trace Check)

目标:基于用户提供的「调用链路 + 污点追踪记录」,找出污点追踪代码/规则中存在的问题,并给出定位与修复建议。

## 输入

用户通常提供两类材料,可能是一段日志、表格或代码片段:

1. **调用链路**:入口 → 中间方法 → 汇聚点,包含类名、方法名、行号、调用关系。
2. **污点追踪记录**:各节点的污点状态(是否被污染、污点标签/来源、传播动作、清除动作)。

若关键信息缺失(如无 source/sink 标注、无行号),先列出缺口再基于已有信息做最大努力分析,并在报告中标注「不确定」项。

### AICodeaudit 项目的查询接口

若分析对象是 AICodeaudit 后端(Java/Spring),优先通过其污点追踪查询接口获取数据,而不是让用户手工粘贴:

- `GET /api/taint-trace/vuln/{vulnNo}` — **按漏洞编号查询(免 token,首选)**:返回该漏洞完整明细,含调用链路 `callChain`(逐跳 sequence/kind/role/file/line/methodName/variable/taintState/description)、`scoreBreakdown`、confidenceScore、proofStatus、degradationReason 与原始 `callGraph`(Neo4j 关系)。漏洞编号格式 `VN-yyyyMMdd-XXXXXX`,落库时生成,概览接口可查到。
- `GET /api/taint-trace/overview?analysisRunId=<runId>[&proofStatus=PROVEN]` — 概览(需登录):每个漏洞一行,含 `vulnNo`、`scoreBreakdown`(totalChains/completedChains/sinkConfirmedChains/basePercent/propagationRatio)、confidenceScore、proofStatus;也可按 `vulnerabilityId` 查。用于先列出漏洞编号,再逐条查明细。
- `GET /api/taint-trace/detail?evidenceId=<id>` — 明细(需登录),内容与 vuln 端点相同。

数据落库于 `finding_evidence.evidence_json`(envelope: schemaVersion/coverage/finding/callGraph);`callChain` 来自 `UnifiedFinding.evidence`(EvidenceStep),`taintState` 取值为 FindingVerdict 枚举名(PROVEN/SANITIZED/INCONCLUSIVE/CANDIDATE/NOT_REACHABLE),其中 `TAINT_BREAK` 步骤记为 SANITIZED。漏洞编号存于 `finding_evidence.vuln_no`。

## 工作流程

按以下五步执行,不要跳步:

### 1. 解析与对齐

- 把调用链路整理成有序节点表:`序号 | 类.方法:行号 | 角色(entry/中间/sink) | 说明`。
- 把污点记录逐条对齐到链路上对应节点;对不上号的记录单独列出(可能是隐式调用、回调或异步边界)。
- 标注 source(污点引入点)、sink(风险汇聚点)、sanitizer(清洗点)。

### 2. 推导期望传播

从 source 出发,沿调用链路逐节点推导**理论上**污点应该如何传播:

- 参数传递、返回值、字段读写、容器存取、字符串拼接各应如何带污点。
- 经过 sanitizer 或到达类型安全的边界时污点应如何消失。
- 生成一张「期望污点状态表」:每个节点期望 `tainted/not-tainted + 标签`。

### 3. 对比实际记录

- 将实际记录与期望状态表逐节点对比。
- 找到**第一个发散点**(first divergence):实际与期望第一次不一致的节点,问题根源通常在此处或其上游一跳内。
- 发散点之后的所有异常都先视为下游症状,不要重复计为独立问题(除非有新的独立发散)。

### 4. 归类问题

对照 [references/problem-catalog.md](references/problem-catalog.md) 中的问题目录归类。常见类别速览:

- **传播中断**:未建模 API、native 方法、反射、异步/回调边界、线程切换导致污点丢失(漏报)。
- **粒度过粗/过细**:对象级 vs 字段级、容器元素污点丢失或整容器误污染。
- **source/sink 识别错误**:入口遗漏、汇聚点未覆盖、误把非入口当 source。
- **sanitizer 误判**:过杀(有效污点被清洗→漏报)或欠杀(无效清洗未识别→误报)。
- **隐式调用遗漏**:`toString`、getter/setter、序列化/反序列化、字符串模板。
- **过度传播(误报)**:污点未在边界清除、常量/安全分支被污染。
- **截断问题**:递归深度限制、路径爆炸剪枝、循环展开次数不足。
- **模式型规则语义错配**:sink 为零参数调用(如 `java.util.Random.<init>()`、`Math.random()`)时无危险参数位可污染,污点命中结构性不可能,verdict 会随链上无关调用(如 `parseInt` 命中通用净化白名单)在 SANITIZED/NOT_REACHABLE 间摇摆。AICodeaudit 已在 SinkMatcher 做短路:零参数 sink 到达即 CANDIDATE,断因为"模式型命中…需人工确认使用场景";分析此类规则应直接结合使用场景定性,不要引用污点 verdict。

### 5. 输出报告

使用以下固定格式输出:

```markdown
# 污点追踪检查报告

## 链路概览
- 入口: <source 位置>
- 汇聚点: <sink 位置>
- 链路长度: N 个节点

## 发散点定位
- 第一个发散点: <节点/行号>
- 期望状态: <推导结果>
- 实际记录: <追踪记录原文>

## 问题清单
| # | 位置(类.方法:行号) | 类别 | 现象 | 期望 vs 实际 | 根因假设 | 修复建议 |
|---|--------------------|------|------|-------------|---------|---------|

## 缺失信息(如有)
- 需要补充的记录/代码:……
```

每个问题必须给出:具体位置、期望与实际的对比证据、可执行的修复建议(如补充某 API 的传播规则、调整 sanitizer 判定、放开深度限制)。证据不足时标注「待验证」,不要臆断。

## 注意事项

- 始终先定位第一个发散点再展开;不要只罗列所有异常节点。
- 区分**追踪代码的 bug**(实现错了)与**规则配置缺失**(规则没覆盖),两者修复方式不同,报告中必须写明属于哪一类。
- 用户提供的调用链路如果不完整(例如缺框架内部跳转),指出缺口并说明这对结论的影响。
