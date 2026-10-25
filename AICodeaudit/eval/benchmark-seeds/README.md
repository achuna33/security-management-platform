# 多语言基准种子语料（TODO-162/A4 · PR-E）

GATEKEEPER vs PLAN+ROAM 四指标 harness 的种子语料。**规则外类别（beyondSastRules=true）是 G5「自由巡检 vs 守门人召回差」的核心口径**——SAST 规则不覆盖的 business-logic / semantic-crypto / config-combo 检验「范围倒置增量」。

## 结构

```
benchmark-seeds/
├── labels.schema.json          # 标注 schema（draft 2020-12；source 区分规则同源/独立）
├── {go,php,node,csharp}/labels.json   # 每语言 15 例标注
└── {go,php,node,csharp}/cases/        # 样例源文件（与 labels 的 entryFile 一一对应）
```

## 配比（2026-10-23 首版，共 60 例，2026-10-23 增 csharp 15 例）

| 语言 | taint（规则内，含 safe 对照） | business-logic | semantic-crypto | config-combo | 规则外占比 |
|------|------|------|------|------|------|
| go | 7（5 漏洞 + 2 safe） | 3 | 3 | 2 | 8/15 = 53% |
| php | 6（5 + 1 safe） | 2 | 4 | 3 | 9/15 = 60% |
| node | 6（5 + 1 safe） | 3 | 3 | 3 | 9/15 = 60% |
| csharp | 6（5 + 1 safe） | 3 | 3 | 3 | 9/15 = 60% |

A4 验收要求：每语言 ≥15 例、规则外类别 ≥30% ✓（实测 53–60%）；safe 对照每语言 ≥1（误报口径分母非零）。

## 口径纪律

- **source 字段**：`rule-aligned`（taint 类，与引擎规则同源）/ `independent`（规则外，独立标注）——报告双口径防「语料与规则同源 → 指标虚高」（A4 风险 R6）。
- **category** 与 `BenchmarkMetrics.SeedResult.category` 对齐；`beyondSastRules ⟺ category != taint` 由 `BenchmarkSeedCorpusTest` 结构锁定。
- 本语料为合成样本（标注即构造事实）；**双人复核 SOP**：新增/修改标注须第二人独立判读并记录一致性（A4 验收 ≥95%，抽检 20%）——复核记录随 PR 留档。
- 结构/配比/文件对应由 `backend-scan-orch` 的 `BenchmarkSeedCorpusTest`（5 例）在 CI 常绿锁定。

## 使用（harness 接线后）

四指标 harness（A4 §5 replay 路径）读本目录：每例作为巡检/审计单元 → LLM 经 `BenchmarkReplayClient` 录制/回放 → `BenchmarkMetrics.summarize` 产出召回/误报/超集合规/成本 → `outputs/benchmark/*.json` → `/api/ai-audit/benchmark/latest` 报告页。
