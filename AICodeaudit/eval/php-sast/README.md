# PHP SAST 独立评测集（TODO-020，§12.3/§16.2 测量口径）

本目录是 PHP SAST 的**独立评测集**：与回归 fixtures（`php-analysis-worker/tests/fixtures/`、
scan-orch 测试资源）严格分离——fixtures 只做回归防退化，本目录的标注样例才是
§8.3/§16.2 统计指标（P0 召回率 ≥85%、HIGH 误报率 ≤20%、解析成功率 ≥95%）的唯一口径来源。

## 状态

- **已达标收口（2026-09-12，TODO-020 [x]）**：`datasets/` 含 210 个计入口径样例
  （`bin/generate-datasets.php` 确定性生成，固定种子可复现；OWASP Benchmark/Juliet 式
  程序化带标注合成基准）+ 2 个链路自验 demo（不计口径）。
- **一期指标**：P0 召回率 100% / HIGH 误报率 0% / 解析成功率 100%（`--strict` PASS）。
  评测过程暴露并修复五个引擎缺陷（详见执行方案 §12.3 补记）。
- **口径声明**：合成基准的类别与引擎规则集对齐——100% 表征已建模形态上的泛化，
  不等同真实项目召回率；真实项目验证归 TODO-021。后续真实样本可直接按标注规范
  放入 `datasets/`（`countsTowardMetrics: true`）扩充口径。

## 目录结构

```text
eval/php-sast/
  README.md                 本文件（标注规范）
  labels.schema.json        标注文件 schema（draft 2020-12）
  bin/eval-runner.php       测量执行器（docker composer:2 内运行）
  datasets/
    <sample-id>/
      code.php              被测样例（单文件；多文件样例可放子目录并标注 entryFiles）
      label.json            标注（期望发现 / safe）
  reports/                  报告产出（latest.json / latest.md，运行时生成）
```

## 标注规范（label.json）

```json
{
  "sampleId": "sqli-laravel-0007",
  "countsTowardMetrics": true,
  "framework": "laravel",
  "category": "sql-injection",
  "entryFiles": ["code.php"],
  "expectedFindings": [
    { "ruleCode": "php-sql-injection-raw-query", "minVerdict": "PROVEN", "p0": true }
  ]
}
```

字段约束（详见 `labels.schema.json`）：

- `sampleId`：全局唯一，建议 `<类别>-<框架>-<序号>`。
- `countsTowardMetrics`：是否计入统计口径（demo 样例必须为 false）。
- `framework`：`vanilla | laravel | thinkphp`（§6.6 框架场景）。
- `category`：`sql-injection | command-injection | file-include | xss | deserialization |
  unsafe-file-upload | code-execution | safe`（§6.5.1 语言形态 + §7.1 规则分类）。
- `expectedFindings[].ruleCode`：与 `PhpSastRuleConfigMigration` 种子规则码一致。
- `expectedFindings[].minVerdict`：`PROVEN`（污点贯通）/ `SANITIZED`（证据行）。
  safe 样例 `expectedFindings` 为空数组——任何 PROVEN 判定计为 HIGH 误报。

## 覆盖要求（≥200 样例的构成建议）

- 类别配比：SQL 注入（~35%）/命令执行（~15%）/文件包含（~10%）/XSS（~15%）/
  反序列化（~10%）/安全对照 safe（~15%）。
- 框架配比：vanilla / Laravel / ThinkPHP 至少各 15%。
- 每个类别同时包含：贯通（PROVEN 应报）、净化后安全（safe 不应报）、
  净化错档（应报，如 htmlspecialchars 用于 SQL）三形态。

## 框架 gadget 样例（不计口径）

`datasets/tp5-invokefunction-gadget-0001/` 是 ThinkPHP 5.0.23 调度器签名样例（CVE-2018-20062 形态）：
`countsTowardMetrics: false`，不计入 P0 召回 / HIGH 误报。Worker 回归见
`php-analysis-worker/tests/fixtures/thinkphp-cve-2018-20062/`。SCA 版本匹配走本地情报
`Packagist` / `topthink/framework` / `CVE-2018-20062`，区间 `[5.0.0, 5.0.23]`。

## 测量命令

```bash
scripts/ci/php-sast-eval-report.sh          # 跑全部样例，产出 reports/latest.{json,md}
scripts/ci/php-sast-eval-report.sh --strict # 样例数 ≥200 且指标达标才退出 0（CI 阻断模式，样例补齐后启用）
```

指标定义：

| 指标 | 计算 | 达标线 |
|---|---|---:|
| P0 召回率 | p0 期望中被命中（ruleCode 匹配且 verdict ≥ minVerdict）的比例 | ≥ 0.85 |
| HIGH 误报率 | safe 样例中产出 ≥1 条 PROVEN 的比例 | ≤ 0.20 |
| 解析成功率 | parseErrors 为空的样例比例 | ≥ 0.95 |
