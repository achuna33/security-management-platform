# benchmark precision/recall 基线实施方案(TODO-076 收尾)

> 状态:待排期实施(本文件是方案,不含实现)
> 新事实(2026-10-19 勘察):OWASP Benchmark 1.2 **完整语料已在本地**
> `.tmp/benchmarks/BenchmarkJava/`(2740 个用例源文件 + `expectedresults-1.2.csv` 标注),
> 推翻了"语料未入库"的旧前提——缺的只是入库决策与 runner,不再是外部依赖。

## 1. 语料资产(已勘察)

- `expectedresults-1.2.csv`:`# test name, category, real vulnerability, cwe`
  ——2740 条标注(1415 true / 1325 false),11 个 category(pathtraver/hash/xss/crypto/ldapi/securecookie/trustbound/cmdi/weakrand/weakhash/xpath)
- 用例源:`src/main/java/org/owasp/benchmark/testcode/BenchmarkTest*.java`(每例一个独立小文件,含 main 与 fetch 泛型入口)

## 2. 入库策略(评审点)

| 选项 | 内容 | 权衡 |
|------|------|------|
| a. 全量入库 | 2740 文件 ≈ 12MB + csv | 零抽样偏差,仓库膨胀可控,CI 单跑仍需小时级 |
| **b. 分层抽样(推荐)** | 按 category×label 分层抽 200 例(每格 ~9)≈ 900KB | 统计代表性够(每格 n≥9),CI 分钟级 |
| c. 不入库,CI 下载 | curl OWASP 发布包 | 供应链与网络依赖,CI 变脆 |

抽样脚本一次性生成,seed 固定可复现;csv 全量入库(2740 行,~90KB)供 a/c 切换。

## 3. Runner 设计(新组件 benchmark 模块)

`BenchmarkPrecisionRecallRunner`(scan-orch,离线 main/测试双入口):
1. 逐用例:以用例文件为单文件项目走 `ScanPipelineWorker` 的最小管线(或直接
   `SastRuleNeo4jEngine.executeForTaskDetailed` + 测试容器 Neo4j)产出 finding 集
2. 判定:用例命中任一 finding=报出(true positive 候选),与 csv 的 real 值比对
3. 汇总:总体+按 category 的 precision/recall/F1/confusion matrix → JSON
4. **golden 阈值**:`benchmark/baseline.json` 入库;CI 阶段三 job 对比当前值,
   阈值回退即红(与 ci.yml 阶段一/二并列)
5. 引擎口径开关:同一 runner 可跑 regex-Sink 口径与图引擎口径——顺带产出
   "regex Sink 能力"与"Source 分类过宽"的量化数据(两类调优的前置)

## 4. 实施批次(建议 3 个 PR)

- PR-A:抽样脚本 + 语料/标注入库 + csv 解析器(单测)
- PR-B:Runner + 本地跑通 200 例样本,产出首版 baseline.json(数值入库前人工评审)
- PR-C:CI 阶段三接入 + 阈值门禁 + 失败报告格式(按 category 列回退明细)

## 5. 风险与边界

- 单文件用例的调用链浅(入口→sink 1-2 跳),对图引擎偏简单——precision 数据可信度
  高于 recall 覆盖度;报告需注明"浅链基准"口径
- Neo4j 依赖:CI 用 testcontainers(与 Flyway P3 冒烟共用 MySQL/Neo4j service 方案)
- OWASP 用例为合成代码,与真实仓库分布有偏差——基线用于**回归门禁**(防退化),
  不作为对外精度宣称
