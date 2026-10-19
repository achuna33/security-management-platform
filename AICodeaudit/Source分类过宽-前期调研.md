# Source 分类过宽:前期调研(benchmark 基线就绪后的调优准备)

> 审计第一类【P1】"Source 分类过宽"——本文件是**调研记录**,不含任何行为变更;
> 实际调优待 benchmark precision/recall 基线就绪后进行(避免无度量盲调)。

## 1. 现状机制(SourceClassifier,242 行)

入口分 8 档(`SourceKind`,括号为基础可信度):WEB_REQUEST(50)/FILE_UPLOAD(45)/
RPC(35)/MQ(35)/SCHEDULED(35)/DESERIALIZATION(35)/**ASSUMED_ALL_PARAMS(30)**/**UNKNOWN(20)**。

"过宽"的两个候选机理(基于代码阅读):

- **M1 全参回退(ASSUMED_ALL_PARAMS)**:链中段无法识别入口类型时按"全部形参皆污点"
  处理——真实污点源常被高估;该档基础分 30 仍参与 PROVEN 通道(与 60 行注释的
  "权威 PROVEN 白名单"关系是关键调优点)。
- **M2 Web 源识别宽**:WebFrameworkTaintSourceCollector 对未注解 handler 参数全量记源
  (第九批已确认 POJO 也记源的语义演进)——controller 内部互调的私有方法若名字/形参
  形态相似,可能被 handler 匹配误伤(待量化)。

## 2. 调优前置数据(benchmark 就绪后先测什么)

1. 基线上 ASSUMED_ALL_PARAMS 档的占比与其最终 verdict 分布(多少 PROVEN 源自该档)。
2. 该档误报中"实际入口是内部工具方法"的比例(M1 的直接证据)。
3. Web 源档的误报里"非 handler 方法被记源"的样本(M2 的直接证据)。

## 3. 候选调优手段(按侵入性排序,全部待数据裁决)

| 手段 | 影响 | 风险 |
|------|------|------|
| a. ASSUMED_ALL_PARAMS 基础分下调/封顶(不进 PROVEN 通道) | 只降可信度不丢链 | 漏报真实链(需基线 recall 对照) |
| b. 全参回退仅对链首生效(中段跳不回退) | 减少中段高估 | 引擎核心路径改动 |
| c. handler 识别加注解/路由强证据要求 | 收窄 M2 | 老式 Servlet/Spring 风格兼容 |

## 4. 关联

- 第四批的覆盖闸门(completeness)与本议题正交:闸门防"截断当完整",本议题是"入口识别过宽"。
- 调优后必须跑 benchmark 双指标回归:precision 提升不得以 recall 显著下降为代价。
