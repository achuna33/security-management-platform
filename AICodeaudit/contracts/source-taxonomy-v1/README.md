# source-taxonomy-v1 —— 跨语言 Web 输入源分类契约

> 来源:《各语言Web输入源判定-调研.md》§9.3/§10-3。各语言 worker 的 `sourceKind`
> 档位、基础分(basePercent)、封顶与全参污点规则以 `taxonomy.json` 为唯一权威定义;
> 本目录即契约,worker 实现向它对齐,禁止反向漂移。

## 契约要点

- **8 档 kind** + **9 类细档 category**(HTTP_PARAMETER/…/CLI_ARG)。
- **基础分**:WEB_REQUEST 50 / FILE_UPLOAD 45 / RPC=MQ=SCHEDULED=DESERIALIZATION 35 /
  ASSUMED_ALL_PARAMS 30 / UNKNOWN 20(Java/Go 已按此对齐,`taxonomy_test.go` 双侧验证)。
- **封顶规则**:`ASSUMED_ALL_PARAMS`(全参回退)verdict 封顶 CANDIDATE——不得 PROVEN,
  亦不得作权威否定;识别型入口(`identifiedUntrustedEntry=true`)证据完整时允许权威 PROVEN。
- **全参污点语义**(`allParameterTaint` = 权威全参标污,对应 Java `allowsAllParameterTaint`):
  仅 RPC/MQ/SCHEDULED/DESERIALIZATION 允许;ASSUMED_ALL_PARAMS 虽也全参标污但**非权威**
  (由 `verdictCap: CANDIDATE` 表达,不得 PROVEN);WEB/FILE 档只允许
  `isProvenSourceParameterType` 形参(请求载体/上传对象)权威标污。

## worker 支持矩阵(对齐进度)

| worker | kind 集 | basePercent | ASSUMED 封顶 | 契约闸门 |
|---|---|---|---|---|
| Java | 全 8 档(权威实现) | ✅ | ✅ | SourceTaxonomyContractTest |
| Go | 全 8 档 + ENV_CONFIG 方言档(20) | ✅ | ✅ | taxonomy_test.go |
| PHP | 4 档 | ✅ 全路径落档(2026-11-07,TODO-203;confidence 公式不动——CANDIDATE 0.45 跨引擎校准契约) | 无该档 | SourceTaxonomyContractTest |
| Node | 3 档(WEB/ASSUMED/UNKNOWN) | ✅(2026-11-07,TODO-203) | ✅ | pipeline.test.js testSourceTaxonomyContract |
| C# | 编译期档位 hint 优先,IL 行级保留事后推断 | ✅(2026-11-07,TODO-203) | 无该档 | SourceTaxonomyContractTests |
| Python | 粗细双档(WEB/FILE/CLI_ARG→UNKNOWN 20 + category) | ✅(2026-11-07,TODO-203) | 无参数回退 | tests/test_taxonomy.py |

**TODO-203 语义注记(2026-11-07)**:basePercent 从 PHP 的"php-hops 计分参数"统一升格为
跨轨**档位风险元数据**(所有 finding 的 scoreBreakdown 携带);各轨 confidence 公式不动
(静态刻度/校准契约保持)——档位刻度统一用于入口风险分层展示与下游消费,不重写置信度。

## 一致性闸门

- Java 侧:`backend-scan-orch` 的 `SourceTaxonomyContractTest` 直接解析本目录
  `taxonomy.json`,断言 `SourceClassifier.SourceKind` 的枚举名/basePercent/
  `allowsAllParameterTaint` 与契约一致——任一漂移即测试失败。
- Go 侧:`taxonomy_test.go` 维持与 Java 的双侧对齐(既有闸门)。
- 其余 worker(Python/PHP/Node/C#)现状为契约子集,补齐 basePercent/封顶为后续批次。

## 变更纪律

改 `taxonomy.json` 必须同步:Java `SourceClassifier`(枚举+基础分)、Go
`confidence.go`,并跑双侧一致性测试;worker 支持矩阵变化只改矩阵注释,不动契约语义。
