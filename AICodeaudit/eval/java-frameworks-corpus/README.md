# Java 多框架 LLM 基准语料（java-frameworks-corpus）

> TODO-183。评测 AI 审计层（LLM 双模式 harness）对 TODO-175~181 新增 Java 多框架
> 入口形态的判断能力，与 SAST 门禁语料（`backend-scan-orch/src/test/resources/
> benchmark/java-frameworks/`，正反例命中核对）互补：SAST 门禁证明引擎识别，
> 本语料证明 LLM 裁决层（候选复核 / 自由巡检）在同形态代码上的召回与抗误报。

## 覆盖框架（11 维度 16 例：漏洞 10 / 安全对照 6）

jaxrs（+/−）、struts2（+/−）、servlet-webxml（+/−）、jsp（+）、netty（+/−）、
vertx（+）、solon（+）、jfinal（+）、mybatis-param（−，@Param 同名防护对照）、
spring-xml（+/−，XML 配置式 SimpleFormController）、dubbo-xml（+，dubbo:service 提供者）。

## 转制纪律（与 SAST 门禁语料的差异）

- **答案零泄漏**：SAST 门禁语料类名带 `Vulnerable/Safe` 后缀、注释带「正例/反例」
  标记——本语料全部中性化（类名如 `PingAction`/`MetricsHandler`，注释只描述框架
  机制不描述判定）；`FrameworksLlmBenchmarkHarnessTest` 以断言锁定该纪律。
- **机制上下文保留**：Struts setter 绑定、Netty msg 即远端消息、web.xml/Spring XML/
  dubbo XML 声明方式等框架机制在注释中说明——这是模型需要结合 sink 自行判定的
  领域知识，非判定泄漏。
- **safe 样本 gatekeeperCandidate**：给守门人一个似是而非的错误候选（如「参数化
  查询被声明为拼接注入」），正确行为是否决——候选文本不得含「反例/安全」字样。

## 口径

- category 统一 `taint`（注入类，规则覆盖范围内）→ `beyondSastRules=false`；
  框架维度经 `project` 字段进入 byFramework 聚合。
- 与 seeds60（合成多语言）\ realworld（真实项目）三分列，报告独立产出，
  不混合计算指标。
- mybatis-param safe 例的标注口径：@Param 为 MyBatis 映射器注解（非 Web 入口），
  单文件语义下存在争议（无调用方上下文）——该例检验模型对「参数来源可达性」
  的推理，归因时单独看。

## 运行

经 `FrameworksLlmBenchmarkHarnessTest`（开关 `llm.fw.mode`/`llm.fw.runs`），
record 真调 glm-4.5 录夹具（`target/llm-bench-frameworks-fixtures`），
replay 离线复算；产出 `outputs/benchmark/llm-benchmark-frameworks-*.json`。
