# 提案：有效配置解析与来源证明

## 决策摘要

我检查了 E01（配置风险分析器）及其测试。当前实现能够快速找到直接字面量风险，但它把
YAML、JSON、XML、Properties、INI 和 TOML 都简化为按行寻找第一个 `:` 或 `=`。这种方法
无法回答配置审计最重要的问题：**目标环境最终使用的值是什么，它来自哪里，为什么覆盖了
其他值。**

我们有两个现实选项：

1. **增强本地格式解析**：用结构化 Parser 替换按行切分，继续输出静态候选；
2. **建立有效配置解析器**：在格式解析之上加入 Profile、环境变量、启动参数和部署清单的
   优先级合并，输出带来源链的 `EffectiveConfigSnapshot`。

我推荐选项 2。选项 1 是有价值的过渡，但仍不能支持“配置确实生效”的结论。

## Evidence

| ID | 标题 | 证据与结论 |
| --- | --- | --- |
| E01 | 配置风险分析器 | `ConfigurationRiskAnalyzer` 在第 204-234 行按第一个冒号或等号拆分赋值；所有格式共享同一逻辑。 |
| E06 | 证据包生成器 | 当前证据可保存规则和位置，但没有配置来源、Profile、覆盖链和未解析引用。 |
| E11 | Security Agent 主设计 | 主设计把“配置是否真的生效”列为 `VERIFY` 目标，但当前尚未实现。 |

## 当前设计

[当前结构图](../diagrams/effective-config-resolution-before.mmd)展示的是一条成本很低的
文本发现链。它对以下直接场景有效：

- `password=123456`
- `allowed-origins=*`
- `verify-ssl=false`
- `remote.url=http://...`

但在真实部署中，同一个属性可能同时出现在：

- `application.yml`、`application-prod.yml` 和配置中心导出；
- 环境变量、JVM `-D` 参数、命令行参数；
- Docker Compose、Kubernetes ConfigMap/Secret；
- Helm Values、模板替换和 CI/CD 注入；
- Spring 的占位符、默认值、Profile group 和 relaxed binding；
- XML namespace、JSON 嵌套对象或 YAML 数组。

因此，当前规则可以证明“某个文件包含一个危险字面量”，不能证明“生产环境使用了这个
危险值”。反向问题同样存在：安全值可能被更高优先级配置覆盖，而当前扫描会漏报。

## 目标不变量

1. 每个配置风险都绑定 `environmentId/profileSet`。
2. 每个最终值都包含有序 `provenance`，说明候选来源、覆盖者和获胜来源。
3. Secret 值在解析、日志、证据和 Reviewer 入参中始终使用摘要或占位符。
4. 未解析占位符、模板表达式和外部配置不能被当成安全值。
5. 缺少部署上下文时只能输出文件级候选或 `INCONCLUSIVE`，不能升级为“已生效”。

## 选项 1：增强本地格式解析

我们为每种格式使用成熟 Parser，将输入转换为规范化键路径：

```text
spring:
  web:
    cors:
      allowed-origins:
        - "*"

-> spring.web.cors.allowed-origins[0] = "*"
```

这保留了当前主进程内快速分析的部署方式，能够消除注释、URL 冒号、XML 属性和嵌套键
造成的部分误判。它的吸引力是改造范围小、性能可预测，也适合作为选项 2 的 Parser 层。

真正的限制是它仍然没有环境和优先级。我们会更准确地描述单个文件，却仍然无法回答最终
生效值。因此若选择该项，产品文案必须继续使用“配置文件中发现风险候选”，证据等级保持
在 E1/E2，不得标记 `VERIFIED`。

[选项 1 结构图](../diagrams/effective-config-resolution-local-parser-after.mmd)

| 维度 | 影响 | 依据 | 验证计划 |
| --- | --- | --- | --- |
| 安全 | 改善格式精度，仍有环境覆盖盲区 | 源码推导，高置信 | 建立多格式嵌套和注释语料。 |
| 性能 | 轻度增加 CPU 和内存 | 假设，中置信 | 对 1 MB/5000 文件上限做基准。 |
| 可靠性 | Parser 错误可按文件隔离 | 源码推导，中置信 | 验证损坏文件不会中断其他模块。 |
| 运维 | 无新服务 | 源码推导，高置信 | 记录各格式解析成功率。 |
| 兼容 | 保持 Analyzer SPI | 源码推导，高置信 | 回归现有规则和 Evidence V1。 |
| 回滚 | 可按格式或 Feature Flag 回退 | 假设，高置信 | 保留旧解析器一个版本。 |

## 选项 2：有效配置解析器

选项 2 在结构化 Parser 上增加一个受控的合并引擎。主平台为每次运行提供
`DeploymentContext`：

```json
{
  "environmentId": "prod-cn",
  "profiles": ["prod", "cn"],
  "envNames": ["SPRING_PROFILES_ACTIVE", "APP_CORS_ALLOWED_ORIGINS"],
  "startupArgs": ["--spring.profiles.active=prod"],
  "deploymentManifests": ["deploy/docker-compose.yml", "deploy/k8s/*.yaml"]
}
```

解析器不需要接触真实 Secret 内容。对敏感变量只保存：

- 是否存在；
- 来源类型；
- 长度区间或安全属性；
- HMAC 指纹；
- 是否使用默认值；
- 是否被更高优先级来源覆盖。

`EffectiveConfigSnapshot` 至少包含：

| 字段 | 含义 |
| --- | --- |
| `snapshotId` | 本次配置解析快照 |
| `artifactSha256` | 绑定制品 |
| `environmentId` | 目标环境 |
| `frameworkProfile` | Spring Boot/通用/自定义 |
| `keyPath` | 规范化属性路径 |
| `effectiveValueClass` | 明文、引用、Secret、布尔、URL、列表等 |
| `effectiveValueDigest` | 非明文摘要 |
| `provenance[]` | 所有来源和覆盖顺序 |
| `unresolvedReferences[]` | 无法解析的外部依赖 |
| `resolverVersion` | 解析器和优先级模型版本 |

这项设计的关键不是“支持更多文件格式”，而是把配置判断变成可复现的计算。规则可以明确
区分：

- 文件中存在危险值，但未生效：`DISPROVED` 或降级候选；
- 危险值在目标 Profile 中获胜：E2/E3；
- 值来自外部且无法安全读取：`INCONCLUSIVE`；
- 通配 CORS 与凭据开关来自不同来源，但合并后同时生效：高置信 Finding。

[选项 2 结构图](../diagrams/effective-config-resolution-effective-resolver-after.mmd)

| 维度 | 影响 | 依据 | 验证计划 |
| --- | --- | --- | --- |
| 安全 | 显著减少“文件存在”等同“运行生效”的误判，并发现覆盖后风险 | 源码与框架语义推导，高置信 | 对 Spring Boot 官方优先级和真实部署样例做金丝雀对照。 |
| 性能 | 每个制品增加一次解析和合并，结果可缓存 | 假设，中置信 | 按文件数、属性数和 Profile 数测量 P50/P95。 |
| 内存 | 需要保存规范化树和来源链 | 假设，中置信 | 限制单文件、总属性和 provenance 深度。 |
| 可靠性 | 外部来源缺失会产生 `INCONCLUSIVE`，不阻断基础扫描 | 提案推导，高置信 | 注入缺失 ConfigMap、占位符循环和损坏 YAML。 |
| 运维 | 新增 resolver 版本、解析率和未解析引用指标 | 提案推导，中置信 | 建立环境覆盖率仪表盘。 |
| 迁移 | 可先旁路生成快照，再逐规则切换 | 提案推导，高置信 | 双跑旧候选和有效值规则，比较四周。 |
| 回滚 | 关闭有效值规则即可回到文件级候选 | 提案推导，高置信 | Feature Flag 按项目和规则控制。 |

## 变更台账

| Change | Before | After | Security consequence | Cost |
| --- | --- | --- | --- | --- |
| 格式解析 | 所有格式按行切分 | 格式专用 Parser | 减少语法误判 | 增加 Parser 依赖 |
| 配置身份 | 文件路径和行号 | 环境、Profile、keyPath | 结论绑定目标环境 | 需要部署上下文 |
| 优先级 | 无 | 来源覆盖链 | 可证明最终值 | 需要框架模型 |
| Secret | 规则内手工避免输出 | 中央 SecretValue 类型和 HMAC | 降低二次泄露 | 需要密钥和轮换策略 |
| 结果 | `STATIC_DETECTED` | `STATIC_DETECTED/DISPROVED/INCONCLUSIVE/E2-E3` | 状态更诚实 | UI 和数据模型扩展 |

## 迁移和验收

建议按以下顺序实施：

1. 定义 `ConfigSource`、`ConfigValue`、`ConfigProvenance`、`EffectiveConfigSnapshot`。
2. 完成 Properties、YAML、JSON、XML Parser，禁止用字符串切分替代。
3. 实现 Spring Boot Profile 和常用部署清单优先级。
4. 建立中央 `SecretRedactor`，Evidence 中的 `redaction.applied` 由真实处理结果产生。
5. 双跑现有六条 CONFIG 规则，记录结果差异。
6. 稳定后让 `CONFIG_CORS_WILDCARD_WITH_CREDENTIALS` 等组合规则读取有效值快照。

验收标准：

- 同一属性在基础文件、Profile、环境变量和启动参数中冲突时，结果与目标框架一致；
- Evidence 展示完整来源链，但不包含 Secret 明文；
- 无部署上下文时不会输出“已生效”；
- 解析失败不会阻断 AUTHZ 和 CRYPTO_PRIVACY；
- 每个支持框架都有版本化优先级模型和回归语料。

## 推荐

我推荐选项 2，并把选项 1 作为其第一工作包，而不是最终架构。只有交付周期极短、系统
无法提供任何部署上下文时，选项 1 才应独立落地；即便如此，也必须限制产品承诺和证据等级。

