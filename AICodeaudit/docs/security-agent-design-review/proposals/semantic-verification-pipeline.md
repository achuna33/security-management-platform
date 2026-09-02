# 提案：统一语义验证流水线

## 决策摘要

E02（越权风险分析器）和 E03（加密隐私分析器）可以捕获明确的危险 API 与局部缺失信号，
但二者都没有跨方法、控制流、别名和框架语义。E04（Agent 运行编排）对 `VERIFY` 的处理
只是尝试按 run mode 查找 Reviewer；找不到时记录能力缺口。状态枚举已经准备好，但验证
执行系统尚不存在。

我们可以继续丰富局部 AST 规则，也可以建立一个独立 JDK 17 语义验证 Worker。前者适合
改善发现层，后者才有能力完成对象级授权、Token 验签、签名失败分支、脱敏旁路和加密数据流
的证明。

我推荐选项 2：保留当前分析器作为 Fast Discovery，新增统一 `VerificationPlanner`、
`VerifyJob` 和语义 Worker，并复用项目已经设计的 Java 高精度分析能力。

## Evidence

| ID | 标题 | 证据与结论 |
| --- | --- | --- |
| E02 | 越权风险分析器 | 主要在 Controller 方法内识别注解、资源 ID 和授权关键词；`hasResourceAccessCheck` 命中关键词即可停止告警。 |
| E03 | 加密隐私分析器 | 主要通过单行 Regex、前后 6 行窗口和方法体直接返回匹配发现风险。 |
| E04 | Agent 运行编排 | `VERIFY` 没有专用执行路径、Job、Worker 或 Verifier，只会报告 Reviewer 不可用。 |
| E11 | Security Agent 主设计 | 设计目标要求验证真实调用路径、验签绕过和脱敏输出。 |

## 当前设计

[当前结构图](../diagrams/semantic-verification-pipeline-before.mmd)中的 Fast Analyzer 很适合
批量扫描：不需要完整 classpath，单文件失败可隔离，成本也低。问题在于它会同时产生两种
错误：

- **误报**：Controller 没有注解，但 Service 或统一 Interceptor 已正确授权；`JWT.decode`
  仅用于展示非安全声明，真正身份来自已验签对象。
- **漏报**：方法体出现 `getPrincipal` 或 `authorizationService` 字样就被视为访问检查，
  但检查可能在危险操作之后；Token 验签结果可能被忽略；脱敏后的值可能在另一路径被原值覆盖。

这些问题不是再增加几个关键词就能根治，因为它们依赖“谁支配谁”“哪个值流向哪里”
以及“最终资源身份是什么”。

## 目标不变量

1. 危险操作必须绑定唯一或有界的调用目标和资源身份。
2. 授权 Guard 必须在所有可达路径上支配危险操作，且策略输入使用最终资源。
3. Token/签名验证成功必须支配声明消费；失败、异常、算法不匹配路径必须终止。
4. 密钥、IV、nonce 和明文/密文状态必须按数据流跟踪，而不是按变量名猜测。
5. 敏感值到日志、JSON、导出、缓存和网络 Sink 的每条可达路径都必须经过认可的转换。
6. 分析不完整时输出 `INCONCLUSIVE` 和缺失边，不得伪装成确定结论。

## 选项 1：增强局部 AST 和框架规则

该选项把正则升级为 JavaParser/TypeSolver 或现有 AST 结构，识别：

- 注解和方法签名；
- `SecurityFilterChain` DSL；
- 常见 Repository 调用；
- 主流 JWT 和密码库 API；
- 常见序列化、日志和导出 Sink；
- 简单方法内控制流。

它能显著改善当前文本规则，且可继续运行在发现层。其最强理由是投入可控，能快速扩展更多
规则。但是跨过程调用、接口分派、代理、别名和回调仍然缺失。每增加一个框架特例，维护成本
和控制漂移都会上升。

[选项 1 结构图](../diagrams/semantic-verification-pipeline-enriched-heuristics-after.mmd)

| 维度 | 影响 | 依据 | 验证计划 |
| --- | --- | --- | --- |
| 安全 | 提高局部精度，不能证明复杂路径 | 源码推导，高置信 | 用跨服务层 BOLA 和验签异常样例验证边界。 |
| 性能 | 中等增加，仍可进程内运行 | 假设，中置信 | 对 10K/100K 方法制品测量。 |
| 内存 | AST 和符号表增加内存 | 假设，中置信 | 记录峰值堆和 GC。 |
| 可靠性 | 无新进程，但 Parser 兼容性成为风险 | 假设，中置信 | 对不完整源码和混合字节码回归。 |
| 运维 | 规则包变多，无新服务 | 源码推导，高置信 | 每规则记录超时和异常率。 |
| 迁移 | 可逐规则替换 | 源码推导，高置信 | 影子运行比较旧规则。 |
| 回滚 | 按规则版本回退 | 提案推导，高置信 | 保留旧 Rule Pack。 |

## 选项 2：独立语义验证 Worker

选项 2 把“发现”和“证明”分开：

```text
Fast Candidate
  -> VerificationPlanner
  -> Query Pack
  -> JDK 17 Verification Worker
  -> Structured Verification Result
  -> Evidence Bundle E2/E3/E4
```

`VerificationPlanner` 根据模块、规则、证据、语言、框架、制品类型和资源预算选择 Query。
每个 `VerifyJob` 绑定：

- artifact SHA-256；
- source/classpath snapshot；
- rule/query/model pack version；
- timeout、CPU、memory 和 network policy；
- candidate fingerprint；
- expected invariant；
- 可接受的结果状态。

Worker 不需要重新发明整个静态分析引擎。项目已有
`docs/java-high-precision-static-analysis-architecture.md`，其中规划了 JDK 17 Worker、
类型系统、上下文敏感调用图、points-to、ICFG、IFDS/IDE 和框架模型。Security Agent 应
复用同一分析事实层，通过专门 Query Pack 表达安全不变量。

[选项 2 结构图](../diagrams/semantic-verification-pipeline-worker-after.mmd)

### AUTHZ Query

输入：

- HTTP/RPC/消息入口；
- 认证主体来源；
- 路由和方法权限；
- 最终资源解析点；
- Guard 调用及其策略参数；
- Repository/外部副作用 Sink。

证明条件：

```text
finalResourceIdentity resolved
AND guard(subject, action, finalResourceIdentity) dominates sink
AND deny/exception path cannot reach sink
AND tenant/project/owner scope is not client-controlled
```

### TOKEN/SIGNATURE Query

证明条件：

```text
untrusted token/signature
-> fixed algorithm/key policy
-> cryptographic verify
-> issuer/audience/time/required claims checks
-> protected claim consumption

All failure and exception paths terminate before protected operation.
```

### CRYPTO Query

追踪 key、IV/nonce、plaintext、ciphertext 和 fallback 状态，识别：

- 配置或字段中的硬编码密钥进入密码 API；
- nonce 重用或常量传播；
- 认证加密失败后回退明文；
- 解密异常后返回原始输入；
- 签名比较使用非恒定时间或仅比较前缀。

### PRIVACY Query

定义敏感 Source、认可的 Transform 和外部 Sink，检查：

- 原值是否绕过脱敏器；
- 脱敏结果是否被后续赋值覆盖；
- Serializer/DTO getter 是否重新暴露原字段；
- 日志、导出、缓存和异常信息是否泄露；
- 批量或管理员接口是否使用不同转换路径。

| 维度 | 影响 | 依据 | 验证计划 |
| --- | --- | --- | --- |
| 安全 | 能表达跨方法和控制流证明，显著降低结构性盲区 | 现有高精度架构与源码推导，高置信 | 建立 CWE/框架基准和真实历史样本。 |
| 性能 | 明显高于 Fast，但只验证候选并支持三档预算 | 架构推导，高置信 | 测量每 Query P50/P95、超时率和缓存命中率。 |
| 内存 | Worker 需要 IR、调用图和 points-to | 架构推导，高置信 | 按项目规模设内存档位和硬限制。 |
| 可靠性 | 独立进程隔离崩溃，主扫描可降级 | 架构推导，高置信 | kill/timeout/OOM 注入并验证任务状态。 |
| 运维 | 新增 Worker、队列、模型包和指标 | 提案推导，高置信 | 建立队列深度、Query 错误、版本分布告警。 |
| 迁移 | 可从高价值规则逐步接入 | 提案推导，高置信 | 先 AUTHZ BOLA 和 TOKEN verify 双跑。 |
| 回滚 | 关闭 Query Pack 后保留 Fast 候选 | 提案推导，高置信 | Feature Flag 和版本回退演练。 |

## 变更台账

| Change | Before | After | Security consequence | Cost |
| --- | --- | --- | --- | --- |
| 分析单位 | 行和方法窗口 | 跨过程 Query | 能证明路径关系 | 需要语义事实层 |
| `VERIFY` | Run mode 名称和状态枚举 | Planner + Job + Worker | 状态对应真实执行 | 新增执行系统 |
| 授权 | 关键词即认为有 Guard | Guard 支配最终 Sink | 减少漏报和误报 | 框架模型维护 |
| Token | `decode/none` API 匹配 | 验签与声明消费控制流 | 识别失败分支绕过 | 异常流建模 |
| 脱敏 | 方法命名和直接返回 | Source→Transform→Sink | 识别旁路和覆盖 | 数据分类与模型包 |
| 不确定性 | 统一静态候选 | 明确 `INCONCLUSIVE` 和缺失事实 | 防止过度承诺 | UI/报告适配 |

## 数据模型和接口

建议新增：

- `security_agent_verify_jobs`
- `security_agent_verify_attempts`
- `security_agent_verification_results`
- `security_agent_analysis_snapshots`

最小接口：

```text
POST /internal/security-agent/verify-jobs
GET  /internal/security-agent/verify-jobs/{id}
POST /internal/security-agent/verify-jobs/{id}/lease
POST /internal/security-agent/verify-jobs/{id}/results
POST /api/projects/{projectId}/security-agent/findings/{id}/verify
```

Worker 回传必须是 Schema 验证后的结构化结果，不能直接回传任意 HTML 或完整敏感日志。

## 迁移和验收

推荐工作包：

1. 定义 Query SPI、Verify Job 状态机和结果 Schema。
2. 接入高精度 Worker 的共享分析快照。
3. 首先实现 `AUTHZ_OBJECT_SCOPE_NOT_ENFORCED` Query。
4. 实现 `TOKEN_SIGNATURE_VERIFICATION_BYPASS` Query。
5. 实现 `PRIVACY_MASKING_BYPASS_TO_SINK` Query。
6. 加入受控动态验证前，完成静态 Query 的基准和资源治理。

验收标准：

- 每个 `VERIFIED` 结论至少包含入口、关键调用边、Guard/Verify/Transform、Sink 和路径状态；
- 任何缺少 classpath、框架边或资源身份的情况返回 `INCONCLUSIVE`；
- Worker 超时或崩溃不改变基础扫描成功状态，但不能静默升级候选；
- 相同 artifact/query/version/config 产生可重放结果；
- `AI_ACCEPTED` 不能直接转换成 `VERIFIED`。

## 推荐

我推荐选项 2，同时把选项 1 限定为 Fast Discovery 的质量改进。若当前无法部署 JDK 17
Worker，可以先实现 Planner、Job 和 Result 契约，再把第一批 Query 临时交给 CodeQL 或
现有调用图引擎执行；但接口和状态语义应从一开始保持一致，避免第二次迁移。

