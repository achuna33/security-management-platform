# Security Agent 设计初衷验收与加固组合

> 评审日期：2026-07-21  
> 结论：目标架构可以实现设计初衷，但当前版本不能宣称已经实现

## 执行结论

当前版本已经是一个可运行的 **候选发现与平台集成 MVP**：

- 能从制品中发现一批高价值的配置、越权、密码学、Token 和脱敏风险信号；
- 能自动或手工运行，并写入 Agent 快照、项目 Finding 台账、差异分析和 VulnOps；
- 能通过独立 Spring AI Alibaba Sidecar 做可选降噪，不依赖 Dify；
- 已有版本化证据结构和模型密钥保护。

但原始目标中的关键动词不是“找到可疑字符串”，而是“审计越权”和“检测绕过”。
这要求我们证明最终配置值、最终资源身份、授权 Guard 支配关系、验签失败分支、
明文/脱敏数据到输出端的可达性。当前三个分析器主要依赖行、方法窗口和关键词，
`VERIFY` 也尚无 Planner、Job、Worker 或验证器。因此当前版本不能作为高置信安全
结论引擎，也不应直接把 AI 接受结果当成发布门禁依据。

## 能力矩阵

| 原始目标 | 当前能力 | 覆盖判断 | 主要阻断项 | 达标阶段 |
| --- | --- | --- | --- | --- |
| 明文密码、字面量弱密钥 | 已接入有效配置解析第一工作包，可处理本地格式、Profile 覆盖和来源链 | 部分满足 | Kubernetes/Helm/配置中心、启动参数、`@Value` 默认值和外部 Secret 语义未完成 | 5.1 |
| CORS、TLS、不安全协议 | 已基于归并后的有效配置重新判定，并输出 provenance | 部分满足 | 运行时外部覆盖和框架完整优先级模型仍待补齐 | 5.1 |
| 权限配置错误 | 可识别广泛 `permitAll/ignoring` | 部分满足 | 无最终路由规则合并、Filter/Interceptor 顺序模型 | 5.2 |
| 接口级越权 | 可识别缺少显式注解的敏感接口 | 部分满足 | 关键词可能把普通认证误认为对象授权，无法跨服务层证明 | 5.2 |
| 对象级越权 BOLA/IDOR | 可发现 Controller 中资源 ID 直接操作 | 未满足 | 无 Controller→Service→Repository 路径、资源身份传播和数据范围证明 | 5.2 |
| 不安全算法、固定 IV、硬编码密钥 | 可识别部分直接 API 和字面量 | 部分满足 | 无变量、字段、配置和跨方法数据流 | 5.2 |
| Token/签名绕过 | 可识别 `decode`、`none`、关闭验签字面量 | 未满足 | 无 verify 支配关系、异常/失败分支和声明校验路径 | 5.2/5.3 |
| 脱敏失效 | 可识别直接返回原值的命名方法和敏感日志 | 未满足 | 无敏感源→脱敏器→序列化/日志/导出 Sink 可达性 | 5.2/5.3 |
| AI 复核和降噪 | Sidecar 已接入并支持 fail-open，逐候选决策已留痕 | 大部分满足 | 线上模型质量评估和固定基准集未完成 | 5.5 |
| 证据可审计和可复现 | 有 V1 evidence JSON、artifact hash、规则/模型/Prompt 快照和运行统计 | 大部分满足 | 独立证据表和质量面板未完成 | 5.5 |
| `VERIFY` 运行时验证 | 仅有状态枚举和设计描述 | 未实现 | 无验证计划、隔离 Worker、策略和证据回写 | 5.3 |
| 与现有平台衔接 | 任务、台账、差异、VulnOps、UI、项目级查看/执行权限已接入 | 大部分满足 | 租户/项目成员模型需要随平台数据权限继续增强 | 5.2 |

## 必须保持的安全不变量

1. 每个配置结论必须绑定到一个环境、Profile、来源优先级和最终有效值；无法解析时只能
   输出 `INCONCLUSIVE`，不能输出“已生效”。
2. 每个对象级越权结论必须在最终资源身份确定后评估策略，并证明 Guard 支配危险操作；
   “已登录”不能替代租户、项目、所有者或数据范围授权。
3. 每个 Token 或签名安全结论必须证明验签成功分支支配受保护操作，且验签失败、异常、
   算法降级和声明缺失路径不能继续执行。
4. 每个脱敏结论必须追踪敏感源经过的实际值，直到序列化、日志、导出、缓存或网络 Sink；
   方法名中包含 `mask` 不是安全证据。
5. AI 只能形成可审计的复核决策，不能删除原始候选，也不能把自然语言输出直接升级成
   `VERIFIED`。
6. 所有查看证据、触发运行和重试操作必须同时满足操作权限和项目/租户数据范围。

## 加固机会组合

| 优先级 | 加固机会 | 证据摘要 | 推荐选项 | 结果 |
| --- | --- | --- | --- | --- |
| P0 | [有效配置解析与来源证明](proposals/effective-config-resolution.md) | E01 配置分析器按行解析，无法计算最终有效配置 | 选项 2：有效配置解析器 | 将配置候选提升为环境绑定的 E2/E3 证据 |
| P0 | [统一语义验证流水线](proposals/semantic-verification-pipeline.md) | E02/E03 为方法窗口和正则；E04 中 `VERIFY` 无实现 | 选项 2：独立语义验证 Worker | 支持越权、Token、签名、脱敏和加密路径证明 |
| P0 | [可审计复核与平台授权边界](proposals/auditable-review-governance.md) | E05 丢弃 rejected；E07 缺少可查询元数据；E08/E09 仅认证 | 选项 2：决策账本与统一项目授权 | 建立可复现、可度量、可授权的闭环 |

三项不是互相替代关系。有效配置解析器解决“配置究竟是什么”，语义验证 Worker 解决
“危险路径是否成立”，决策账本与授权边界解决“结论是否可信、可追责、只对正确的人可见”。

## 推荐目标架构

```mermaid
flowchart LR
    Task["AuditTask/Artifact"] --> Fast["Fast Discovery\nCONFIG/AUTHZ/CRYPTO_PRIVACY"]
    Fast --> Ledger["Candidate Ledger\n保留全部候选"]
    Task --> Config["Effective Config Resolver"]
    Task --> Semantic["Semantic Evidence Collectors"]
    Ledger --> Planner["Verification Planner"]
    Config --> Planner
    Semantic --> Planner
    Planner --> Worker["Isolated Verification Worker"]
    Worker --> Decision["Verification Decision\nVERIFIED/DISPROVED/INCONCLUSIVE"]
    Ledger --> Reviewer["Spring AI Alibaba Reviewer"]
    Decision --> Reviewer
    Reviewer --> ReviewLedger["Review Decision Ledger"]
    ReviewLedger --> Findings["Project Findings / Diff / VulnOps"]
    Decision --> Findings
    Authz["Project Authorization Service"] --> Ledger
    Authz --> Findings
```

我们保留当前快速规则，因为它们便宜、稳定，适合把大制品压缩成有限候选。变化在于：
候选不再直接等价于漏洞；系统先构建结构化事实，再由 Planner 选择静态语义验证或受控
动态验证。AI 位于证据之后，负责解释和排序，而不是替代验证器。

## 分阶段验收

### 阶段 5.1：可信基础

- 有效配置解析器覆盖 `.properties`、YAML、JSON、XML、`.env`、Dockerfile 和 Spring Profile；**第一工作包已完成**
- 保存全部候选和 `ACCEPTED/REJECTED/UNREVIEWED` 决策；**已完成**
- 在 Run 上固化规则集、证据 Schema、模型、Prompt、模型配置摘要；**已完成**
- `rule_version`、`evidence_level`、`review_status` 成为可查询字段；**已完成**
- Agent API 增加 `security-agent:view/run/manage` 与项目数据范围校验；**查看/运行已完成，manage 随 Verify 阶段补齐**
- 建立每类规则的标准真阳性/真阴性语料。

完成标准：配置类结论可解释来源与覆盖优先级，Reviewer 决策可重放，普通用户不能跨项目
读取或触发 Agent。

### 阶段 5.2：语义静态验证

- 建立 `VerificationPlanner`、`VerifyJob` 和独立 JDK 17 Worker；
- 复用或对接 Java 高精度分析层的类型系统、调用图、ICFG、别名和框架模型；
- 为 AUTHZ、TOKEN/SIGNATURE、CRYPTO、PRIVACY 定义结构化 Query 与 Result；
- 只有满足规则证明条件的候选才能进入 `VERIFIED`，其余为 `INCONCLUSIVE` 或 `DISPROVED`。

完成标准：在版本化基准集中，对象级越权、Token 验签绕过、脱敏旁路均具备跨方法证据链，
并能说明遗漏边和不确定性。

### 阶段 5.3：受控动态验证

- Worker 默认无外网、无生产凭据、只读制品，按策略开放本地端口和临时文件；
- 支持测试 Profile 启动、请求变体、Token/签名负向用例和序列化输出检查；
- 动态证据绑定镜像、命令、输入、退出码、日志摘要和资源限制；
- 未授权环境、缺少依赖或不可安全执行时返回明确跳过原因。

完成标准：动态验证不会访问生产环境，不泄露凭据，并可在相同制品和策略下重放。

### 阶段 5.4：质量门禁

- 为每条规则持续统计 Precision、Recall、Reviewer 推翻率、验证成功率和平均成本；
- 只有达到样本量和精度门槛的 `VERIFIED` 规则可以阻断发布；
- `STATIC_DETECTED` 和 `AI_ACCEPTED` 默认只告警，不直接阻断。

## 当前是否可以上线

可以上线为 **辅助审计和候选发现能力**，前提是 UI、报告和同步明确显示
`STATIC_DETECTED`，并由人工确认后进入处置。

不建议把当前版本描述为“已经能够检测真实越权和加密/脱敏绕过”，也不建议直接作为
CI 阻断器。达到这一表述至少需要完成阶段 5.1 和 5.2；要声称具备动态复现能力，还需要
完成阶段 5.3。

## 决策建议

我建议立即选择三份提案的选项 2，并按 `5.1 → 5.2 → 5.3` 推进。最先做 5.1 的原因
不是它最炫目，而是它修复了后续所有能力的证据地基：没有有效配置、完整决策历史、运行
快照和项目授权，后续的语义或动态验证即使做出来，也很难被复现、度量和安全运营。

若短期资源只允许做一项，则先完成“可审计复核与平台授权边界”中的 P0 数据模型和 API
授权，再开发有效配置解析器。继续单纯增加正则规则可以提高命中数，但不会跨过“候选发现”
到“安全证明”的能力边界。
