# Security Agent 设计初衷复核上下文

> 评审日期：2026-07-21  
> 评审类型：源码和设计文档复核，不代表运行时渗透测试  
> 代码基线：`5859a3cb85bd6c59c4228c1d7ffdf048d82f874e`  
> 源码漂移：`present`，评审时工作区存在未提交修改  
> 证据集合 SHA-256：`219ba324178dc09e0e1c998f5d4607006d451d317d4e01adfe3517e075be1651`

## 评审问题

本次复核回答一个核心问题：

> 当前 Security Agent 是否已经能够完成最初提出的配置风险、越权、加密、Token、
> 签名和脱敏绕过审计目标，并可靠衔接现有平台？

结论范围分为三层：

- `Observed`：由当前源码、表结构或测试直接支持；
- `Inferred`：根据现有实现边界推导出的能力限制；
- `Proposed`：为满足最终目标建议增加的架构。

## 主要证据

| ID | 标题 | 路径 | SHA-256 | 说明 |
| --- | --- | --- | --- | --- |
| E01 | 配置风险分析器 | `backend/src/main/java/com/codeaudit/code_audit_backend/agent/ConfigurationRiskAnalyzer.java` | `13fa6f4d6d58e987744a987b0c817ab20377bdc6d5137f5cd49bf3ab3d6b936f` | 配置文件读取和赋值行启发式检测。 |
| E02 | 越权风险分析器 | `backend/src/main/java/com/codeaudit/code_audit_backend/agent/AuthorizationRiskAnalyzer.java` | `b485d327e83f4139705532fa664cd5d7588e9e20508a65a350dc0016ede50f55` | Controller 方法窗口、注解和关键词检测。 |
| E03 | 加密隐私分析器 | `backend/src/main/java/com/codeaudit/code_audit_backend/agent/CryptoPrivacyRiskAnalyzer.java` | `f0671cdc8b650ac437cac0d58eeee7f15dfa63af090bd428ceb97cc94d77cffe` | 密码 API、Token、日志和脱敏方法的正则检测。 |
| E04 | Agent 运行编排 | `backend/src/main/java/com/codeaudit/code_audit_backend/agent/SecurityAgentRunService.java` | `2fe00ee6f6a66a5d651fc62eabfcbdf528ca2a8055b9232ec8870789c7f95e20` | 模块执行、Reviewer 选择、持久化和状态处理。 |
| E05 | HTTP Reviewer 客户端 | `backend/src/main/java/com/codeaudit/code_audit_backend/agent/HttpSecurityAgentReviewer.java` | `20a2b69be6f4ecfabae29b74fd74bdc888a5387a1f39a5475bb95c024d30345e` | accepted/rejected fingerprint 过滤逻辑。 |
| E06 | 证据包生成器 | `backend/src/main/java/com/codeaudit/code_audit_backend/agent/SecurityAgentCandidateSupport.java` | `e4525a3ad551e2d202321e3fa1a91d68be40f864e61e878112e71dd0fec9b972` | 规则版本、证据等级和脱敏声明。 |
| E07 | Agent Finding 实体 | `backend/src/main/java/com/codeaudit/code_audit_backend/model/SecurityAgentFinding.java` | `a66e3b361ce9721aa07cca9ae36722bafad99bdd784581f3e136ec36147487e4` | 当前可查询字段和证据 JSON 存储。 |
| E08 | 全局 Agent API | `backend/src/main/java/com/codeaudit/code_audit_backend/controller/SecurityAgentController.java` | `e23370e150483f569c4f09f37d16897b11b3f02023d604ec14258e30ab478d00` | 仅要求已认证的非项目作用域接口。 |
| E09 | 项目作用域 Agent API | `backend/src/main/java/com/codeaudit/code_audit_backend/controller/ProjectSecurityAgentController.java` | `98bc8a1779958d099eb3bcb365ec9c983dc37753a6cb9ab83e709b725b191d58` | 校验资源属于项目，但未见调用者项目授权证明。 |
| E10 | Spring AI Alibaba 模型客户端 | `security-agent-reviewer/src/main/java/com/codeaudit/reviewer/service/SpringAiAlibabaReviewerModelClient.java` | `9f8feeaccf4e33431c83ece7bb9daa037be3f85947751fe361dc0e9ebfad1dae` | 模型调用和 JSON 反序列化。 |
| E11 | Security Agent 主设计 | `docs/security-agent-integration.md` | `8308b81dbcfb5951d580c7773848c040b61a1660b1a17af569944bc6a49fec57` | 当前设计目标、阶段和未完成项。 |
| E12 | V1 证据 Schema | `docs/security-agent-evidence-schema-v1.json` | `ac0aacbb17be73610de822ce8bbc99cd4c59e5608ede19fab95d8308fd5abeda` | 已定义的结构化证据契约。 |

## 补充证据

以下文件用于核对数据库、模型配置、测试覆盖和现有高精度分析规划：

- `backend/src/main/resources/schema.sql`
- `backend/src/main/java/com/codeaudit/code_audit_backend/service/SecurityAgentModelSettingsService.java`
- `backend/src/main/java/com/codeaudit/code_audit_backend/agent/SecurityAgentFindingPersistenceService.java`
- `backend/src/main/java/com/codeaudit/code_audit_backend/config/RbacDefaults.java`
- `backend/src/main/java/com/codeaudit/code_audit_backend/config/DataInitializer.java`
- `backend/src/test/java/com/codeaudit/code_audit_backend/agent/`
- `security-agent-reviewer/src/test/java/`
- `docs/java-high-precision-static-analysis-architecture.md`

## 证据限制

- 本次没有使用真实 DashScope 凭据执行模型效果基准。
- 本次没有部署目标应用并执行动态越权、Token 或脱敏绕过验证。
- 现有测试主要覆盖规则正样例、基础负样例、证据格式和 Reviewer 降级，
  尚未形成按漏洞类别统计 Precision/Recall 的标准语料集。
- 工作区存在未提交修改，因此本结论绑定到上述文件摘要，不宣称对应一个干净发布版本。

