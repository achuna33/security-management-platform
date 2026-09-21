# AICodeaudit 开发计划（代码审计系统能力提升）

## 1. 目标与评估口径

一个优秀的代码审计系统，核心不只是“能扫出漏洞”，而是要同时具备：
- 稳定可用：大规模任务下可调度、可重试、可追踪。
- 结果可信：低误报、可复现、可解释、可回溯。
- 治理闭环：发现 -> 分派 -> 修复 -> 复测 -> 报告留痕。
- 平台化能力：权限、集成、可观测、扩展性。

本计划基于当前仓库现状进行差距分析，并输出分阶段落地路线。

---

## 2. 当前系统能力盘点（已具备）

### 2.1 项目与系统管理
- 已支持系统/项目管理、项目列表与基础配置。
- 相关模块：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/SystemController.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/ProjectController.java`
  - `frontend/src/pages/SystemManagement.tsx`
  - `frontend/src/pages/Projects.tsx`

### 2.2 代码接入能力
- 已支持本地上传与 Git 拉取两种接入方式。
- 已支持文件下载、包内容浏览与类内容读取。
- 相关模块：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/FileUploadController.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/GitSourceServiceImpl.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/CredentialController.java`
  - `frontend/src/pages/ProjectConfig.tsx`

### 2.3 扫描引擎与规则
- 已支持内置引擎与 CodeQL 路由。
- 已有规则管理（规则 CRUD、启停、默认规则）。
- 相关模块：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/SastRuleController.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/SastRuleServiceImpl.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/audit/codeql/CodeQlEngine.java`
  - `frontend/src/pages/SastRules.tsx`
  - `docs/codeql-integration-status.md`
  - `docs/codeql-runner-dual-mode-design.md`

### 2.4 漏洞管理
- 已支持漏洞查询、过滤、详情、状态变更与基本处置流程。
- 相关模块：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/VulnerabilityController.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/service/impl/VulnerabilityServiceImpl.java`
  - `frontend/src/pages/Vulnerabilities.tsx`
  - `frontend/src/pages/ProjectVulnerabilityList.tsx`

### 2.5 可视化与高级分析（在建能力）
- 已具备 CPG、调用关系、污点跟踪相关接口与页面基础。
- 相关模块：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/CPGController.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/CPGFlowController.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/TaintController.java`
  - `frontend/src/pages/CPGVisualizationPage.tsx`
  - `frontend/src/pages/TaintTrackingPage.tsx`

### 2.6 用户与鉴权
- 已支持 JWT 登录与用户管理。
- 相关模块：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/AuthController.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/controller/UserController.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/config/SecurityConfig.java`

---

## 3. 差距分析（与优秀平台对比）

### 3.1 任务调度与稳定性差距（高优先）
- 问题：
  - 扫描流程异步化与状态机能力仍不足（取消、重试、超时、并发控制不完整）。
  - 大任务与异常任务的恢复和清理闭环不够完善。
- 风险：任务堆积、重复扫描、结果污染、资源泄漏。

### 3.2 结果治理能力差距（高优先）
- 问题：
  - 缺“基线/增量”能力（新增、修复、重开）。
  - 误报管理、到期复审、风险接受流程不完善。
- 风险：漏洞处置效率低，团队信任度下降。

### 3.3 权限与审计追踪差距（高优先）
- 问题：
  - 现有权限更偏认证层，缺项目维度 RBAC 与操作审计。
- 风险：多人协作和组织化管理场景不安全、不可追责。

### 3.4 报告与集成能力差距（中高优先）
- 问题：
  - 报告导出（CSV/PDF/HTML）和 CI 门禁接口不足。
  - 与 DevSecOps 工具链联动能力弱。
- 风险：难以融入研发流程，平台价值受限。

### 3.5 可观测与运营能力差距（中优先）
- 问题：
  - 缺统一指标（成功率、耗时、队列长度、失败原因分布）与链路追踪。
- 风险：线上问题定位慢，优化缺乏数据依据。

---

## 4. 分阶段开发路线图

## Phase P0（1-2 个迭代）：生产可用性与稳定性

### P0-1 任务状态机与异步执行（已完成）
- 目标：所有扫描统一任务状态流转。
- 交付：
  - 状态：`PENDING / RUNNING / SUCCESS / FAILED / CANCELLED / TIMEOUT`
  - 提供“创建任务即返回 taskId”的接口
  - 轮询/订阅任务进度接口

### P0-2 任务控制能力（已完成）
- 目标：可取消、可超时、可重试。
- 交付：
  - 任务取消接口
  - 执行超时控制
  - 失败重试策略（指数退避 + 上限）

### P0-3 并发与幂等控制（已完成）
- 目标：避免重复扫描和资源冲突。
- 交付：
  - 项目级并发闸门（同项目同版本互斥）
  - 任务幂等键（`project + revision + engine`）

### P0-4 扫描资源清理闭环（已完成）
- 目标：清理临时目录与中间产物。
- 交付：
  - 扫描完成立即清理
  - 定时兜底清理任务
  - 清理失败告警与重试

### P0-5 结果一致性机制（已完成）
- 目标：避免“半结果”污染线上视图。
- 交付：
  - 扫描结果以任务快照方式落库
  - 仅在任务成功后切换当前版本视图

### P0-6 最小可用报表导出（已完成）
- 目标：先满足业务导出需求。
- 交付：
  - 漏洞列表 CSV/JSON 导出接口
  - 按项目、版本、状态、严重级别过滤导出

### P0 验收标准（DoD）
- 扫描任务成功率 >= 95%（稳定环境下）
- 任务可取消、可超时、可重试均可演示
- 连续 3 轮压力测试无明显资源泄漏
- 导出接口可用于真实业务数据

---

## Phase P1（2-4 个迭代）：治理闭环与平台能力

### P1-1 漏洞基线与差异分析
- 交付：
  - 同项目不同扫描版本对比
  - 输出新增/已修复/重开三类结果

### P1-2 误报管理与风险接受
- 交付：
  - 误报标记（原因、处理人、到期时间）
  - 风险接受流程（审批 + 到期复检）

### P1-3 规则版本化
- 交付：
  - 规则包版本与回滚
  - 启用规则集快照（保证结果可复现）

### P1-4 CI/CD 集成
- 交付：
  - API 触发扫描、查询结果、门禁判定
  - 基础 Webhook 通知（成功/失败/高危发现）
- 详细任务分解见 [plan/ci-integration-plan.md](../plan/ci-integration-plan.md)（Phase 1–3，任务 ID：CI-1 ~ CI-17）

### P1-5 仪表盘与运营视图
- 交付：
  - 漏洞趋势、修复时长、项目风险热力图
  - 高危未修复 TopN 项目

### P1-6 可观测体系
- 交付：
  - 指标：任务耗时、失败率、引擎耗时分布
  - 结构化日志字段：`taskId/projectId/engine/stage`

### P1 验收标准（DoD）
- 支持版本差异分析并可视化展示
- 支持误报与风险接受全流程记录
- 至少接入 1 条 CI 流水线并生效门禁

---

## Phase P2（长期）：规模化与生态化

### P2-1 权限升级（多租户/RBAC）
- 交付：
  - 组织-项目-角色-资源级权限模型
  - 敏感操作审计日志与追踪

### P2-2 扫描隔离与资源配额
- 交付：
  - 扫描任务容器化执行
  - CPU/内存/磁盘配额与熔断

### P2-3 报告中心
- 交付：
  - PDF/HTML 报告模板
  - 报告归档与历史追溯

### P2-4 引擎插件化
- 交付：
  - 统一引擎 SPI（内置/CodeQL/第三方）
  - 引擎级别能力声明与健康检查

### P2-5 多语言扩展
- 交付：
  - Java 之外语言的接入策略与优先级路线图

---

## 5. 建议的近期排期（4 周示例）

### 第 1 周
- 完成任务状态机与任务 API 设计
- 完成数据库变更与基础迁移脚本
- 落地异步执行框架与最小进度接口

### 第 2 周
- 落地取消/超时/重试与并发闸门
- 完成清理闭环与异常恢复机制
- 接入前端任务进度展示

### 第 3 周
- 落地结果快照一致性
- 实现 CSV/JSON 导出
- 补齐关键接口权限校验

### 第 4 周
- 压测与稳定性验证
- 编写运维手册与故障排查文档
- 发布 P0 版本并收集反馈

---

## 6. 技术与管理建议

- 优先做“稳定性 + 一致性 + 可观测”，再做“高级算法与花哨可视化”。
- 功能上线坚持“灰度开关 + 回滚方案 + 验收指标”三件套。
- 每个阶段都要设置业务可感知成果，避免长期纯技术建设。
- 文档同步更新：接口文档、数据字典、运维手册、用户操作指南。
- **待办完成即更新台账（强制）**：任务达到验收标准后，必须同步更新仓库根目录 `TODO.md`（改状态、写验证结果、追加提交记录）。只合代码不回写台账视为未完成。

---

## 7. 后续可拆分的任务模板（便于导入项目管理工具）

每个任务建议包含：
- 背景与目标
- 接口/表结构变更
- 兼容与回滚方案
- 验收标准（功能 + 性能 + 安全）
- 风险与依赖

建议先从以下 3 个任务开始：
1. 扫描任务状态机改造（后端主线）
2. 扫描结果快照一致性改造（数据主线）
3. 漏洞导出 CSV/JSON（业务价值主线）

