# Agent 权限审计 v2 数据库升级说明

状态：开发件；已在独立临时 MySQL 9.5.0 实例验证新装、重复执行、旧库升级、旧行保留及 owner 唯一约束，不代表目标生产版本或正式发布验收通过。临时实例已关闭；没有连接或修改现有业务数据库。

## 结构与入口

- 新增 `audit_evidence_snapshot`、`audit_unit_assessment` 两类表，复用 `audit_plan` 与 `audit_plan_unit`。
- `project_configs` 存在时加法新增 `ai_audit_contract_mode`（默认 LEGACY）与 `ai_audit_shadow_token_budget`（默认 0），计划新增 `budget_json`。不自动启用 v2，不把旧无限预算转换为 v2 授权。
- 非 Flyway 已有库：选择实际业务库后执行 `AICodeaudit/docker/mysql/upgrade-agent-authz-v2.sql`。
- Flyway：新增 `V5__agent_authorization_evidence_v2.sql`，序号在开发时核对 V1—V4 后选定。
- 新装结构：`backend/src/main/resources/schema.sql` 同步同一 SQL。当前 Spring 默认不自动初始化该文件，仍可显式执行或由既有 JPA update 建立；勿误以为文件存在就已安装。
- 上述三份 SQL 内容保持一致，并以自动测试检查。MySQL 条件 DDL 使用 information_schema + PREPARE，不依赖不兼容的 `ADD COLUMN IF NOT EXISTS`。
- 2026-11-18 定向补证增量仅扩展 assessment JSON（continuation、继承复核证明）及进程内 lease 的前序 assessment 绑定，无新增 DDL。执行政策新增 `maxSupplementRounds`（默认 2，允许 0—2），调度/政策摘要已升级；旧冻结任务不得静默使用新默认值续跑，应保留历史结果并新建任务。
- `docker/mysql/migrate-scan-schema.sql` 是数据库搬迁准备件，**不要为升级 v2 执行它**。

## 执行前检查

1. 停止受影响计划/巡检写入，备份四表及源码证据目录；确认 backend 与 scan-orch-app 指向同一权威计划/评估库。
2. `SELECT DATABASE()` 核对目标；旧列与旧结果不删除，历史 owner/hash 为 NULL，不进行猜测回填或隐式结果复用。
3. 对已存在的 v2 数据先查询 owner/hash/attempt 重复；唯一索引冲突必须停止并人工对账，不删除历史以强行完成迁移。
4. 新增 `version` 对旧行补 0；租约与摘要字段不伪造。未绑定快照/指纹的旧记录不能作为 v2 安全闭合。
5. backend 与 scan-orch-app 配置同一个受控快照根目录 `ai.audit.evidence.snapshot-root`；多进程部署须共享可见路径、权限与备份策略。默认 `./uploads/audit-evidence-snapshots` 只适用于工作目录和卷一致的部署。

## 回滚与验证

- 回滚应用到 LEGACY，不删除新增表/列/文件，不删除用户漏洞或证据；已有 v1 数据保持可读。
- 结构 SQL 可重复执行，但不代替备份/一致性校验；失败后先诊断具体 DDL，不继续运行后续发布。
- H2 已覆盖真实 JPA/JPQL 的认领、epoch、取消与提交回滚；MySQL 9.5.0 迁移测试日志为 `/tmp/authz-v2-mysql-migration-tests.log`。目标 MySQL 版本、Flyway 实际执行、双部署读写、路径共享及灾备演练仍待验证。
- 当前 v2 运行时接入、幂等发布与灰度闸仍在开发，不能仅凭结构创建成功启用强制模式。
- 项目模式互斥且创建时冻结：SHADOW_V2 需正数独立预算，ENFORCE_V2 需正数主任务预算；旧任务不跟随配置中途切换。默认仍为 LEGACY，切换不追改已有任务或用户漏洞状态。
- 最新重复迁移日志为 `/tmp/authz-v2-mysql-migration-latest-tests.log`；覆盖 `NO_BACKSLASH_ESCAPES`、项目模式/预算列与旧行保留。三份 SQL 的契约测试不等于生产 MySQL 8/Flyway 启动演练。
