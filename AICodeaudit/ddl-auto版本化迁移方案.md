# ddl-auto 版本化迁移方案

> 状态：**待评审**（评审通过后按 §6 路线图分批实施；本方案不含已执行的 schema 变更）
> 背景审计项：【工程底座】"Schema 靠 ddl-auto=update + 20 多个启动迁移器，无版本不可回滚，滚动发布互踩"
> 关联：第十批次已完成多实例互杀整治（`leader_lease` 租约表——注意该表本身目前也靠 ddl-auto 建表，随本方案 P1 一并纳入基线）

---

## 1. 现状盘点（2026-10 实地调研）

### 1.1 配置现状

- `backend/src/main/resources/application.properties:319`：`spring.jpa.hibernate.ddl-auto=update`
- `application-docker.properties:156` 注释明确"defer-datasource-initialization=true 保证 Hibernate DDL 先跑"——**启动顺序依赖 ddl-auto 先行，迁移器随后兜底**
- Neo4j 侧无版本化（`Neo4jConstraintInitializer`），**不在 Flyway 管辖内**（Flyway 仅 MySQL）
- 依赖现状：未引入 Flyway；Spring Boot 2.7.18 BOM 自带 Flyway 8.x 版本管理，`flyway-core` 单依赖引入，无需第三方版本决策

### 1.2 启动迁移器清单与幂等性确认表

幂等性分三档：**A=显式守卫**（information_schema 探测列/索引存在才跳过）；**B=catch 容错**（ALTER 重复执行报错被 catch 吞掉，效果幂等但每次启动都打一条 warn/异常日志）；**C=待确认**（本次静态扫描未见守卫，需评审现场确认）。

| # | 迁移器 | 目标对象 | 类型 | 幂等档 | 实体可映射？ | 退役批次（§5） |
|---|--------|----------|------|--------|--------------|----------------|
| 1 | AiAuditResultColumnMigration | vulnerabilities.ai_audit_result MEDIUMTEXT | DDL | B（catch） | 是（实体有列） | D1 |
| 2 | AuditPathGroupColumnMigration | vulnerability_audit_paths.group_key/derived_from | DDL | B（catch） | 是 | D1 |
| 3 | AuditTaskArtifactSnapshotMigration | audit_task 制品快照列 | DDL | A（7 处守卫） | 是 | D1 |
| 4 | AuditTaskQueryIndexMigration | audit_task 查询索引 | 索引 | A | 否（@Table@index 部分覆盖） | D2 |
| 5 | AgentConversationLogIndexMigration | agent 会话日志索引 | 索引 | A | 否 | D2 |
| 6 | BusinessLineMigration | business_line 列+数据回填 | DDL+数据 | A（12 处守卫） | 是 | D1 |
| 7 | CallGraphBuildStateColumnMigration | call graph build 状态列 | DDL | A | 是 | D1 |
| 8 | CallGraphFingerprintColumnMigration | project_configs 指纹列宽 | DDL | B（catch） | 是 | D1 |
| 9 | CodeQlRuleMigration | codeql 规则种子/迁移 | 数据 | A（空表守卫：findAll().isEmpty() 才执行，实地复核确认） | — | D3 |
| 10 | CredentialAccessKeyColumnMigration | credentials.access_key | DDL | A | 是 | D1 |
| 11 | DifyRetiredColumnMigration | dify 退役列清理 | DDL | A | 部分 | D3 |
| 12 | EnvVariablesValueColumnMigration | env_variables.var_value MEDIUMTEXT | DDL | B（catch） | 是 | D1 |
| 13 | FindingEvidenceJsonColumnMigration | finding_evidence.evidence_json MEDIUMTEXT | DDL | B（catch） | 是 | D1 |
| 14 | PhpGraphSnapshotMigration | php 图快照表 | DDL | A（1 处） | 是 | D1 |
| 15 | ProjectFindingLifecycleMigration | project_findings 生命周期列 | DDL | A | 是 | D1 |
| 16 | SastRuleJavaDeepConfigMigration | sast_rule 配置回填 | 数据 | A | — | D3 |
| 17 | SbomSchemaMigration | sbom 表 | DDL | A | 是 | D1 |
| 18 | SecurityAgentEvidenceMetadataMigration | 证据元数据列 | DDL | A（8 处） | 是 | D1 |
| 19 | VulnIntelFullTextIndexMigration | 情报库全文索引 | 索引 | A | 否 | D2 |
| 20 | VulnerabilityCallGraphColumnMigration | vulnerabilities.call_graph MEDIUMTEXT | DDL | B（catch） | 是 | D1 |
| 21 | VulnerabilitySlinkColumnMigration | vulnerabilities.slink | DDL | A | 是 | D1 |
| 22 | VulnerabilityTypeCatalogMigration | 漏洞类型目录数据 | 数据 | A | — | D3 |

**特殊初始化器（不退役，理由）**：

| 初始化器 | 职责 | 处置 |
|----------|------|------|
| Neo4jConstraintInitializer | Neo4j 约束/索引 | **保留**——Flyway 不管 Neo4j |
| UploadRootStartupMigrator | 文件系统目录迁移 | **保留**——非 DB 域 |
| DataInitializer | admin/env 种子 | 保留（可选后续转 Flyway R 可重复迁移，非必须） |
| RepositoryStorageInitializer / AgentRecordRbacInitializer | 存储路径/RBAC 种子 | 保留（种子语义，非 schema 迁移） |
| SastRuleMigrationService | 规则目录版本迁移（运行期也会调） | 保留（非纯启动迁移） |

### 1.3 核心风险

1. **存量库 schema 漂移**：不同部署的库由不同版本的 ddl-auto 长出来，列宽/索引/字符集可能不一致——直接按"实体模型"出基线 DDL 会与存量库冲突
2. **双写打架**：ddl-auto=update 与 Flyway 共存期间，同一列的两种来源可能互相覆盖（如列宽）
3. **迁移器与 Flyway 重复执行**：退役前的迁移器若在 Flyway 已建的表上再跑，B 档（catch 容错）会继续吞错，无害但脏日志；C 档有行为风险

---

## 2. 目标 / 非目标

**目标**：
1. schema 变更可版本化、可审计、可回滚（前滚式回滚：down 脚本入评审）
2. 存量部署零数据损失接入版本化
3. 滚动发布期多实例不互踩（Flyway 自带库级锁，配合第十批次租约）

**非目标**（本方案明确不做）：
- Neo4j 的版本化（独立议题）
- 存量数据的清洗/修复
- 把 ddl-auto 历史差异反向对齐（baseline 接受现状，不做"理想 schema"重整）

---

## 3. 基线策略（核心决策，评审重点）

### 3.1 推荐策略：`baseline-on-migrate` + 存量库照单全收

```
V1  = 空（仅占位，baseline 版本号）
V2  = leader_lease + last_heartbeat_at（第十批次新增，ddl-auto 已建——见 3.3 处理）
V3+ = 全部新增 schema 变更（唯一入口）
```

- **存量库**（已跑过任意旧版本）：首次启动带 Flyway 的版本时，`baseline-on-migrate=true` + `baseline-version=1` 自动把**现状 schema 登记为版本 1**，然后执行 V2+。**不比对、不修复、不拒绝启动**——现状即基线。
- **新库**：同样 baseline 到 1 后走 V2+。**V3 起必须完整自建能力**（见 3.2，新库不再有 ddl-auto 兜底）。

### 3.2 ddl-auto 的两段退出

| 阶段 | ddl-auto | Flyway | 说明 |
|------|----------|--------|------|
| P1 准备 | update | enabled=false | 依赖/目录/CI 校验就绪，零行为变化 |
| P2 共存 | **update** | enabled=true + baseline-on-migrate | 存量库打基线；ddl-auto 继续兜底（新列仍由 Hibernate 建）；观察期 ≥1 个发布周期 |
| P3 校验 | **validate** | enabled=true | 实体↔库差异即启动失败；**schema 演进唯一入口变为 V(n)** |
| P4 退役 | validate | enabled=true | §5 迁移器分批删除 |

**为什么 P2 共存期保留 ddl-auto=update**：V3+ 的完整自建能力需要多个版本积累（存量列全部在 V(n) 重建一遍成本高且风险大）；共存期让 ddl-auto 继续负责"新库从实体建表"，Flyway 负责"增量与不可映射对象（索引/全文/数据回填）"，各管一段不打架（ddl-auto 只增列不改索引，Flyway V(n) 不 ALTER ddl-auto 管的列宽）。

**P3 切换 validate 的前置条件（硬门禁）**：V(n) 已覆盖"从零建库到当前 schema"的完整链路（`flyway.clean+ migrate` 在空库冒烟通过——仅 CI 环境，生产禁 clean）。

### 3.3 第十批次遗留物（leader_lease / last_heartbeat_at）

按 P2 时间点二选一（评审定）：
- **方案 a（推荐）**：V2 脚本 `CREATE TABLE IF NOT EXISTS leader_lease ...` + `ALTER TABLE audit_task ADD COLUMN IF NOT EXISTS`(MySQL 8 不支持 IF NOT EXISTS——改为守卫式存储过程或沿用迁移器 B 档 catch)——**复杂**；
- **方案 b（务实推荐）**：V2 留空注释说明"该两对象由 ddl-auto/实体 + 既有代码建"，Flyway 基线只登记不动它们；P3 前的某个 V(k) 再补 `CREATE TABLE`（幂等守卫式）供新库自建。

---

## 4. 迁移器退役顺序（D1→D3，与 §6 路线图挂钩）

**D1（P3 后即可）——实体可映射列的兜底迁移器（#1,2,3,6,7,8,10,12,13,14,15,17,18,20,21）**：
这些列全部在 JPA 实体上有定义，ddl-auto=update 时代一直能自动建；转 validate 后新库由 V(k) 完整建链路承担，存量库已建。**直接删除**，不转 V(n)（历史已生效）。

**D2——索引/全文类（#4,5,19）**：转成 V(n) 索引脚本（守卫式），确认 Flyway 在存量库执行幂等（索引已存在→脚本内守卫跳过）后删除迁移器。

**D3——数据回填类（#9,16,22 + #6 数据部分 + #11）**：
- #9 CodeQlRuleMigration 实地复核确认为空表守卫式（幂等安全），按常规转 V(n) 或随种子机制保留
- 其余转 V(n) 一次性回填脚本（WHERE 守卫幂等）后删除

**永不退役**：§1.2 特殊表所列（Neo4j/文件系统/种子/RBAC）。

---

## 5. 回滚策略

- **应用回滚**：V(n) 只前滚。发布失败回滚二进制时，V(n) 已执行的字段若新代码独占，出 `V(n+1)` 反向脚本（评审必查项：每个 V(n) PR 必须附 down 脚本或"无需 down"的理由）
- **P2→退回 P1**：`flyway.enabled=false` 即回，基线表残留无害
- **P3 后误发不兼容实体**：validate 失败拒启动（这正是要的效果），回滚二进制即可
- **极端**：`flyway repair`（修历史记录）仅在评审确认后人工执行；`flyway clean` 生产环境通过 `clean-disabled=true`（默认）永久禁用

---

## 6. 实施路线图（评审通过后执行）

| 批次 | 内容 | 验收 |
|------|------|------|
| P1 | 引入 flyway-core 依赖；`db/migration` 目录 + V1 占位；`spring.flyway.enabled=false`；CI 增加脚本命名/版本号检查（防跳号） | 全量测试绿；行为零变化 |
| P1.5 | B 档迁移器的 catch 日志降噪（warn→debug，启动日志卫生）；#9 已复核为幂等，无需整改 | 启动日志无重复 ALTER 报错 |
| P2 | `enabled=true + baseline-on-migrate + baseline-version=1`，ddl-auto 保持 update；V2 按 §3.3 方案 b；灰度一个发布周期 | 存量库启动日志出现 baseline 登记 + V2 执行；无 Duplicate/冲突错误 |
| P3 | `ddl-auto=validate`；前置：空库 clean+migrate 冒烟（CI，MySQL service container）；新增列走 V3+ | 空库一键建全 schema 冒烟通过；存量库 validate 通过 |
| P4 | 按 §4 D1→D2→D3 分三个 PR 删迁移器 | 每批删除后全量测试绿 + 冒烟通过 |

每批次独立 PR、独立可回滚；P2/P3 之间强制隔一个发布周期。

---

## 7. 评审要点清单（请评审人逐项确认）

1. §3.2 P2 共存期"ddl-auto 继续管新库建表、Flyway 管增量"的分工是否接受（替代方案：P2 即冻结实体变更，全部走 V(n)——发布节奏慢但更严格）
2. §3.3 leader_lease 的 V2 处理选 a 还是 b
3. §4 D1 批次"直接删除不转脚本"是否接受（依据：列已存在于全部存量库，新库由 P3 前置冒烟保障）
4. B 档（catch 容错）迁移器在 Flyway 时代继续吞错的接受度（P4 D1 批次即删除，窗口很短）
5. P2 灰度周期时长（建议 ≥1 周/一个发布周期）

---

## 8. 评审决定（2026-10-19 · 授权按 §7 要点逐项确认）

| # | 要点 | 决定 | 理由 |
|---|------|------|------|
| 1 | P2 共存期分工（ddl-auto 管新库建表、Flyway 管增量） | **采纳** | 现有部署全部经 ddl-auto 长成，冻结实体变更的替代方案发布节奏代价高；共存期"各管一段"冲突面最小（ddl-auto 只增列不改索引，V(n) 不 ALTER ddl-auto 管的列宽） |
| 2 | leader_lease 的 V2 处理（a 脚本化 / b 基线登记） | **b（基线登记）** | MySQL 8 不支持 ADD COLUMN IF NOT EXISTS，方案 a 需存储过程守卫，复杂度不成比例；第十批次产物由实体+ddl-auto 建，P3 前的 V(k) 再补幂等 CREATE 供新库自建 |
| 3 | D1 批次"直接删除不转脚本" | **采纳** | 15 个迁移器覆盖的列全部存在于任何已运行部署（ddl-auto=update 时代自动建）；新库由 P3 前置冒烟（空库 clean+migrate 全链路）保障，删除不丢失任何可达状态 |
| 4 | B 档迁移器在 Flyway 时代继续吞错的接受度 | **接受（窗口极短）** | B 档的 catch 在 Flyway 下只会吞"列已存在"类重复错误（无害）；P4 D1 批次即删除全部 B 档实体列迁移器，暴露窗口 ≤1 个发布周期 |
| 5 | P2 灰度周期 | **1 个完整发布周期，且 ≥7 天** | 覆盖至少一次全量部署节奏（含重扫/增量/多实例启动路径），观察 baseline 登记与 V2 执行无冲突 |

**启动决定**：按 §6 路线图启动 P1（本日执行）；P1.5 同批；P2 待 P1 合入后的下个发布窗口。
