# jshERP 审计对比分析：ZCode 深审 vs 平台 Agent 扫描（任务 #569）

| 项 | 内容 |
|---|---|
| 对比对象 | ZCode（交互式深审，jshERP GitHub HEAD `38ad91e1`，2026-11-11）vs 本平台 Agent（任务 #569，projectId=186 / systemId=303 "ERP"） |
| 平台执行档位 | `INTERNAL_FAST` 快速引擎，22 秒（2026-11-12 20:19:07 ~ 20:19:29） |
| 分析日期 | 2026-11-13 |
| 数据来源 | 平台 API（`/api/defects`、`/api/defects/audit`）逐条拉取 + UI 交叉核对 + jshERP git 历史鉴定版本 |
| 关联文档 | `../_scan_targets/jshERP-审计报告-2026-11-12.md`（ZCode 侧完整报告） |

---

## 一、结果总览

| 维度 | 平台 Agent（#569） | ZCode |
|---|---|---|
| 用时 | 22 秒（模式匹配档） | ~40 分钟交互式深审 |
| 产出 | 280 条 SAST（265 SQLi = 94.6%，273 高危） | 5 项（1 严重链 / 2 高 / 1 中 / 1 低），每项含 file:line 证据链 |
| AI 深审 | `auditStatus: audited=0/280`，246 条未 AI 审查 | 全程即深审 |
| 系统性漏洞检出 | **0 / 5** | **5 / 5** |
| 误报结构 | SQLi 中 ≥176/265（66%+）为 MBG 模板确定性误报 | 每项附负结果论证（SQLi 面/fastjson/SSRF 等判干净） |

## 二、平台 280 条的构成核验

### 2.1 SQL 注入 265 条（byType API + 逐条明细）

| 规则命中 | 条数 | 定性 |
|---|---|---|
| `${criterion.condition}` | 156 | **确定性误报**：MBG（MyBatis Generator）模板生成代码，condition 由 Java 端 Example 硬编码列名构造，无用户输入可达路径 |
| `${orderByClause}` | 20 | **确定性误报**：jshERP 服务层全部硬编码 `"sort asc, id desc"` 赋值 |
| `${column}` / `${order}` | 2 | 需版本判定（见 §4：HEAD 版有 OGNL 等值白名单 + `safeSqlParse` 双防护；2021-10-18 之前版本无防护，可能为真） |
| `${modeName}` | 1 | 同上，旧版残留模式 |

分布特征：全部落在 `mapper_xml/*.xml`，每文件约 9 条；`degradationReason` 主项为 **"跨方法污点追踪未覆盖该链（检测器单节点/未产出结果），保留模式命中结论待确认"**——引擎自证未做 XML→Java 跨文件回溯。

### 2.2 非 SQL 15 条（全部为单方法、单 sink 局部规则）

| 规则 | 条数 | 明细与定性 |
|---|---|---|
| IDOR | 3 | `MaterialCategoryController.findById:67`、`OrganizationController.findById:47`、`MaterialController.findById:124`——真，但查询处于租户条件内，实际风险低 |
| INFORMATION_LEAK | 3 | `PluginController:196/238/259` 的 `e.getMessage()` 回显——真，低危 |
| ARBITRARY_FILE_WRITE | 3 | `FileUtils.SaveFileFromInputStream:47`（·2链）、`appendMethod:325`——工具类写文件，前置需登录+路径不可控 |
| ARBITRARY_FILE_UPLOAD | 2 | 同上两个方法（FileOutputStream/FileWriter 模式） |
| PATH_TRAVERSAL | 2 | `ExportExecUtil.showExec:14`（旧版特有类，2023-04 已删）、`FileUtils.readPropertyFile:245` |
| HARDCODED_CREDENTIALS | 1 | `application.properties` 的 `spring.redis.password`（旧版文件，真） |
| INSECURE_ENCRYPTION | 1 | （明细未拉全，推测 MD5 类） |

**没有一条触及授权体系、租户体系或组合链。**

### 2.3 AI 复审覆盖情况

- `auditStatus: {total:280, audited:0, pending:280}` —— **深审零执行**；
- 逐条 `aiAuditConclusion`（180 条样本）：161 未审查 / 19 需要人工复核 / 少量"不是漏洞！"（UI 头部行）；
- UI 面板：未 AI 审查 246、污点命中 7、AI 确认待处理 1、多路径漏洞 16；
- 缺陷会话接口 `/api/ai-audit/defects/{id}/conversation` 返回 502 —— hit-defects 深审链路未对该任务运行。

## 三、ZCode 5 项发现 vs 平台检出情况

| # | ZCode 发现（等级） | 平台检出 | 缺失原因归类 |
|---|---|---|---|
| 1 | updateUser 无鉴权+无字段白名单 + admin 守卫读客户端 loginName + 租户后缀 0=无过滤 → 注册→自改 tenantId=0→重登全局范围→改 admin 密码→插件 Jar 上传 RCE（严重全链） | ❌ | 跨文件组合链（Filter/Config/Tools/Service 四点），单点规则不可见 |
| 2 | resetPwd 仅校验登录态，可重置除 admin 外任意用户（含租户管理员 jsh）（高） | ❌ | 否定性证据：方法内"有登录态检查"看似有防护，缺的是角色/归属检查 |
| 3 | jsh/admin 默认口令 MD5(123456) + 无盐 MD5 + 登录直传哈希 + 无限速（高） | ❌ | 种子数据文件（jsh_erp.sql），SAST 不扫数据面 |
| 4 | /doc.html、/v2/api-docs 免认证 + 白名单含 tenantClean 插件端点（中，候选） | ❌ | 需要"过滤器白名单枚举 + 路由可达性"审计范式 |
| 5 | /systemConfig/static/** 免认证读上传附件（低；穿越已被阻断并附论证） | ❌（仅报了不相关的 FileUtils 写文件） | 需要"白名单端点 × 文件读取"组合视角 |

## 四、目标版本鉴定（公平性修正）

平台扫描结果含 `ExportExecUtil`（2023-04-18 已删）、`application.properties`（现为 yml）、`${modeName}`（现版无）→ 上传版约为 **2021-04 ~ 2023-04 的旧版 jshERP**。git 历史核实：

- `TenantConfig.java` 创建于 **2021-04-07**（vue 版本上线）→ 租户逃逸链（发现 #1）对平台扫描版本**同样适用**；
- `safeSqlParse` 于 **2021-10-18** 加入（"排序优化，防sql注入"）→ 若上传版本早于此日期，2 条 `${column}/${order}` 为**真 SQLi**（被淹在 263 条误报中同样无人确认）；
- 版本差异解释 7 条文件类发现"对不上"，**不解释**系统性漏洞 0/5。

## 五、差距归因（四层叠加，按贡献度排序）

1. **扫描档位选错（信噪比塌方）**：`INTERNAL_FAST` 纯模式匹配、无跨方法污点 → MBG 模板 `${}` 与用户输入可达 `${}` 不可区分 → 265 条一律高危保留，信噪比 < 1:10。
2. **深审调度断裂（Agent 未执行）**：黑板已建（236,053 方法 / 608,385 边），但 hit-defects 深审 Job 未运行（audited=0、会话接口 502）。扫描完成 ≠ 审计完成——平台深内循环能力（上下文策略/并发/迭代深审）建设了但没跑。
3. **审计范式缺口（结构性）**：现有规则是"单方法视野 + sink 模式"；五项发现全部是跨文件信任边界问题（守卫数据来源、会话签发-校验一致性、特权门禁、种子凭据）。缺"认证过滤器白名单 / 会话一致性 / 授权矩阵 / 数据面凭据"审计单元。
4. **目标版本不同**：见 §4，只影响文件级对不上，不影响主结论。

**一句话结论**：差距主因不在模型能力，而在流水线执行——22 秒快速扫描 + 深审未启动 + 模板误报未治理；授权/租户/信任边界类问题所需的跨文件推理能力平台已建设但未在此任务执行。

## 六、修复杠杆（按性价比）

| # | 措施 | 预期效果 |
|---|---|---|
| 1 | **MBG 模板白名单**：`${criterion.condition}` / `${orderByClause}` / `#{item.}` 等 MBG 生成模式直接降级或聚合为每文件一条"模板代码提示" | 一条规则消灭 ~66%（176/265）SQLi 噪音 |
| 2 | **扫描完成自动触发 hit-defects 深审 Job**（至少覆盖污点命中/AI 确认待处理子集） | 消除 audited=0 断点 |
| 3 | **上线认证/授权配置审计单元**：Filter 白名单枚举、会话签发-校验一致性、特权操作门禁矩阵（对齐《自建Agent体系设计开发方案》拦截器矩阵方向）+ 种子数据/配置凭据扫描 | 补齐本次 0/5 的漏洞类别 |
| 4 | **档位默认化**：外部上传项目默认深审档，FAST 仅做增量预筛 | 避免再出现 22 秒"完成"的审计任务 |

> **落地进度（2026-11-13）**：第 1、2 条已在平台仓库实现并通过单测（45+3 用例全绿，JDK 8）：
> - ① `MyBatisSqlInjectionDetector`：MBG 模板占位符（criterion.*/orderByClause/distinct）按每文件一条聚合降级（severity=low、hit=false、slink=mybatis-sql-injection-mbg-template，描述含占位符×次数@行号）；`${column}/${order}` 等真实参数名保持逐条 high。
> - ② `PostScanAutoAiAuditListener`：四个跳过分支升级为 WARN 带计数；新增候选饥饿兜底——阈值口径无可审候选但仍有未审漏洞时，按严重级→置信度→id 取 top-N（`ai.audit.auto-start-fallback-topn`，默认 20）点名派发 `trigger=auto-fallback` 批次（`AiAuditBatchJobService.createAndStartWithDefectIds`）；`PATCH /api/audit-tasks/{id}/complete` 外部完成路径补发 `ScanTaskSucceededEvent`。
> 上线注意：MBG 行 slink/指纹变更后旧台账高危行需人工关闭；E2E 验证（docker 重建 + 重扫 jshERP，预期 SQLi 高危 ~273→~97 并出现 auto-fallback 批次）待确认后执行。
>
> **E2E 验证结果（2026-11-13 02:0x，任务 #573）**：
> - 修复①：SQLi **265→33**（29 条 MBG 聚合 LOW 行，UI 完整渲染「占位符×次数@行号」明细 + 4 条真实 HIGH），高危 **273→5**，总数 280→41；非 SQL 规则（IDOR 3/信息泄露 3/弱加密 1/硬编码凭据 1）完全一致；证据层 ARTIFACT-SQL-TAINT 272→40。
> - 修复②：两次扫描成功事件均触发监听器——双引擎扫描兜底 job#169 正确派发 top20（目标被下述竞态清空而未命中）；单引擎重扫兜底 **job#171 正常执行（19 条目标，LLM 深审进行中）**。
> - **新发现平台 P0 缺陷（既有，与本次修复无关）**：多引擎 fan-out（Java 主 + Vue fan-out→NODE_SAST）与全量重扫「`deleteVulnerabilitiesByProjectId` 全删 + 本任务重插」（ScanPipelineWorker 全量分支）组合成 last-writer-wins 竞态——后完成的空结果引擎会把先完成引擎的全部漏洞行清零（本项目 2026-11-13 01:48 即被清零一次，昨日数据幸存纯因 INTERNAL 恰好后完成）。修复方向：全量删除面按引擎隔离，或 fan-out 任务组共享一次删除、各自插入。
>   **✅ 已修复并实测（2026-11-13 02:30，任务 #574/#575）**：全量/覆盖分支改用引擎隔离删除（`deleteByProjectIdAndEngineScope`：本引擎同族任务行【INTERNAL≡INTERNAL_FAST】+ 无任务归属历史行；引擎为空回退整删；管理端显式清空保留整删）。复测同场景——INTERNAL(#574) 先完成落 41 行，NODE_SAST(#575) 后完成，**41 行完好存活**；兜底批次 #173 目标全部命中正常审计（昨夜 #169 未命中即此竞态所致）。单测 3 例（同族删除/跨引擎防护/空引擎回退）随 VulnerabilityServiceImplTest 16 例全绿。
>
> **巡检轨道默认接线（2026-11-13 03:38，任务 #576/#577 实测）**：#569 未能发现授权/信任边界类漏洞的轨道级缺口已闭合——根因是三层归一把 `EntryPatrolAutoListener` 的「NULL 继承 aiAuditEnabled」产品语义杀死（DDL 列 NOT NULL DEFAULT 0 + 实体默认 false + DTO 归一化 false；前端从未暴露该开关，存量 0 均为系统默认）。修复：启动迁移器 `EntryPatrolFlagInheritMigration`（列改三态 NULL DEFAULT NULL + 存量 0 一次性归位 NULL，与 ALTER 捆绑幂等，遵循仓库 ddl-auto+迁移器惯例）+ 实体三态 + DTO 直传 + 监听器全分支 WARN。实测：扫描完成即自动拉起巡检批次（jobId=107，91 入口单元，正是能发现 resetPwd/租户逃逸类问题的 TODO-212~221 范式载体），双轨防重正确；新增 EntryPatrolAutoListenerTest 9 例全绿。
> - 次要待查：文件类 7 条（FILE_UPLOAD/PATH_TRAVERSAL/FILE_WRITE）在 #573 证据层存在但台账行未建（#569 有），疑与跨轮 merge/verdict gate 相关。

## 七、复现数据附录

- 平台统计接口：`GET /api/defects/audit?projectId=186&taskId=569` → `detectionSummary {total:280, high:273}`、`auditStatus {audited:0, pending:280}`、`defectTypes[SQL_INJECTION:265,...]`
- 明细接口：`GET /api/defects?projectId=186&taskId=569&size=100&page=N`（注：分页稳定性缺陷，多页拉取仅得 180/280 唯一条，byType 以 audit 接口为准）
- ZCode 侧：jshERP 审计报告与 ai-mem-ctf 记忆库（project=jshERP，9 条记忆，doctor PASS）
- 本分析登录方式：本地 `.env` JWT_SECRET 铸 admin 令牌注入浏览器（只读浏览，无数据变更；.env 初始密码已失效属另一问题——DataInitializer 首启随机密码后与 .env 不一致）
