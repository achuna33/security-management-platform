# 入口巡检这条轨道

事实取数日期 **2026-12-16**。规矩同 `architecture.md`：只写类名、配置键，拿不准按类名搜。缺陷审计那条轨道的全貌在 `architecture.md`，这里只写巡检。

缺陷审计（`HitDefectAuditOrchestrator`）审的是「静态扫描已经报出来的命中」；入口巡检问的是另一件事：**没人报过的入口，有没有漏掉访问控制**。深链基准的漏洞，静态扫描一例都报不出来（`AICodeaudit/eval/README.md`，2026-10-31），全靠这条轨道，所以漏检多出在这里。

## 和缺陷审计的三点不同

- **审的对象是入口，不是命中。** 清单里有哪些入口、哪些被挑去审，决定了能发现什么的上限。没被挑中的入口，模型再强也看不到。
- **失败了是安静的。** 没进清单、没被选中、审了没过守门，在页面上都是「什么都没有」，不报错。漏检要靠对账找出来，等不到告警。
- **守门更保守。** 巡检的结论会新建漏洞行（引擎码 `AI_PATROL`）；证据不足的只计数、不落库（`PATROL_EVIDENCE_GAP`），为的是不让误报涌进台账。

## 一个入口要过五道关

```
① 进清单   按语言的入口提取器（Java 是 AnnotationRouteEntryExtractor），汇总在 EntryInventoryService
② 被选中   打分 ≥ ai.audit.entry-patrol.priority-floor（默认 3）。PatrolCoverage.select 负责挑，
           没选中的按原因记进任务摘要里 coverage 的 excluded
③ 审到     PiAgentLoop（INSPECTION 场景）。轮数 ai.audit.entry-patrol.max-turns（默认 8）；
           形参带外部 ID 或角色参数的入口提到 14
④ 过守门   EntryPatrolOrchestrator.evidenceGuard
⑤ 看得见   PatrolConclusionWriter 写结论 → 漏洞快照行（vulnerabilities）→ 台账行（project_findings）
```

一审之后还有两步，各自带开关：

- **深审**（`EntryPatrolDeepAuditService`）：对一审「确认」或「待复核」的权限类结果行，再做一次定向复核，结论写进结果行的 `deep_verdict` 等列。要判「可绕过」，触发参数、放行路径的代码位置、PoC 三样都要有，缺一样降为待复核。
- **对抗复核**（`AdversarialRecheckService`）：另起一个「反驳者」会话，只喂结论和证据引用，不喂一审的思考过程。会话失败一律记「不确定」，不动一审结论。

另外有一个不依赖入口清单的先行单元（情报单元，按已知漏洞指纹先定位一遍），默认开着。

扫描成功后默认自动发起巡检（`EntryPatrolAutoListener`）。

## 漏了一个入口：按五道关对账

先定位用户说的入口（哪个文件、哪条路由），再从⑤往①查。后面有记录、前面没有，问题就在断掉的那一环。

| 断在哪 | 怎么确认 | 确认后动哪里 |
|---|---|---|
| ① 没进清单 | 清单接口（`EntryPatrolController` 的 `/entries`）返回里没有它 | 对应语言的提取器。先给这个形态补一条会失败的单元测试，再改提取 |
| ② 没被选中 | 任务摘要里它挂在 `excluded` 的 `PRIORITY_FLOOR` 下 | 打分规则（`EntryScoring`、提取器的 `score()`）或门槛分。降门槛之前先算多审多少入口、多花多少 token |
| ③ 没审到或没审完 | 结果行是 `failed`、`skipped`，或者轮数用完没出结论 | 超时与轮数；参数画像（决定能不能提到 14 轮） |
| ④ 被守门降级 | 结果行是 `review`，`detail` 以 `PATROL_EVIDENCE_GAP:` 开头 | `evidenceGuard` 的语义。改之前先读几条被拦下的论证卡 |
| ⑤ 审到了看不见 | 结果行是 `confirmed`，但 `vulnerability_id` 是空，或快照行没挂上台账 | 落库和读侧的归并，不是模型的问题 |

接口没有实地调用过；列名按实体注解核对过。

## 打分与轮数：最容易悄悄漏人的两处

- **打分公式**（提取器的 `score()`）：基础 1 + 管理面 4 + 外部 ID 3 + 角色参数 3 + 写操作 2，门槛默认 3。一个普通的只读查询入口刚好压线，任何一项该加的分没加上，它就掉出门槛。
- **「外部 ID」认得很窄。** 形参名以 id 或 uid 结尾才算。`EntryScoring.EXTERNAL_ID_SUFFIXES` 多认几种（no、code、key、token、sn、ticket），但都不认复数：批量 ID 形态的形参既拿不到加分，也吃不到 14 轮。新打分口径在 `ai.audit.entry-patrol.scoring-v2-enabled` 后面，默认关。
- **轮数。** `AICodeaudit/eval/README.md` 第 3 轮记过「8 轮追不完 4 跳链」。参数画像判错，就等于轮数不够。

改打分先看 `EntryScoringV2Test`，改挑选逻辑先看 `PatrolCoverageTest`，照它们的写法加用例。

## 结果存在哪：三层

| 层 | 表 | 关键列 |
|---|---|---|
| 巡检任务 | `entry_patrol_jobs` | `status`、`total_count`、`confirmed_count`、`review_count`、`rejected_count`、`skipped_count`、`failed_count`、`result_summary`、`options_json`、`error_message` |
| 逐入口结果 | `entry_patrol_results` | `verdict`、`category`、`priority_score`、`takes_external_id`、`takes_role_param`、`ownership_binding`、`detail`、`vulnerability_id`、`deep_verdict`、`deep_vulnerability_id`、`tokens`、`duration_ms` |
| 快照行 → 台账行 | `vulnerabilities` → `project_findings` | 快照行靠 `finding_id` 挂上台账 |

结果行的 `verdict` 五种：`confirmed`（有漏洞）、`review`（待复核）、`rejected`（入口安全）、`skipped`、`failed`。深审的 `deep_verdict` 是另一套取值：`BYPASS_CONFIRMED`、`NEEDS_REVIEW`、`NOT_BYPASSABLE`。

```sql
-- 某个入口最近几次巡检的结论（文件名或路由二选一）
SELECT id, job_id, verdict, category, priority_score, takes_external_id, takes_role_param,
       vulnerability_id, deep_verdict, deep_vulnerability_id, tokens, duration_ms, created_at
FROM entry_patrol_results
WHERE project_id = ? AND (file_path LIKE ? OR route = ?)
ORDER BY id DESC LIMIT 20;

-- 一批巡检的结论分布
SELECT verdict, category, COUNT(*) FROM entry_patrol_results
WHERE job_id = ? GROUP BY verdict, category;

-- 审到了却看不见：一审确认，但没挂上快照行，或快照行没挂上台账
SELECT r.id, r.logical_id, r.vulnerability_id, v.id AS snapshot_id, v.finding_id
FROM entry_patrol_results r
LEFT JOIN vulnerabilities v ON v.id = r.vulnerability_id
WHERE r.job_id = ? AND r.verdict = 'confirmed'
  AND (v.id IS NULL OR v.finding_id IS NULL);
```

查询没有在库上跑过，列名按实体注解核对过。连接方式见项目技能 `manual-review-analysis`。

## 配置：巡检这一族

默认值取自代码里的注解。配置文件 `AICodeaudit/backend/src/main/resources/application.properties` 里，巡检族只设了一项（深审开关），其余都是默认值。开关的台账在 `AICodeaudit/contracts/feature-flags.md`，加开关时在那里补一行。

| 配置键 | 代码默认 | 配置文件 | 管什么 |
|---|---|---|---|
| `ai.audit.entry-patrol.enabled` | true | 未设 | 总开关 |
| `ai.audit.entry-patrol.auto-start-after-scan` | true | 未设 | 扫描成功后自动巡检 |
| `ai.audit.entry-patrol.priority-floor` | 3 | 未设 | 门槛分 |
| `ai.audit.entry-patrol.max-turns` | 8 | 未设 | 每个入口的轮数上限（外部 ID、角色参数入口为 14） |
| `ai.audit.entry-patrol.max-entries-per-batch` | 200 | 未设 | 每批最多审多少入口 |
| `ai.audit.entry-patrol.default-concurrency` | 3 | 未设 | 一个巡检任务内的并发 |
| `ai.audit.entry-patrol.job-concurrency` | 2 | 未设 | 同时跑几个巡检任务 |
| `ai.audit.entry-patrol.deep-audit-enabled` | false | **true** | 深审 |
| `ai.audit.entry-patrol.deep-audit-max-turns` | 12 | 未设 | 深审的轮数上限 |
| `ai.audit.entry-patrol.intel-pass-enabled` | true | 未设 | 情报单元 |
| `ai.audit.entry-patrol.scoring-v2-enabled` | false | 未设 | 新打分口径 |
| `ai.audit.entry-patrol.config-discovery-enabled` | false | 未设 | 让巡检能读到 yml、properties、xml，并把配置清单注入提示词 |
| `ai.audit.entry-patrol.methodology-v2-enabled` | false | 未设 | 提示词并入方法论增量（`EntryPatrolPrompts`） |
| `ai.audit.entry-patrol.skill-id` | 空 | 未设 | 绑定技能包 |
| `ai.audit.entry-patrol.adversarial-recheck-enabled` | false | 未设 | 对抗复核 |
| `ai.audit.entry-patrol.harvest-enabled` | false | 未设 | 巡检接入末轮收割 |
| `ai.audit.entry-patrol.quota-pause-enabled` | false | 未设 | 配额耗尽时暂停（续跑是 `ai.audit.entry-patrol.quota-auto-resume`） |
| `ai.audit.entry-patrol.skip-audited-enabled` | false | 未设 | 按入口指纹跳过已审过的入口（`PatrolSkipAudited`） |
| `ai.audit.entry-patrol.root-cause-merge-enabled` | false | 未设 | 同一控制面根因的发现归并 |
| `ai.audit.defect-view-union-patrol-enabled` | false | 未设 | 缺陷审计页并上巡检行 |
| `audit.authorization-operation-units.enabled` | false | 未设 | 按「授权操作单元」组织巡检的协调器（`EntryPatrolV2Coordinator`） |

## 必读的先验：巡检发现丢失的整改

`AICodeaudit/开发设计方案-入口巡检发现丢失整改.md`（2026-11-23）。一次 50 例的端到端实跑里，Agent 识别出 32 个金标准漏洞，页面上以正确结论可见的只有 1 个——不是没审到，是审到了以后被弄丢。三处原因都是实现缺陷：

- 重扫时把巡检落的那批漏洞行整体清空。
- 深审的结论列写得太长，读侧认不出，归并成「需要人工复核」。
- 缺陷审计页默认不把巡检行并进来。

上一节那批默认关的开关，就是从这份文档来的。

**文档里的状态会过期，别照抄。** 这份文档的状态栏写的是「已实现、未提交」，那是 11-23 当天的情况；这批改动已在 2026-11-24 提交（`9c1e2336`）。有没有部署到你在用的环境，要看那个环境的版本。读到任何设计文档里的「已合入、未合入」，都先用 `git log -- <目录>` 核对一遍。

## 开审前的 Service 预读

巡检开审前有一步「把入口调用的 Service 源码预读进提示词」（`EntryPatrolOrchestrator` 里的 `preloadCalledServices`）：从入口源码抓 `xxxService.method(` 调用，最多预读 3 个 Service 文件（先找 XxxServiceImpl，再找 XxxService，各截 8KB），拼进用户提示词的「预加载」段，同时计入该单元 SAST 只读传感器的文件域。

- 2026-10-31 上线到 2026-12-16 之间它恒为空：抓到的是字段名（`batchOrderService`），文件名是类名（`BatchOrderService.java`），查找又区分大小写，永远对不上。16 例深链 Java 的入口 0 命中，没有测试、没有日志，`AICodeaudit/eval/README.md` 第 4 轮「加上它分数没变」就是这个原因。
- 2026-12-16 修复（`isClassFileNamed`，单元测试 `EntryPatrolServicePreloadTest` 8 例）：文件名匹配忽略大小写；同名类分散在多个包时优先入口同目录的，全局唯一才跨目录取，多个且都不在入口目录下就不注入——提示词让模型「无需再读」，注错源码会误导审计（实跑里 safe 样例曾被我预读成漏洞孪生样例的同名 Service）。
- 要看它有没有生效：容器里 `/app/logs/audit.log` 搜 `Service 预加载：入口调用类=`（DEBUG 级，只落文件，`docker logs` 里没有），`命中文件=[]` 就是没读到。
- 修复有没有用（深链 Java，两臂各 3 轮，入口级）：漏洞确认 31/36 → 34/36、token −8.5%，但两臂各自的轮间波动就有 ±1 例，**判定不了召回率有变化**；能确认的是机制生效（实跑 14 个带 Service 调用的单元全部命中）。记录见 `AICodeaudit/eval/README.md`「入口巡检：Service 预加载查找修复前后对比」。

## 关联层行：只按缺陷组件拆（2026-12-16 修复，未实跑）

巡检确认后的落库有两步：主行锚在入口；`persistSecondaryRefs` 再给缺陷链上的其他文件各追加一条「入口巡检(关联层)」finding（至多 3 条，归档里读不到就丢弃）。主行语义与指纹不变，关联行只作锚点富化，标题前缀可辨识。

- 2026-12-16 之前它按 `risk_evidence` 论证文字里出现的文件名拆。模型论证时常把 safe 的同类入口当正面对照写进论证（「同库对照组 X.java:23 实现了属主比对，本链缺失」），也引用本来正确的控制（「登录拦截有效（LoginTokenInterceptor.java:L60）」），这些文件上因此挂了漏洞行。深链 Java 实跑里两臂各有 5、6 处（`AICodeaudit/eval/README.md`「Service 预加载查找修复前后对比」备注第 1 条）。
- 现在只认 `defect_components[].code_ref`（纯函数 `chainFileHints`）。不认 `evidence_refs`：`code_ref` 证据同样会引用「非漏洞点」。测试 `EntryPatrolSecondaryHintsTest`。
- 代价：模型只在论证里点名、没列进组件的缺陷位置不再落关联行。主平台真实数据回放（`AICodeaudit/eval/README.md`「关联层行只按缺陷组件拆」）：现存 271 条关联层行里 77 条不再产生，其中 51 条落在正确的控制、对照范例或被上游击穿的控制上，14 条是真缺陷位置，12 条判不了。遇到锚点缺失，该修的是模型把缺陷构成列全（提示词只约束输出格式），不是回到按文字拆。
- 存量不自动消失：已有的关联层行要等对应项目重扫才重写。
- 评分器按文件基名匹配、分不清主行和关联层行，文件级分数仍不可用，比入口级。
- 没有实跑：修复后的构建没上过平台，验证靠单元测试和离线回放。

## 想知道什么，去哪看

| 问题 | 去处 |
|---|---|
| 巡检为什么没审某个入口 | 先查清单（`/entries` 接口），再查任务摘要里 `excluded` 的 `PRIORITY_FLOOR` |
| 巡检为什么慢、为什么贵 | `entry_patrol_results` 的 `tokens`、`duration_ms`；`ai.audit.entry-patrol.max-turns`；重扫是否全量重跑（`ai.audit.entry-patrol.skip-audited-enabled`） |
| 巡检为什么停了 | `entry_patrol_jobs` 的 `status`、`error_message`；配额耗尽看 `ai.audit.entry-patrol.quota-pause-enabled` |
| 巡检的提示词在哪 | `EntryPatrolPrompts`、`EntryPatrolDeepAuditPrompts`、`AdversarialRecheckPrompts`。写在代码里，不读数据库里的模板 |
| 巡检的规划和多 Agent 演进 | `AICodeaudit/docs/entry-patrol-track-dev-design.md`；`multi-agent.md` |
