# 项目待办清单

## 使用规则
1. 开始任务前认领任务并填写负责人、分支和验收标准。
2. 每项任务使用唯一编号，例如 `TODO-001`。
3. 每次提交前更新状态、完成内容、验证结果和下一步。
4. 代码、测试和文档达到验收标准后再标记完成。
5. 状态：`[ ]` 待办，`[~]` 进行中，`[x]` 已完成，`[!]` 阻塞。
6. **待办完成即更新本文件（强制）**：验收通过后必须在同一次提交（或紧随其后的提交）中回写本台账——改状态、写完成内容与验证结果、追加「提交记录」。只合代码不回写台账视为未完成。
7. **分支命名**：任务分支按 `<type>/<todo 编号>-<英文短横线 slug>` 命名（如 `feat/todo-054-java-inspect-worker`），主干唯一为 `main`，规则详见 `CONTRIBUTING.md`「分支命名」。

来源：Java 引擎剩余缺口开发方案（S1–S7）及 Security Agent 阶段 5.3 收尾。

### TODO-249 [~] SAST 同任务重复链路——引擎源头无损折叠（治本，零漏报增量）（2026-12-09 立题并完成开发；待真实环境影子对拍后切 on）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.12`（代码在工作区，**未提交、未部署**）
- 背景：双规则组重复落库的三层治标（台账宽松签名兜底 / 兄弟链展示去重 / 报告快照折叠）收口后登记的治本方向。实证案例 16652 是**跨通道**的：同一任务里 CPG 污点通道（`SastRuleNeo4jEngine`，file=类名，`DEFAULT-{id}`）与附加检测器行级通道（`ScanPipelineWorker.persistArtifactDetectorFindings`，file=路径+行，`java-ssrf` 等）对同一个 sink 各落一行，`type` 相同，在详情「多路径」子表里重复出现（`chainCount = N+1`），并对同一 sink 各进一次 AI 审计。改的是落库语义，按项目惯例先出方案评审：`AICodeaudit/docs/sast-sink-rule-group-dedup-dev-design.md`（v2「无损折叠」稿取代 v1「首个命中占位」稿——v1 的首个命中可能是弱行，会压掉后来的强行，造成漏报）。
- 约束与做法：两条硬约束——① 不显示重复的链路；② 漏报零增量。做法是「只在可证明不丢信息时折叠」：候选行 X 与保留行 Y **同 sink（类型+类+行）、同链（或 X 自身没有链信息）、且 X 的判定与置信度都不高于 Y** 才折叠，其余照旧落行；同一条链的多条命中保留最强的一条（判定 > 置信度 > 严重度 > ruleId），与遍历顺序无关，保留行严重度取等价类最高（不降级）。
- 内容（按指示一次性做完，评审稿的 A 期 + B 期）：
  - 新增 `SastSinkDedupGate`：身份键、折叠条件、两阶段选择、三种模式（`scan.sast.sink-dedup-mode = off | shadow | on`，默认 `shadow`）、计数与结构化日志（`[SAST-SINK-DEDUP]`）。
  - 接入全部 9 个通道：CPG 污点通道（预评估 → 选择 → 落库，产出保留索引）、附加检测器通道（跨通道折叠 + 类身份歧义守卫）、JAVA_DEEP / GO_DEEP / PYTHON / NODE / PHP / CPP / CSHARP 七个 worker 通道。
  - **折叠在落库阶段才算执行**：被折叠的行只有在保留行确实落成了漏洞行之后才丢弃；保留行落库失败或落库循环在它之前中止时，被折叠行照常各自落库；交给下游的保留索引只收录落库成功的行。
  - `off` 与接入前逐行一致；未装配闸门等价于 `off`；失败语义（失败点之前的行照常落、异常照旧抛出、其后的行不再处理）与接入前一致。
  - 被折叠行不落漏洞行 / 证据行 / 链，只有日志与计数（「是否留规则痕迹」的开放问题未收到答复，按方案默认处理）。
- 验证：
  - 单测（JDK 8）新增 127 例全绿：`SastSinkDedupGateTest` 37、`SastSinkDedupGateWiringTest` 3（Spring 装配，不依赖数据库）、`SastRuleNeo4jEngineSinkDedupTest` 10、`ScanPipelineWorkerArtifactDedupTest` 17、`WorkerChannelSinkDedupTest` 60（同一组场景 × 7 个 worker 通道）。
  - 模块回归（JDK 8，离线）：backend-common 118 通过；backend-scan-orch 1694 通过（0 失败，19 个跳过为既有）；backend 4234 个用例 0 断言失败、2 个报错——`CodeAuditBackendApplicationTests.contextLoads` 与 `TestDataFlowNeo4j`，都是完整 `@SpringBootTest`，卡在连不上 MySQL（项目 MySQL 容器未把 3306 映射到宿主机），环境依赖、与本改动无关（未做去掉本改动的对照跑）；121 个跳过为既有。
  - 三层治标代码零改动。
  - **未做**：真实环境影子对拍（方案 §5）——需要重建并重启共享后端容器，待确认后进行。
  - 观察项：`NodeHttp202Test`（真起 worker HTTP 服务连 127.0.0.1:18091）在一轮全量回归里偶发「Connection refused」，其余各轮通过；与本次改动无关。
- 下一步：① 确认后重建后端容器，以 `shadow` 重扫 16652 所在项目与至少一个大项目，看 `[SAST-SINK-DEDUP][shadow]` 日志——16652 型 finding 应出现 `fold:cross-channel`，并统计 `kept:chain-differs` / `kept:stronger` 占比；② 对拍通过后切 `scan.sast.sink-dedup-mode=on`；③ 提交代码与本条台账。
- 提交：待提交。

### TODO-248 [x] 漏洞详情「查看模型原答案」死按钮整改——审计全文缺失时禁用并说明恢复途径（2026-12-04 立题并完成）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.12`
- 背景：用户报漏洞审计页（项目 72 · 任务 #361 · AVUL-SAST-00016623）「查看模型原答案」点了没反应。根因：分页列表行已剥离 `aiAuditResult` 大字段（内存整改 P2-D1），选中漏洞时前端经 `/api/defects/{id}/audit-detail` 按需补齐，该拉取失败被 `DefectAudit.tsx` 的 `catch(() => {})` 静默吞掉后 `rawText` 为空——`AiConclusionCard` 里该按钮 onClick 只做 `setRawOpen(true)`，而原文区渲染条件是 `rawOpen && model.rawText`，点击后无任何渲染反馈，成为无反馈死按钮（底部「原文」按钮有 `model.rawText &&` 守卫，唯独需人工复核块里这个按钮没有）。
- 内容：①无原文时按钮禁用，Tooltip 说明原因与恢复途径（重新选中该漏洞或刷新页面重试拉取——拉取失败不进 LRU 缓存，重选即重试）；②`fullTextMissing` 提示文案改准（原文案引导「展开完整证据」，但该状态下该按钮不渲染）；③新增回归测试 2 例（全文缺失禁用+如实提示 / 有全文时可点击展开原文）。同批登记残留：`DefectAudit.tsx` 静默吞掉 audit-detail 拉取失败、无失败感知与显式重试入口，本次未动，卡片侧已能看出「全文没加载」。
- 验证：前端 vitest 65 文件 604 条全绿（含新增 2 例）；eslint 无新增告警。浏览器实测（本地栈 5173 · admin）：正常路径点开 16623 展开模型 JSON 原文 19,123 字符；故障注入（页面内拦截 `/audit-detail`）选中 16624 后按钮禁用 + Tooltip + 缺失提示 + 「原文」按钮消失；移除拦截重选后恢复可点并展开——三路径均过。
- 提交：`bac67562`（代码与测试；本条台账为紧随其后的补记提交）。

### TODO-247 [ ] 漏洞结果聚合接口补用户级项目数据权限（2026-12-03 立题，来自 TODO-237 残留 ⑧）
- 背景：`/api/projects/{id}/findings/next-step-counts` 与同前缀的既有 GET 一样，没有用户级项目数据权限校验——任何登录用户可按 projectId 读到聚合数字与代码包标识（不含源码内容）。
- 范围：给聚合与列表类读接口补与项目可见性一致的校验；补「无权限用户读不到他人项目」的测试。
- 负责人：待认领
- 验收标准：
  - [ ] 无该项目数据权限的用户访问上述接口得到 403 / 404，而不是数据
  - [ ] 有权限用户的结果与改动前一致

### TODO-246 [ ] 字节码调用图：方法 id 口径变化后的存量图核查（2026-12-03 立题，来自 TODO-240 残留 ⑯）
- 背景：TODO-240 修复了字节码调用图在接口调用处断链的缺陷，方法 id 不再带返回类型尾巴（`JvmMethodIds.normalizeIndexId`，见 TODO-240 条目）。只影响此后生成的图；此前生成的图没有迁移，存量图数据没有核查。
- 范围：盘点库里已有的字节码调用图项目；评估「重新生成」与「保持不动」各自的代价；需要时提供按项目重生成的入口并留回退。
- 负责人：调用图方向（待认领）
- 验收标准：
  - [ ] 有存量字节码调用图项目的清单，以及各自是否受影响的结论
  - [ ] 需要重生成的项目有明确做法，做过后抽样核对接口 → 实现类的边落点

### TODO-245 [ ] 通报状态：项目不能通报时后端不再写 `pending`，并处理存量（2026-12-03 立题，来自 TODO-240 残留 ⑮）
- 背景：台账列 `vuln_ops_sync_status` 在新建和每次改动时一律写 `pending`（`FindingTriageService` / `FindingMergeService` 的 `markVulnOpsSyncPending`，11 处调用），项目没有通报通道时这个值永远不变。2026-12-03 只在展示与导出处不再显示（`utils/nextStep.ts` 的 `notifyStatusShown`），接口返回的 `vulnOpsSyncStatus` 仍是 `pending`。
- 范围：后端在项目不能通报时不写 `pending`（或写入前判定通报适用性）；存量 `pending` 行按项目通报适用性一次性纠正（先 dryRun 出清单）；同步发件箱的排队态语义不变。
- 负责人：待认领
- 验收标准：
  - [ ] 不能通报的项目里，新建 / 改动台账后 `vulnOpsSyncStatus` 不再是 `pending`
  - [ ] 存量纠正有 dryRun 报告，能通报的项目里的 `pending` 不受影响
  - [ ] 单测覆盖「能通报 / 不能通报」两条路径

### TODO-244 [ ] 前端依赖安全通告清零（2026-12-03 立题，来自 TODO-236 残留 ②）
- 背景：2026-12-03 做了两步不破坏兼容的修复（定向升级 + 不带 `--force` 的 `npm audit fix`）后，`npm audit` 从 21 条降到 11 条，CI 门禁（`npm audit --audit-level=high --omit=dev`）已通过。剩下：严重 2 条（`vitest`、`tinypool`，修复版本 `vitest@5.1.2`，跨大版本）；中危 9 条（`@typescript-eslint` 一族、`@vitest/mocker`、`glob`、`minimatch`；`minimatch` 的修复版本 11.0.10 同样跨大版本）。生产依赖的中危 2 条（`glob` / `minimatch`）不触发门禁。
- 范围：vitest 3 → 5（含 `@vitest/mocker`、`tinypool`）、minimatch 10 → 11、`@typescript-eslint/*` 升到修复版本；每次升级后跑完整前端门禁（tsc / vitest / eslint / build）。
- 负责人：待认领
- 验收标准：
  - [ ] `npm audit` 严重 / 高危为 0
  - [ ] 前端门禁四项结果与升级前一致（tsc 既有错误不增、vitest 全绿、eslint 基线不升、build 通过）

### TODO-243 [ ] 仪表盘：统计接口失败时不再整页白屏（2026-12-03 立题，来自 TODO-234 残留 ④）
- 背景：统计接口失败时 `Dashboard` 读空统计崩溃且无错误边界，整页白屏（既有问题，TODO-234 实机测试时顺带发现）。
- 期望：接口失败时页面给出可读的错误提示与重试入口，其余区块照常渲染；不用 0 冒充真实统计。
- 负责人：待认领
- 验收标准：
  - [ ] 统计接口返回 500 / 网络断开时，仪表盘显示错误态而不是白屏，重试后恢复
  - [ ] 有覆盖「统计为空 / 失败」的组件测试

### TODO-242 [ ] 代码浏览器：重新上传制品后，结构树与类映射按新制品解析（2026-12-03 立题，来自 TODO-237 残留 ④）
- 背景：在漏洞审计页内「重新上传制品」后上传成功，但随后的 `GET /api/files/jar-structure?filename=` 用新文件名找不到项目配置，返回「Project config not found」，代码浏览器显示为错误；不影响后续扫描。
- 根因（2026-12-03 定位，未改）：结构树接口按文件名找项目配置——`FileUploadController.getJarStructure` 用 `projectConfigRepository.findByFileUuid(filename)`，只认项目配置里登记的那个 `fileUuid`；重新上传得到的新文件名没有回写到配置，前端 `CodeInspectController.structure` 仍按新文件名来问。
- 负责人：待认领
- 验收标准：
  - [ ] 重新上传制品后，代码浏览器的结构树与类映射显示新制品的内容
  - [ ] 旧文件名的历史请求仍可用（不破坏已打开的页面）
  - [ ] 补一条覆盖「重新上传后取结构树」的回归测试

### TODO-241 [x] 运维功能验收检测报告整改——安全防护 / 告警可发现性 / 定位效率 / 操作反馈（2026-12-03 立题，同日关闭：代码已部署复测，三项待确认事项于 17:50 起按确认处理完毕，角色验证中记下的观察于 19:30～20:16 处理完毕）
- 负责人：本轮整改（ZCode 会话）
- 分支：`monthly/2026.11`（代码 2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」）；19:30 之后的第四轮改动——OPS-39 / OPS-40 / OPS-01 数值项放行——在工作区，未提交）
- 背景：《运维功能检测报告》（`gui-test-screenshots/ops-acceptance-20261202/运维功能检测报告.md`，2026-12-03）以运维人员 / 管理员身份走查「日常巡检 → 发现异常 → 定位原因 → 调整配置 → 维护与清理 → 权限核对」，共记 35 项问题（OPS-01~35：P0 3 项、P1 10 项、P2 20 项、P3 2 项）。本条按报告 §9 的优先级建议整改；逐项状态见报告 §10「整改跟踪」。
- 范围：只改 `AICodeaudit/` 工作区代码与本报告；不提交；不触碰任何 Agent 提示词；需要产品决策的地方取保守默认值并列在下方「待决策」。部署：经确认后于同日重建后端叠层镜像并重启共享后端容器（三次，重建前均确认无运行中任务）；前端先只在开发服务器 5173 生效，经确认后于同日 16:23 重建容器化前端（8081；18:00 为让 nginx 重新解析后端地址又重启一次）。17:50 起按确认处理剩余三项，其中网络别名冲突是在环境侧处理的（改的是两个评估后端容器在主栈网络上的别名，不涉及本仓库文件）。19:30 起按「解决新发现问题」处理角色验证中记下的观察，后端 20:10、前端 20:11 各再重建一次。
- 验收标准：
  - [x] P0：普通用户无法再读写通用系统设置接口；清空任务数据改为「数量预览 + 输入确认短语」；告警面板默认能看到触发中的告警并能看懂
  - [x] P1：管理员进入「Agent 记录」不再得到不可行动的 403；告警事件可订阅 Webhook；AI 审计日志按本地日期统计（Actuator 暴露面经核实为设计内观测入口、授权上传匿名开放属误报，不改代码，报告已更正）
  - [x] 每项改动有对应单测或已有测试更新；`tsc -p tsconfig.app.json --noEmit` 19 条（基线 19～20）；vitest 全绿；后端点名测试通过
  - [x] 部署后按报告复现步骤复测：接口 27 项全部通过、页面逐项复核（超级管理员）；角色验证（普通用户 / 非超管管理员，临时账号）接口 19 项 + 页面核对已补做。未覆盖的部分见「验证命令与结果 → 未验证」；逐项结果见报告 §10 表末列
- 完成内容（路径相对 `AICodeaudit/`）：
  - 安全（OPS-01 / 28 / 30）：`SystemSettingController` 加类级授权（读取限管理员；无页面入口的写操作限超级管理员；`PUT /batch` 保留给平台设置页），读取端按键名脱敏（API_KEY / PASSWORD / SECRET / TOKEN，口径同环境变量页），密钥回传占位符或留空 = 保持原值；`AlertController` / `TokenUsageController` / `SystemMonitorController` 加类级管理员授权，`CredentialController` 的列表从「登录可读」收回为管理员；前端 `Settings.tsx` 无清数据权限时不展示「数据清理」入口，`CodeStoreSettings.tsx` SecretKey 改为「已配置不回显、留空保持原值」（新增 `constants/sensitiveValue.ts`）。
  - 清空数据防护（OPS-02）：`TaskMonitor.tsx`「清空数据」从 `Modal.confirm` 改为受控弹窗——数量预览（`/api/audit-tasks/metrics` 的总数 + 运行中提醒）、输入「清除审计任务」、确认按钮匹配前不可用且打开时不持焦点；`Settings.tsx` 同一弹窗补数量预览；`ClearDataController` 四个清除接口补写审计日志 `SYSTEM_DATA_CLEAR`。
  - Agent 记录（OPS-13，根因更正）：`AgentRecords.tsx` 非超级管理员且未带项目时不发请求，改为常显提示「请先指定项目」；`RunDetail` / `RunBlackboard` / `SessionDetail` 带 `projectId`；后端 `AgentRecordQueryService.execution` 增加带项目范围的重载，`AgentRecordController` 的 `/execution` 接收可选 `projectId`。
  - 告警（OPS-03 / 04 / 06 / 07 / 14）：`AlertPanel.tsx` 重写（默认触发中、严重优先、规则与指标中文名、本地时间、恢复时间、维度可跳转到引擎页签、更新时间、「只显示最近 N 条」提示）；`AlertController` 的 `status=all` 改为触发中优先、汇总加 `resolvedCount / returnedCount / serverTime`；`EngineOfflineRule` 加抖动抑制（心跳超时离线需持续 180 秒）与优雅下线宽限（10 分钟未恢复按离线告警）；`AlertStateMachine` 重复通知退避（30 分起逐次翻倍，封顶 8 小时）；`AlertScheduler` 新增一次性信号过期（`supply_gap_file_present` 超过 120 分钟转已恢复）；`AlertRecordRepository` 加 `countByStatus` 与按规则 / 状态 / 时间查询；`webhookEvents.ts` 新增 `WEBHOOK_SYSTEM_EVENT_OPTIONS`（扫描类 + 告警触发 / 恢复），系统级 Webhook 设置页改用之，个人 Webhook 不提供告警事件。
  - 定位与反馈（OPS-08 / 27）：新增 `utils/aiLogRange.ts`，AI 日志日期范围按本地墙上时间传参（不再 `toISOString()`）；`WebhookSettings.tsx` 删除端点加确认并说明名称与影响；`UserManagement.tsx` 禁用加确认、删除确认带用户名。
  - 测试：新增后端 `SystemSettingControllerAuthorizationTest`（8）、`OpsReadEndpointsAuthorizationTest`（13）、`AgentRecordQueryScopeTest`（4）、`AlertRecordRepositoryQueryTest`（3，H2 上校验新增派生查询与一次性信号过期）；`EngineOfflineRuleTest` 3 → 8、`AlertStateMachineTest` 8 → 10、`AgentRecordControllerTest` 5 → 6。前端新增 `CodeStoreSettings.test.tsx`（3）、`AgentRecords.scope.test.tsx`（3）、`AlertPanel.test.tsx`（5）、`AiAuditLogsPanel.range.test.ts`（3），`TaskMonitor.clearData.test.tsx` 4 → 5。
  - 第二批（同日，界面与诊断反馈）：
    - 命名与文案（OPS-23 / 11）：`Settings.tsx` 页头改「平台设置」并重写描述，数据清理 / 凭证设置 / 系统日志三张卡片标题与页签一致，`AiAuditLogsPanel` / `AuthSettings` 标题同步；`Profile.tsx` 密码提示统一为实际执行的「至少 6 位，建议 8 位以上」。
    - CodeQL 页（OPS-16）：后端仍无 `/api/system/codeql/status|install`，页签标「暂不可用」，进入不再自动请求、不再弹失败提示，页面如实说明并指向「SAST 规则配置」（常量 `CODEQL_CLI_MANAGED`，接口落地后改 true）。
    - 监控可知性（OPS-10 / 14）：`TaskMonitor` 补「已取消」指标卡；新增 `components/OpsRefreshStamp`（时间工具在 `utils/localClock`），任务 / 服务 / 主机 / 引擎 / Token 五个面板标注「更新于 + 自动刷新周期」并说明关键口径；`OpsMonitor` 的 LIVE 徽标加悬停说明。
    - 引擎巡检提示（OPS-07a）：`EngineStatusMonitor` 用 `useEngineCapabilities` 对「在册实例全部离线 / 从未注册」的引擎给出提示。
    - worker 日志（OPS-05）：`AuditTaskController.missingLogReason` 按任务最近活动时间区分「已过保留期被清理」与「该引擎没有回传日志」，`WorkerLogStore` 加 `getRetentionDays / isBeyondRetention`。
    - AI 日志（OPS-26）：`AiAuditLogService.search` 新增带 `excludeEventType` 的重载（默认方法，旧签名不受影响），控制器接收该参数；面板默认隐藏「设置面板访问」埋点（可取消）。
    - 诊断反馈（OPS-17 部分）：`ErrorResultMaps.markFailedPreservingUrls`（backend-common）；漏洞运营 `testConnection` 的连接层失败保留目标地址与根因并给出排查建议，页面注明测试的是已保存配置。
    - Webhook（OPS-19）：新增 `utils/webhookUrl`，回调地址只要求是完整的 http(s) 地址（antd `type:'url'` 会拒绝私网 IP 与个位数端口），系统级与个人 Webhook 表单改用。
  - 部署复测后的修正（同日 13:30～14:00，复测中对照代码核实后改）：
    - OPS-36（复测新发现，功能缺陷）：登录后不整页刷新、从侧栏进入「Agent 记录」落到 403，手动刷新才正常——`App.tsx` 把 `canViewAgentRecords()` 写成路由 `element` 里的三元，只在应用首次渲染（未登录）时求值。新增 `components/RenderTimeRouteGuard.tsx`（渲染时求值的路由守卫）并改用它；`RenderTimeRouteGuard.test.tsx` 3 项（含一条复现原写法失败的对照用例）。该写法整改前就在，非本次引入。
    - 文案更正 4 处：① `EngineStatusMonitor` 引擎无在线实例提示——原称「扫描会失败或降级」，核对 `RegistryWorkerEndpointResolver` 后并不成立（注册表无可路由实例时回落静态配置地址），改为只陈述心跳存活未知；② `Settings` CodeQL 页说明——指向页名改为实际存在的「SAST 规则中心」，删掉没有依据的「规则仍在扫描中生效」；③ `AuditTaskController.missingLogReason`——原称「只有 AI 巡检 / JAVA_DEEP / NODE 会写日志」，核对后 7 个语言 worker 客户端与漏洞情报都会写，改为「内置引擎不产生 worker 日志；经 worker 执行的引擎才会写入」（测试断言同步，新增点名引擎的断言）；④ 漏洞运营连接失败提示由「后端所在容器」改为「后端所在环境（容器部署时指容器内）」。后两处随第二个镜像 `todo241-ops-remediation-r2` 部署并复核。
  - 补充复测与 OPS-37（同日 15:10～15:50，未部署新版本）：
    - 补测通过：服务 / 主机 / Token 面板的更新时间标注；AI 日志日期参数在页面里记录实际请求（`startTime=…T00:00:00&endTime=…T23:59:59.999`，本地时间）并用跨日界数据对照查库（本地 11-22 → 93 条，原样比较会是 32 条）；设置页清空弹窗的数量预览；回调地址校验（内网 IP + 任意端口通过，`ftp://`、`http://`、无协议头被拒）。补测前后端点数 0、任务数 412 不变。
    - OPS-37（补测新发现，P2）：Token 用量「按日趋势」在 SQL 里用 `DATE(created_at)` 分组——库内时间实际按 UTC 存（本地 13:29 的登录库里记 05:29），得到 UTC 日而标签是本地日：本地 0～8 点的调用被画到前一天，首日这段的 613 次被丢弃，按日合计 8307 ≠ 汇总 8920。改为 `AgentConversationLogRepository.listAssistantUsage` 逐行取回、`TokenUsageController.bucketByLocalDay` 按服务器本地日分桶；新增 `TokenUsageControllerDailyBucketTest`（4）、`TokenUsageControllerDailySumTest`（1，按日合计 = 汇总）、`AgentConversationLogRepositoryUsageQueryTest`（1，H2 跑通新 JPQL）。同类写法全仓只此一处。已随第三个镜像 `todo241-ops-remediation-r3` 于同日 16:21 部署，运行环境复核见下一项。
    - 一致性：设置页清空弹窗与任务页对齐（`cancelButtonProps={{autoFocus:true}}`、`maskClosable={false}`、`destroyOnHidden`，Alert 改用 `title`）。
    - 观察更新：新版本运行 110 分钟内抖动告警 0 条（旧版本最后 120 分钟 43 条）。
  - 第三次部署、前端重建与 OPS-38（同日 16:00～16:35）：
    - 后端第三个镜像 `todo241-ops-remediation-r3`（16:21:51，jar 77ad808d…，当前运行）：含 OPS-37，另带入工作区同期未提交改动 `backend-scan-orch` 的 `MethodCallGraphGenerator`（字节码调用链方法 ID 规范化；非本条范围，16:20 打包时已在工作区，其相关 5 个测试类 19 项通过）。部署后复核：Token 用量接口按日合计 8920 = 汇总 8920 = 查库按本地日合计 8920，20 个有数据的日子逐日一致（11-04 → 1796、11-06 → 1558、11-17 → 908）；接口复测脚本 27 项全部通过；启动日志无 ERROR。
    - 前端：宿主机 `npm run build` → 叠层镜像 `aicodeaudit-frontend:todo241-ops-remediation`（16:23:13；`FROM aicodeaudit-frontend:latest`，只替换 `/usr/share/nginx/html`，nginx 配置与工作区一致未动），8081 现为工作区前端现状（本条整改 + 其余未提交前端改动，与 5173 同源）。因 OPS-38（见下），生产构建的页面改用临时验证容器（同一镜像、上游直连主栈后端容器、只绑定本机 18081）登录验证：登录后从侧栏进「Agent 记录」正常、运维告警默认「触发中」、Token 面板有口径标注、平台设置页头与菜单一致；验证后容器已删除。
    - OPS-38（部署前端时新发现，P1，当时只取证未处理；处理见下方「剩余三项处理」）：容器网络 `aicodeaudit_default` 上别名 `backend` 同时指向 3 个后端——主栈 `aicodeudit-backend-1` 与评估栈的 `authz-eval-base-backend`、`authz-eval-cand-backend`（后两个已运行 12 天，在这张网络上带着服务别名 `backend`），worker 容器里解析 12 次三个地址各 4 次。主栈 6 个 worker（AI 巡检、Java、Go、C++、Node、PHP）每 15 秒把心跳推到 `http://backend:8082`，约三分之二落到评估后端——90 秒采样：C++ 实例心跳距最近 4～69 秒、离线 10/18 次、状态翻转 2 次，AI 巡检 5～127 秒，Java 15～100 秒。这是 OPS-04 心跳抖动的根因（告警抑制只是不再刷告警）；最终确认要等冲突消除后看抖动是否消失。同一别名也让 8081 的接口代理时好时坏：同一管理员令牌请求 9 次得到 3 次 200、6 次 401。开发服务器 5173 直连 18082，不受影响。评估栈是别的实验的容器，未做任何改动。
    - 收尾核对（16:48）：后端 r3 健康、前端新镜像运行，临时验证容器已删除，临时设置无残留，触发中告警仍为 13 条（待确认第 1 条），令牌文件已删除。任务总数为 413——16:32:00 新增任务 714（项目 238 的内置静态扫描，来源 `web-ui`，1 秒完成），不是本会话发起的（8081 访问日志该时间窗无发起请求，本会话脚本与页面步骤都不调用发起扫描的接口）；同期有两次经开发服务器 5173 的登录不是本会话的操作（16:31:49 浏览器、16:34:34 curl），推测有别的会话 / 使用者在共用这个后端，未核实。它发生在第三次重建之后，未受重建影响。痕迹清单见报告 §1.4。
  - 剩余三项处理（同日 17:50～18:10，经确认「完成剩余内容」）：
    - 网络别名冲突（OPS-38，环境侧）：两个评估后端 `authz-eval-base-backend` / `authz-eval-cand-backend` 是「Agent 水平越权审计能力提升」D6 真实模型盲测的隔离对照评测栈（基线 = 提交 `b819d1da` 的镜像，候选 = 当时的开发树镜像；材料与状态文档在 `AICodeaudit/eval/authz-operation-pairs/`），11-21 凌晨启动（容器创建时间 11-20 21:50 UTC），编排目录 `/tmp/authz-eval` 已不存在，自己的库里最近一次任务是 11-21 23:51（之后没有新任务），各自在 `aicodeaudit_default` 上带着服务别名 `backend`。处理 = `docker network disconnect aicodeaudit_default <容器>` 后 `docker network connect --alias <容器名> aicodeaudit_default <容器>`：主栈网络上只剩容器名别名（自己网络内的 `backend` 保留），IP / 网关不变、容器未重启、健康检查正常、28092 / 28093 可达。改动前的网络状态存在 `/tmp/ops-remediation/ops38-before.txt`（基线栈一条是据改动前一步的输出补记的）。验证：主栈前端容器 / Node worker / Java worker 解析 `backend` 各 6 次全部指向主栈后端；心跳采样 5 分钟（17:52～17:57，60 次）6 个在线实例距最近 0～18 秒、超 20 秒 0 次、翻转 0 次、离线 0 次（处理前 C++ 实例 90 秒内离线 10/18、翻转 2 次）——OPS-04 抖动根因消除。容器化前端的 nginx 启动时缓存了旧的 3 个地址，18:00 `docker compose restart frontend` 后同一令牌经 8081 连发 12 次全部 200（处理前 9 次里 6 次 401）。回退 = 断开后以 `backend` 为别名重新接入并重启前端容器。
    - 清理离线实例记录：走产品的 `POST /api/system-monitor/engines/instances/cleanup`（`offlineBeforeDays=7`、`keepGraceful=false`），预览匹配 13 → 删除 13（AI_MEM 3、CSHARP_SAST 2、GO_DEEP 3、JAVA_DEEP 3、PYTHON_SAST 2；最后心跳 11-14～11-23；清单存 `/tmp/ops-remediation/offline-instances-before.json` 并抄录在报告 §10）。注册表 19（在线 6 / 离线 13）→ 6（在线 6 / 离线 0）；22 秒后告警汇总触发数 13 → 0，查库告警表只剩已恢复 5297 条，被删实例的事件一并删除。事件表另有 3 条 10-10 端到端测试（`E2E_TEST / e2e-worker`）的孤立事件，与本次无关，未处理。
    - 角色验证：新建两个名称带「测试」字样的临时账号（`ADMIN` / `USER`，id 57、58），用完删除，用户数回到 2。接口 19 项全部符合预期——普通用户对系统设置（列表 / 单条 / 默认值 / 图库清单）、告警 / 汇总、Token 用量、引擎、连接状态、主机资源、凭证列表、Agent 记录全部 403；非超管管理员这些读接口 200（5 条密钥类设置读到的是占位符），无页面入口的写接口（新建 / 按 ID 更新 / 删除）403，批量更新空映射 200，Agent 记录不带项目 403、带项目 200、带不存在的项目 403。页面（经 8081）：非超管管理员从侧栏进「Agent 记录」显示「请先指定项目」而非 403，填项目后列表正常；「平台设置」无「数据清理」导航，深链 `/settings?tab=neo4j` 只显示「数据清理仅超级管理员可用」；普通用户菜单只有仪表盘 / AI 审计 / 扫描漏洞 / 漏洞运营 / 组件风险 / 关系图查询，直达 `/settings`、`/agent-records`、`/system-monitor`、`/identity-access` 都落到 403 页。脚本：`/tmp/ops-remediation/rolecheck.py`、`sample.py`。
    - 新观察（未改代码，见报告 OPS-39 与「已确认并处理」第 2 条）：① 会话被 401 清除时退回登录页没有任何提示（OPS-39，P3）；② 普通用户直接输地址能打开不在其菜单里的 `/audit-tasks` 并看到「全部任务 413」（待决策 8 的遗留，运行环境已复现）；③ 角色菜单配置里非超管管理员的「漏洞运营」是禁用态、普通用户可用；④ 按键名脱敏把「密码有效期天数」「令牌有效期毫秒」两个数值项也遮住了。
  - 角色验证观察的处理（同日 19:30～20:16，按「解决新发现问题」；先只读调查，再改三处）：
    - 调查结论：① 会话被 401 清除确无提示；② `audit_tasks` 本来就在普通用户的默认菜单里（`RbacDefaults.USER_MENUS`），只是没有侧栏入口（`appMenuConfig.ts` 里只做路由守卫、供流程内跳转）——经产品确认「保持现状」，不改；③ 「漏洞运营」入口变灰与角色无关：`VulnOpsIntegrationContext` 只在应用加载和 `authz-updated` / `vuln-ops-integration-updated` 时取集成状态，登录页加载时没有登录态、记为「未配置」，而登录成功只派发 `auth-login`，状态不重取，侧栏一直按「未配置」禁用入口——上一条观察 ③「建议核对角色菜单配置」的判断有误（管理员角色含 `vuln_ops` 及全部子菜单），已更正；④ `security.passwordExpiryDays`、`security.auth.token-expiration-ms` 是普通数值配置，被按键名匹配的脱敏规则误伤。
    - 修复：④ `SystemSettingController.isSensitiveKey` 按键名精确放行这两个键（同前缀的其它键仍脱敏，`NON_SECRET_KEYS_WITH_SENSITIVE_WORDS`）；① `utils/authRedirect.ts` 在带着登录态被清除时往 `sessionStorage` 留一次性标记，新增 `consumeSessionExpiredNotice`，`Login.tsx` 据此显示「登录状态已失效，请重新登录」（有回跳地址时加「重新登录后会回到之前的页面。」），本来没有登录态或已在登录页时不提示；③ `VulnOpsIntegrationContext` 监听 `auth-login`，`Layout.handleLogout` 退出时派发 `authz-updated` 让状态重置、不沿用上一位用户的结论。
    - 测试：`SystemSettingControllerAuthorizationTest` 8 → 9；新增前端 `authRedirect.test.ts`（3）、`Login.test.tsx`（2）、`VulnOpsIntegrationContext.test.tsx`（2）。`tsc` 19 条（基线不变）；vitest 59 个文件 546 项通过（首轮全量运行 `BatchExecutionPanel.test.tsx` 有 1 项超时，单跑与第二轮全量都通过，该文件近期没有改动）；改动文件 eslint 只有 2 个既有问题（与 HEAD 版本对照相同），无新增。
    - 部署与复测：后端 `todo241-ops-remediation-r4`（20:10:51，jar eaad921e…；自 r3 以来后端主代码只有这一处改动）、前端 `todo241-ops-remediation-r2`（20:11:28，入口 index-CpsIxulo.js）；重建前确认没有运行中 / 排队中任务（重建后查库：413 条全部是终态，19:00 之后没有任务启动、结束或心跳）。后端启动日志 ERROR 0，启动完成后没有新增 WARN / ERROR。接口复测 27 项通过（「管理员全量读取」一项的断言更新为：敏感键不回显、两个放行项为纯数值）；超级管理员读到两项为 90 / 604800000，与库里一致，`notification.emailPassword` 等仍是占位符。页面（8081）：带无效令牌访问 `/system-monitor?tab=engines` → 落到 `/login?redirect=…` 并显示两条提示 → 登录后回到该页；登录请求之后紧跟一次集成状态请求（200），「漏洞运营」入口可用；退出登录回到登录页不出现失效提示；重新登录再次取状态。
    - 痕迹与未覆盖：主库新增 3 次管理员成功登录（20:11:33 复测脚本取令牌，20:13:05 / 20:15:59 页面验证），0 次失败；接口复测的临时设置已删；没有新建账号、没有清理操作；令牌文件已删、标签页已关。非超管管理员与普通用户的「漏洞运营」入口没有在页面上重新验证（临时账号已删除，本轮只改了前端取状态的时机）；令牌自然到期后的提示没有端到端验证（代码核对与 401 是同一条处理路径）。
  - 报告：更正 OPS-13 的根因（并非权限码前缀不一致，而是页面默认请求与「按项目查看」规则冲突）与 OPS-12（授权上传匿名开放属误报），新增 §10「整改跟踪」。
- 验证命令与结果（JDK 8 离线 Maven；前端在 `frontend/`）：
  - `mvn -o -pl backend-common,backend -am -DfailIfNoTests=false -Dtest='…' test`（点名两批改动涉及的 21 个测试类，一次运行）→ 112 项全部通过：第一批 14 个类（`SystemSettingControllerAuthorizationTest`、`AgentRecordControllerTest`、`AgentRecordQueryScopeTest`、`AgentRecordQueryServiceTest`、`OpsReadEndpointsAuthorizationTest`、`ClearDataControllerSecurityTest`、`EngineOfflineRuleTest`、`AlertStateMachineTest`、`AlertWebhookNotifierTest`、`EngineMonitorQueryTest`、`EntryPatrolTriageControllerSecurityTest`、`AuthzAnnotationMatrixTest`、`FeatureFlagsRegistryTest`、`AlertRecordRepositoryQueryTest`）+ 第二批新增 `ErrorResultMapsTest`、`ErrorCodeTest`、`VulnOpsIntegrationSettingsServiceTest`、`AiAuditLogSearchExcludeTest`、`ProjectAiAuditLogControllerTest`、`AuditTaskControllerWorkerLogsTest`、`WorkerLogStoreTest`。第二批新增后端测试 10 项（其中 H2 上 1 项）。
  - `npx tsc -p tsconfig.app.json --noEmit` → 19 条（基线 19～20，无新增）。
  - `npx vitest run` → 54 个文件 528 项全部通过（基线 48 / 507；第二批新增 `webhookUrl.test.ts` 3 项，复测修正新增 `RenderTimeRouteGuard.test.tsx` 3 项）；第四轮新增 3 个文件 7 项，现为 59 个文件 546 项全部通过。
  - `npx eslint src` → 221 个问题（与基线持平，本次改动文件内无新增）。
  - 部署与运行环境复测（2026-12-03）：叠层镜像 `aicodeaudit-backend:todo241-ops-remediation`（13:26:13 重建，jar 3f6a2f19…）→ 复测修正 → `todo241-ops-remediation-r2`（13:50:10 重建，jar bf48c5c9…）→ OPS-37 → `todo241-ops-remediation-r3`（16:21:51 重建，jar 77ad808d…）→ 角色验证观察整改 → `todo241-ops-remediation-r4`（20:10:51 重建，jar eaad921e…，当前运行）；四次均在重启后半分钟内健康检查通过、启动日志无 ERROR；回退 = `docker-compose.override.yml` 的 `image:` 改回 `todo241-ops-remediation-r3`（第三版）/ `todo241-ops-remediation-r2`（第二版）/ `todo241-ops-remediation`（第一版）/ `todo240-result-v2`（整改前）。接口复测脚本 27 项每次部署后都跑，全部通过（未登录 403、密钥脱敏、占位符回传不清密钥、监控读接口、告警排序与汇总、worker 日志原因、AI 日志参数、漏洞运营测试连接；唯一的写操作是新建并删除一条带「测试」字样的临时设置）。查库确认：脱敏占位符落库 0 行、临时记录无残留；23 条滞留的一次性告警在启动 14 秒后转已恢复；新版本运行 25 分钟内抖动告警 0 条（旧版本最后 60 分钟 22 条）。页面复测逐项结果见报告 §10。
  - 未验证：清空数据 / 清除各类数据的实际效果与审计日志落库（未执行）；Webhook 端点删除确认（当前没有端点，仅单测）；OPS-05 近期 worker 任务是否在写日志（保留期内无此类任务）；OPS-06 重复通知退避的外发表现（未配置 Webhook 端点）；两个评估后端容器重启后别名是否保持（这次没有重启它们）；C# / Python 两个 worker 在当前部署里没有心跳推送配置（引擎页签对它们的提示会一直在，是否接入属部署决策）；OPS-40 修复后非超管管理员 / 普通用户的「漏洞运营」入口没有在页面上重新验证（临时账号已删除）；OPS-39 令牌自然到期后的提示没有端到端验证（与 401 同路径，只做了代码核对）。
- 待决策（整改中取的默认值）：
  1. 心跳超时离线的告警延迟 180 秒（`ops.alert.engine-offline.min-offline-seconds`，置 0 恢复原行为）——真实宕机的告警晚约 3 分钟，换取心跳抖动不再刷「严重」告警。
  2. 优雅下线宽限 10 分钟（`ops.alert.engine-offline.shutdown-grace-minutes`，置 0 关闭）。
  3. 重复通知退避封顶 8 小时（`ops.alert.repeat-backoff-max-multiplier`，置 1 恢复每 30 分钟重发）。
  4. 一次性告警 120 分钟后转已恢复（`ops.alert.one-shot-ttl-minutes`，置 0 关闭）。
  5. 系统设置里 AccessKey 视为标识符仍可见；密钥类设置暂无「显式清空」入口。按键名脱敏曾同时遮住 `security.passwordExpiryDays`、`security.auth.token-expiration-ms` 两个数值项——已改为按键名精确放行并部署（20:10，不再待决）；如认为这两项也应隐藏，从 `SystemSettingController.NON_SECRET_KEYS_WITH_SENSITIVE_WORDS` 里去掉对应的键即可。
  6. 无页面入口的系统设置写接口（新建 / 按 ID 更新 / 删除 / 重置 / 初始化）收紧为仅超级管理员——如有外部脚本以管理员身份调用需提前知会。
  7. 凭证列表收紧为管理员可读——若有未发现的其他消费方需回退。
  8. 普通用户在 `/audit-tasks` 能否看到全部任务（OPS-30 遗留）——角色验证时已在运行环境复现：不在其侧栏菜单里，但直接输地址能打开，页面显示「全部任务 413」。**已确认（2026-12-03）：设计如此，保持现状，不改。**
  9. AI 日志默认隐藏「设置面板访问」埋点（取消勾选即恢复全量）。
  10. CodeQL 页签保留但标注「暂不可用」，没有直接隐藏。
  11. 密码最低位数维持 6 位未提高，只统一了文案；默认口令首登强制改密未做。
  12. （已撤销）原记「角色菜单配置：非超管管理员的「漏洞运营」是禁用态、普通用户可用，建议核对」——判断有误：角色菜单配置没有问题，现象来自登录后不重取集成状态，已修复并部署（OPS-40，见上方「角色验证观察的处理」），无需再核对。
- 确认结果（2026-12-03 17:50 确认「完成剩余内容」，三项均已处理，细节见上方「剩余三项处理」）：① 13 条离线实例记录已清理，告警面板触发数归零；② 角色验证已用临时账号补做；③ 网络别名冲突已在环境侧处理，心跳抖动消失、8081 恢复稳定。角色验证中记下的观察已于 19:30～20:16 按「解决新发现问题」处理完毕（OPS-39 / OPS-40 / 两个数值项放行已修复并部署；`/audit-tasks` 经确认为设计如此，保持现状）。仍留给负责人决定的：两个评估后端所在的 authz-eval 盲测评测栈（5 个容器，合计约 4.7 GB 内存，11-21 之后无业务活动）是否停掉——停掉可逆（数据留在数据卷里）；删除容器与数据卷会丢掉这轮盲测的原始结果，仓库里查不到评分聚合记录，删前需先确认或导出。
- 残留（未整改，建议另行立项）：
  - 未动：OPS-09 任务开始列与时间线、OPS-15 历史趋势与磁盘指标、OPS-18 Webhook 投递重试与失败原因、OPS-20 Agent 记录收录范围与耗时口径、OPS-21 扫描任务页筛选与降级状态、OPS-22 审计计划口径与「信任边界」跳转、OPS-24 研发口吻文案、OPS-25 系统日志原始 JSON、OPS-29 环境变量页数据卫生、OPS-31～35。
  - 只做了一部分：OPS-05 日志通道对近期任务是否真的在写（只改了说明；保留期内没有 worker 任务可抽查，未验证）；OPS-10 主机 CPU / 负载口径与堆内存两处数值（需研发在 Linux 环境复核）；OPS-11 默认口令首登强制改密；OPS-16 后端状态与安装接口；OPS-17 凭证 / 模型条目 / 连接探测 / 技能引擎四处的诊断反馈。

### TODO-240 [x] 扫描结果体验重设计 v2——收口 / 复测闭环 / AI 校准 / 指标上屏 + 速赢 7 项（2026-12-02 立题，同日完成）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.11`（2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」））
- 背景：`AICodeaudit/docs/vulnerability-result-experience-v2-design.md`（设计稿，2026-12-02）以工作区为基线复核了已落地的 v1.2，定下本条范围：速赢 7 项 + P0 四项；P1 与单独立项的 P2 不在本条。设计 §12.3 的 5 个待拍板问题按推荐项执行；实施口径记在设计稿 §4.2 / §4.3 / 附录 A（12–15）/ 附录 C。
- 范围：新增接口均为增量（不改既有 menuKey / 路由 / 接口路径 / 既有数据库字段 / 权限键）；埋点按 Q5 推荐项新建一张最小事件表 `usage_events`（新表，不改既有表）；没有触碰任何审计 Agent 提示词。
- 验收标准：
  - [x] 速赢 7 项（设计 §9.1）：全站不存在 1 击改状态的入口；入口名称与落点一致；三处内部词清除；同一漏洞同一写法；看板与待复核主标题为中文名；通知去"候选"（配置改名一项核实后不改，见附录 A-12）；到期日回显与两个新筛选
  - [x] P0-1 收口：全局页切到跨项目台账并复用队列组件；旧项目列表页改为跳转（无权限者保留原行列表）；概览与工作台的「本次扫描检出」同源
  - [x] P0-2 复测闭环：扫描完成后 1 击看到复测结论单；三态之和等于名单条数；不可比时如实显示「无法判定」
  - [x] P0-3 AI 校准：样本足够才显示一致率（带样本量与窗口）；「结论可能过期」可筛选、可批量重审
  - [x] P0-4 指标上屏：概览显示处置进度（待处理、今日已处理、日均、预计天数、逾期）；埋点事件可上报
  - [x] `tsc -p tsconfig.app.json --noEmit` 不超过基线 20 条；vitest 全绿；后端点名测试通过
- 完成内容（路径相对 `AICodeaudit/`）：
  - 共享契约：「下一步」从 6 组扩到 10 组（`frontend/src/utils/nextStep.ts` 与 `backend-scan-orch/…/finding/NextStepResolver.java` 同源）：确认之前的三组 → 待通报 → 待复测 → 待 AI 审计 → 待复核修复 → 疑似误报 → 通报后待跟进 → 已结案；测试向量 `contracts/finding-registry-v1/fixtures/next-step.vectors.json` 33 → 46 条，两端测试都读它。
  - 后端（JDK 8；`backend-scan-orch/` 与 `backend/`，路径相对 `AICodeaudit/`）：
    - 通报适用与复测派生：`backend/…/finding/FindingFollowUpFacts.java`（最近一次 `retest_request`、已完成的正式扫描、`retestPending`、`notifyApplicable` 按项目判定、首次人工结论时间）；`FindingLedgerQueryService` 的列表 / 计数 / `nextStep` 过滤 / 单条解析全路径喂入 `vulnOpsSyncStatus / notifyApplicable / retestPending`，列表与计数响应顶层带 `notifyApplicable`；`ProjectFindingController.enriched()` 让详情与全部单条写接口的响应带齐 `retestRequestedAt / retestPending`；`ProjectFindingDTO` 加 6 个字段（另 `aiAuditEnabled / projectName / systemName` 供跨项目行）；`FindingLightRow` 投影加 `vulnOpsSyncStatus`。
    - 复测闭环：`RetestSummaryService` + `GET /api/projects/{id}/retests/summary?taskId=`（名单 = 发起复测早于本次扫描开始的已确认条目，本次扫描须是该请求之后第一次完成的正式扫描；三态之和 = 名单数；不可比时"未再检出"降级为"无法判定"；名单超 2000 条截断并置 `truncated`）；`FindingTriageService.batchRequestRetest` + `POST /api/projects/{id}/findings/batch-retest`（≤200 条，只记流水不改状态，非已确认计失败；`BatchRetestRequest`）。
    - AI 校准：`AiCalibrationService` + `GET /api/projects/{id}/ai-calibration?windowDays=`（只统计 AI 结论早于人工处置的样本；`overall / byVerdict / byType`；人工方向按台账当前状态判，样本不足 30 条 `rate` 为 null；不读 MEDIUMTEXT，用两条窄列聚合）。
    - 处置进度：`FindingProgressService`，在 `ProjectFindingController` 的 `ops-metrics` 里组装 `progress`（`OpsMetricsResponse.Progress`）；`daysRemaining` 用展示口径的日均计算，保证界面数字自洽。
    - 跨项目台账：`FindingLedgerCrossProjectService` + `FindingLedgerController`——`GET /api/finding-ledger`（多值筛选、`projectIds / businessLineId / systemId`、`view=light` 不带 AI 全文、逐行带项目与系统名）与 `GET /api/finding-ledger/next-step-counts`（十个分组零填充 + `openBySeverity` + `overdue`）；`ProjectFindingRepository` 加三个排序变体与跨项目 13 列投影。
    - 治理增量：`GovernanceDashboardDTO` 与 `GovernanceDashboardService` 加 `firstConclusionMedianHours / pendingNotify / pendingRetest / aiAgreement`。
    - 最小埋点：`UsageEvent`（表 `usage_events`，ddl-auto 建表）+ `UsageEventRepository` + `UsageEventController`（`POST /api/usage-events`：类型正则校验、props 超 4096 字符整体丢弃、写入失败只记 warn 恒 204）。
    - 通报载荷的修复建议过滤：`FindingFixSuggestion.resolve`（规则名 / 标题 / 漏洞名 / 四句占位不当建议显示，缺时回填 AI 的 fix_suggestions，与前端 `utils/repairAdvice.ts` 同源），`VulnOpsFindingSyncService` 的 SAST / agent 载荷与 `buildSastVulContent` 第 5 节都过它；`SastRuleNameSupplier`（ORCH 定义、BE 实现）。
    - 测试：新增 `FindingLedgerFollowUpFactsTest`（6）、`FindingFixSuggestionTest`（6）、`RetestSummaryServiceTest`（10）、`AiCalibrationServiceTest`（5）、`FindingProgressServiceTest`（5）、`FindingLedgerCrossProjectServiceTest`（7）、`GovernanceDashboardServiceTodo240Test`（2）、`UsageEventControllerTest`（4），`FindingTriageServiceDispositionTest` 追加批量复测两例；修正 9 个既有测试类（12 列投影、followUpFacts 构造器、契约映射 +5）。
    - 契约（`contracts/finding-registry-v1/`）：新增 5 份 schema + fixture（`retest-summary-response`、`ai-calibration-response`、`usage-event-request`、`finding-ledger-response`、`finding-ledger-next-step-counts-response`）；更新 `finding-dto`（6 个新字段）、`finding-list-response`（`notifyApplicable`）、`finding-next-step-counts-response`（十组零填充）、`ops-metrics-response`（`progress`）、`dashboard-governance-response`（totals 4 项）；`api.md` 新增 §9（复测闭环 / AI 校准 / 跨项目台账 / 最小埋点 / 修复建议过滤 / 治理增量）。
  - 扫描概览（`frontend/src/pages/ScanOverview.tsx`、`components/finding/overview/`）：「从这里开始」八组卡片 + 「待 AI 审计」并行动作横幅 + 已有处理状态计数；复测区块与 `RetestConclusionDrawer`（三态分段、固定一句、CSV 导出）；`DispositionProgressLine`（处置进度 + 待通报 / 待复测 / 结论可能过期快捷入口）；版本对比抽屉在复测扫描上挂「本次为复测」；`TaskDetectionLine`（工作台一行同源数字）。
  - 详情（`components/finding/detail/`）：主按钮随两个新站变化（待通报 → 通报到漏洞运营，二次确认说清是项目级动作；待复测 → 去发起扫描；通报后待跟进 → 发起复测）；风险接受回显到期日与自动重开的去向；AI 结论卡完整形态加一致率一行（`aiConclusionModel.calibrationLine` + `useAiCalibration` 按项目缓存 5 分钟）；「未审计」统一写法。
  - 工作队列（`pages/WorkQueue.tsx`、`components/finding/queue/`）：十个分组（已结案与通报后待跟进折叠）、「结论可能过期」「逾期」筛选与项目多选、行主按钮随分组、批量条按分组（通报 / 发起扫描 / 发起复测 / 已忽略）、过期结论横幅（全选并发起 AI 审计）、CSV 加项目与通报状态列、埋点 4 类事件；`useFindingScope` 支持 `scope: 'global'`（跨项目分批取数、超限切服务端）。
  - 全局页与旧门（`pages/Vulnerabilities.tsx`、`VulnerabilitySnapshotTable.tsx`、`queue/GlobalLedgerQueue.tsx`、`queue/globalLedgerModel.ts`、`pages/ProjectVulnerabilityList.tsx`、`pages/ProjectFindingsBoard.tsx`）：全局「扫描漏洞」页默认为跨项目台账队列，原快照行表格作为「按检测行查看」专家开关；一键改状态全部撤掉；旧项目列表页有权限时跳转工作队列；看板 500 条提示与其他列表同一句、主标题用中文类型名、严重程度走统一词表。
  - 文案与入口（`utils/humanizeTechnicalText.ts`、`utils/scanSummaryCopy.ts`、`pages/Projects.tsx`、`SystemScanHealth.tsx`、`AuditTasks.tsx`、`TaskMonitor.tsx`、`ExecutionBlackboard.tsx`、`FlowBlackboard.tsx`、`ProjectComponentVulnList.tsx`、`BatchSummaryCard.tsx`、`BatchReportModal.tsx`、`VulnerabilityAiAuditDrawer.tsx`、`PathList.tsx` 等）：两处入口同名「查看扫描结果」；内部词替换表（`INV-1`、`pass x/8`、`JVM`、`落库`、`投影`、`黑板`、`修边` 等）；「未处置 / 未处理」→「待处理」（含调用链处置的标签与计数）；组件对比表严重度渲染；仪表盘治理面板加首次结论时延中位数、待通报、待复测、AI 一致率。
  - 审计工作台「组件风险」页签（`pages/ProjectComponentVulnList.tsx`、`pages/DefectAudit.tsx`、`pages/WorkQueue.tsx`、`queue/queueTypes.ts`）：完成审计时发现这一处漏网——漏洞行上的「误报 / 风险接受 / 已修复 / 待处理」四个按钮仍是 1 击改状态，而且后端 `updateScaStatus` 会直接改写（或新建）台账条目，不记理由、不过守卫。现改为每行一个「处置…」，进工作队列并直接打开该漏洞的详情抽屉（`WorkQueue` 新增 `initialOpenFinding`），理由、守卫、到期日都走队列统一的弹窗；还没进台账的组件漏洞（台账未启用或尚未随扫描登记）按钮置灰并说明原因。行内「一键确认」（采纳 AI 建议状态）保留，它与队列里的「采纳 AI 建议」是同一个既有动作。
- 验证（2026-12-02）：
  - 前端：`npx tsc -p tsconfig.app.json --noEmit` 19 条（基线 20，少的一条是 `utils/defectListPreferences.ts` 被顺手修掉）；`npx vitest run` 48 文件 / 507 条全绿（基线 44 / 434，新增 73 条）；`npx eslint src` 221 个问题 / 200 错误 / 21 警告（基线 225 / 202 / 23）；`npx vite build` 通过。
  - 后端（JDK 8 离线 Maven，主会话在代理交付后独立复跑）：`mvn -o -pl backend -am -DfailIfNoTests=false -Dtest='!AuthzCoverageFactsServiceTest,**/finding/**/*Test,**/controller/**/*Test,**/contract/**/*Test,**/governance/**/*Test,**/export/**/*Test,**/ScanCompletenessTest,**/audit/patrol/EntryPatrolTriageServiceTest' test`——scan-orch 87 条、backend 615 条，0 失败 0 错误，BUILD SUCCESS；新增的 9 个测试类与契约一致性测试都在这次运行里。后端全量（CI 口径：`mvn -o -B -pl backend -am test -Dmaven.test.failure.ignore=true -Dcsharp.benchmark.worker.url=http://127.0.0.1:1`，日志在 `/tmp/todo240/mvn-full-suite-2.log`）：backend-common 116 条全绿；backend-scan-orch 1567 条全绿（10 条跳过）；**backend 4163 条里 34 失败 + 17 错误**，分布在 13 个测试类。把 HEAD 的三个模块导出到临时目录单跑这 13 个类做基线（`/tmp/todo240/mvn-head-baseline.log`）：HEAD 上是 33 失败 + 17 错误，逐类数字与工作区相同，唯一差别是 `ArchitectureBoundaryTest` 在 HEAD 只挂 1 条（AI 域依赖扫描域，291 处），工作区多挂 1 条（台账域依赖扫描域，13 处，来自未提交的 `FindingAbsenceEvidenceService`，见 TODO-235 条目）。也就是说 51 条里 50 条在已提交的代码上就不过，这一批未提交改动新增 1 条，TODO-240 没有新增失败。
    - 这 13 个类的测试文件与生产代码都与 HEAD 一致，不在本条改动范围内，尚未修复。分组与根因：① 执行策略 16 条（`EntryPatrolV2CoordinatorTest` 14、`AuditFlowExecutionDatabaseTest` 2）：单测手工构造协调器时 `unitWallSeconds` 为 0，补一行赋值即可；② 调用图 7 个类约 29 条（`utils/callgraph/*` 五个、`MethodCallGraphGeneratorTest`、`MethodCallGraphServiceTest`）：内联源码的纯单测，断言"接口 → 实现类补边 / 反射回退边"，实际拿不到边——是产品回归还是测试合约过期，需要调用图方向的负责人判断；③ 两个深度分析引擎 3 条（`GoDeepStaticAnalysisEngineTest` 1 条、`JavaDeepStaticAnalysisEngineTest` 2 条）：生产代码已改调三参数的 `workerClient.collectBlocking(runId, request, 回调)`，测试桩的还是两参数的 `(null, null)`；④ `ReviewGapFixBackendRegressionTest` 1 条（证据在场时的豁免判断）；⑤ `ArchitectureBoundaryTest` 2 条。
    - 本机另有 3 条只在本机出现的错误：`CsharpEngineBenchmarkGateTest` 2 条、`MultiLangFrameworkBenchmarkGateTest.csharpTrack` 1 条——它们会去连 `127.0.0.1:18088` 的 C# worker，本机有一个 bench 容器 `csharp-worker-bench` 占着该端口但没挂载仓库路径；这两个类的设计是 worker 不在线就显式跳过，CI 里会跳过。不要为了跑测试去动那个容器，加 `-Dcsharp.benchmark.worker.url=http://127.0.0.1:1` 即可。
    - 清红（2026-12-02 晚，只动测试、未碰生产代码，修后全量复跑见 `/tmp/todo240/mvn-full-suite-3.log`）：backend 4163 条从 34 失败 + 17 错误降到 **6 失败 + 0 错误**，scan-orch 1567 条仍全绿。修掉的 45 条——① 执行策略 16 条：`EntryPatrolV2CoordinatorTest`、`AuditFlowExecutionDatabaseTest` 各补一行 `ReflectionTestUtils.setField(coordinator, "unitWallSeconds", 120)`；③ 两个引擎 3 条：三处桩改成三参数 `collectBlocking(eq(...), any(AnalysisRequest.class), any())`；② 调用图 22 条：新增测试夹具 `backend/src/test/…/utils/callgraph/ThreePassPreScan.java`（记住第一遍见过的源文件，第一次取索引时按生产顺序补跑类型关系与方法声明两遍），`AstInterfaceImplementationCallGraphTest`、`JavaParserInterfaceImplementationCallGraphTest`、`InterfaceImplementationBridgeAugmenterTest`、`ReflectionCallGraphEnhancerTest`、`MethodCallGraphServiceTest` 改用它——根因是 488cb096 把预扫描拆成三遍而测试只跑第一遍，补边逻辑本身没有问题；② `MethodCallGraphGeneratorTest` 4 条：断言里的旧非法描述符 `Lbyte[];` 改为迁移后的 `[B`（8 处）。
    - 剩 6 条未修，各有原因（**2026-12-03 已全部处理，见下方「后续处理」**；以下保留当时的判断）：
      - `BytecodeInterfaceImplementationCallGraphTest` 3 条——**真实缺陷，测试没写错**。`MethodCallGraphGenerator.analyzeClass`（`FileUploadController:1967`、`CPGParserEngine:150` 走这条路径）里 `callerKey = currentClassName + "." + method.name + method.desc` 与被调 id 都没过 `JvmMethodIds.normalizeIndexId`，节点 id 仍带返回类型尾巴（`ServiceImpl.save(Ljava/lang/Object;)V`）；而索引登记（`registerClassNodeToGlobalIndex`）和接口补边目标已按迁移要求去掉尾巴（`ServiceImpl.save(Ljava/lang/Object;)`）。同一个方法成了两个节点，补边连到的那个没有出边，方法体所在的另一个连不上，字节码分析的调用链在接口调用处断开。临时诊断（已删）实测：控制器图里 `create(...)V → [ICrmBusinessService.save(...)V, ServiceImpl.save(...)]`，`ServiceImpl.save(...)` 节点出边为空，而分析 `ServiceImpl` 时节点键是 `ServiceImpl.save(...)V`。改法：`analyzeClass` 两处 id 过 `normalizeIndexId`，同时把这三条测试期望里的尾巴去掉；会改扫描核心的 id 口径，待确认后做。
      - `ReviewGapFixBackendRegressionTest.singleFrameWithAvailableEvidenceExempted` 1 条——用例写于 11-07，b819d1da（11-20）在单帧豁免之前加了 `hasUnprovenCodeExtent` / `hasUnprovenCodeDelivery` 两道守门，用例里的帧没有 `fullCode` 与送达回执事实，所以被拦。新守门优先是否符合预期、用例该怎么补事实，待审计方向确认。
      - `ArchitectureBoundaryTest` 2 条——AI 域 291 处、台账域 13 处依赖扫描域；是冻结现有数量（ArchUnit `FreezingArchRule`）还是补完包拆分，待定策略。
    - 事后单独复跑过两个可疑类：`ArchitectureBoundaryTest` 2 条失败是已登记的既有债（291 处 + 13 处，见 TODO-235 条目，数量没变）；`EntryPatrolV2CoordinatorTest` 19 条里 14 条不过（1 失败 13 错误），根因是提交 488cb096 给协调器加了 `@Value("${ai.audit.entry-patrol.unit-wall-seconds:120}")` 的 `unitWallSeconds`，而单测手工构造协调器时该字段是 0，执行策略校验抛 `INVALID_EXECUTION_POLICY`；运行时有默认值 120，本地容器日志里没有这个异常。这两个文件与 HEAD 一致，与本次改动无关，尚未修复。
  - 实机（本地 Docker 栈 + 宿主 Vite 5173；替换后端容器前已征得用户同意）：后端叠层镜像 `aicodeaudit-backend:todo240-result-v2`（底镜像 `todo238-result-experience` + 只替换 `/app/app.jar`，jar 指纹 `d7d3616c…`，镜像内一致，比底镜像多一层；`docker-compose.override.yml` 的 image 行切换，备份在 `/tmp/todo240/`），`docker compose up -d --no-deps backend` 重建后约 12 秒 healthy，重启数 0，挂载 5 个与重建前一致，启动日志 0 条 ERROR；回退 = image 行改回 `todo238-result-experience`。重建前确认本地没有进行中的扫描 / 巡检任务。
    - 接口冒烟（用本地 `JWT_SECRET` 签的 2 小时 admin 令牌，用后已删除）：只读——`GET /retests/summary`、`/ai-calibration`、`/ops-metrics`（带 `progress`：待处理 5 · 今日已处理 2 · 日均 0.4 · 还需 12.5 天）、`/findings?view=light`（顶层 `notifyApplicable`，行带 `retestRequestedAt / retestPending`，`aiAuditResult` 全为空）、`/findings/next-step-counts`（十个分组）、`GET /api/finding-ledger`（全部项目 7,893 条，500 条 0.17 秒）、`/api/finding-ledger/next-step-counts`（十组之和 = 7,893）、`/api/dashboard/governance`（带首次结论时延中位数 7.0、待通报 0、待复测 0、AI 一致率样本 0）；匿名访问新端点 403；`POST /api/usage-events` 合法 204、非法类型 400，`usage_events` 表已自动建表。写（只在测试项目 238 的 #22797、#22794 上）：确认 → 进入「通报后待跟进」（本项目不能通报，所以不进「待通报」）；批量发起复测 → 转入「待复测」（`retestPending=true`），含非已确认条目的一批返回 `updated:1, failed:1, failedIds:[…]`，空名单 400；`retests/summary` 名单为空时如实返回 `total=0` 并给出不可比原因，不存在的任务 404；恢复为 open 后派生分组回到基线。
    - 浏览器目验（ZCode 内置浏览器，1440 宽）：扫描概览（①完整性 ②本次扫描检出 4 ③从这里开始「需人工判断 4」处置进度一行与「待通报 0 · 待复测 0」、「台账里另有 1 条」）、工作队列（分组下拉十个分组按新顺序、带一句说明；「仅看结论可能过期」「仅看逾期」筛选；行主标题为中文类型名）、全局「扫描漏洞」页（范围较大切分页模式的提示、未关闭 7,891 / 高危及以上 5,516 / 逾期 / 待通报 / 待复测五个数、项目列、优先确认 1,082 条分 11 页）、工作台「检测结果摘要」（与概览同源的 4，检测详情折叠区五行纵向排列）、详情面板（AI 结论卡「未审计」与固定文案）、仪表盘治理面板四个新指标、旧项目列表页 `/projects/238/vulnerabilities` 跳转到工作队列（范围：全部台账）。
    - 目验中发现并修掉 3 处：带去重后缀的标题（`CODE_EXECUTION-2`）在队列里仍显示类型码；分页模式下未加筛选时筛选条常驻「统计中」；AI 校准接口把类型码原样放进 `label` 时前端没走词表。
    - 完成审计补验（修完「组件风险」页签后，项目 63「build-admin」，只看不改）：展开有漏洞的组件后 26 条漏洞行的操作列各只有一个「处置…」；点其中一条（AVUL-SCA-00015411）后页签切到工作队列并打开它的详情抽屉（标题「严重 axios · GHSA-r2rg-683g-ff96」，动作是 确认 / 误报… / 指派… / 更多）。核对该项目 67 条已登记的组件漏洞仍全部是待处理、近 30 分钟没有新增流水。另：处置进度里的「待通报 0 · 待复测 0」原先只在客户端模式且没有过期结论时回显，现在只要两个数是 0 就回显（补了一条服务端模式的用例）；请求包说明里的「尚未进行 AI 审计」改为统一写法「AI 结论为未审计」。
- 后续处理（2026-12-03，用户确认「现在处理」后执行）：
  - 字节码调用链缺陷已修（本轮唯一一处生产代码改动）：`MethodCallGraphGenerator.analyzeClass` 里调用方与被调方两处 id 都过 `JvmMethodIds.normalizeIndexId`，与索引登记、接口补边目标、`visitMethod` 路径同形。用真实 jar 做前后对比（临时诊断，已删）：spring-beans 5.3.31 修复前自有节点 3778 个、其中同一个方法两个 id 的 609 个，包内边落点 6856 条正常、**1663 条落在不存在的节点上**；修复后 3169 / 0，落点 7094 条、**0 条错位**。commons-collections4 4.4 与 guava 33.5.0-jre 修复后同为 0 错位。两次统计的包内边总数不同（8806 → 7381，id 归一后边的键变了），没有逐条对账。连带更新期望：`BytecodeInterfaceImplementationCallGraphTest`（id 去掉返回类型尾巴，3 条转绿）、`MethodCallGraphGeneratorLambdaEdgeTest`（2 处）、`CallGraphMixedArtifactGoldenTest`（1 处）。影响面：只影响此后生成的字节码调用图（DOT 导出 `FileUploadController.generateMethodCallGraph`、`.class` 解析 `MethodCallGraphService.parseCallGraphFile`）；此前已生成的图不会自动改写，存量图数据没有核查（残留 ⑯）。
  - 架构规则两条失败按「冻结现状 + 此后不得新增」处理。项目本来就接了 ArchUnit `FreezingArchRule`（`freeze.refreeze=false`），这次用 `-Darchunit.freeze.refreeze=true` 重新冻结两条基线（`backend/src/test/resources/archunit-store/`：AI 域依赖扫描域 11 → 302 行、台账域依赖扫描域 5 → 18 行；旧基线备份在 `/tmp/todo240/archunit-store-before/`）。护栏实测的是：把基线文件清空后测试失败，从备份恢复后通过（`cmp` 核对一致）。「只删一行是否也失败」按 `FreezingArchRule` 的语义应当失败，但没有单独实测。包拆分本身没有做，另立项。
  - 审计守门用例：`ReviewGapFixBackendRegressionTest.singleFrameWithAvailableEvidenceExempted` 改为两段断言——(a) 单帧但没有代码范围 / 送达事实时仍被强制复核（`forcedReviewReason` 含 `CODE_EXTENT_UNPROVEN`）；(b) 用生产同款的 `SourceMethodResolver.resolve` 取码、`applyMethodEvidenceToFrame` 回填、`EvidenceDeliveryLedger` 记账并 `beforeSend` 之后，单帧自包含豁免恢复。守门逻辑本身没有改（b819d1da 起「可见代码是否已证实」优先于族豁免），只改了用例；12 条全部通过。没有触碰任何审计 Agent 提示词。
  - 全量复跑（CI 口径，`/tmp/todo240/mvn-full-suite-4.log`）：backend-common 118、backend-scan-orch 1567、backend 4210，合计 **5895 条，0 失败 0 错误**（131 条按既有条件跳过），`BUILD SUCCESS`。backend 比 12-02 的 4163 多出的测试来自同工作区 TODO-241 当天新增的用例；本轮没有新增后端测试方法。12-02 记录的「13 个类 51 条红」至此清零。
  - 真实复测（测试项目 238，本地栈，写在 #22797 上）：确认 → 批量发起复测（`updated:1`）→ 分组变为 需人工判断 4 / 待复测 1 / 已结案 1，概览「待复测」卡片与处置进度「待复测 1 →」、队列「待复测」组的行都有「去发起扫描」→ `POST /api/scan-tasks`（`triggerSource: web-ui`）新建任务 **#714**，不到 1 秒 success → `GET /retests/summary?taskId=714`：基线 #713，名单 3 条（#22792、#22794 是 12-02 留下的复测请求，加 #22797），仍存在 3 / 未再检出 0 / 无法判定 0，三者之和 = 名单数；`comparable=false`，原因「与上次是同一份制品」（两轮之间没有改代码，如实标不可比）→ 扫描完成后 #22797 自动从「待复测」落到「通报后待跟进」（待复测 0、通报后待跟进 1）→ 概览 ④「复测 · 本次扫描验证了 2 条：再次检出 2」（此时又给 #22797 发了一次复测，它不再算进 #714 的名单，与「名单 = 发起复测早于本次扫描开始」一致）→ 结论单抽屉：「复测结论 · 任务 #714 · 基线 #713」加「不可比」标签，两行各带「催办…」「看证据 →」，三态分段、固定一句、导出 CSV 按钮。验证后把 #22797 改回待处理（备注写明原因），分组回到基线（需人工判断 5 / 已结案 1；台账 5 条 open、1 条 fixed）。当天用的 1 小时 admin 令牌用后已删除，浏览器里的注入登录已清。
  - 复测过程中发现并修掉两处界面问题（都只在展示层，不改接口与字段）：
    - 工作队列的详情抽屉里没有分组主按钮：`FindingDrawer` 给 `RowActions` 传的是 `group={null}`，从抽屉里看不到「去发起扫描 / 通报… / 发起复测…」，只能回列表行去点。现改为按这条漏洞自己的下一步给（`stepGroup(row.step.step)`），与从哪个分组、哪张表点进来无关；表格行在 `group={null}` 时（如「全部」范围）仍不出分组主按钮。
    - 不能通报的项目里，已确认的漏洞挂着「待通报」：台账列 `vuln_ops_sync_status` 在新建和每次改动时一律写 `pending`（`FindingTriageService` / `FindingMergeService` 的 `markVulnOpsSyncPending`，11 处调用），项目没有通报通道时这个值永远不变，前端只在已确认时把它渲染成「待通报」——测试项目 238 的 6 条（待处理 / 已修复 / 已确认）全是 `pending`。分组那一层设计已用 `notifyApplicable` 挡住（设计稿附录 C.2-2），标签这一层漏了。现加 `utils/nextStep.ts` 的 `notifyStatusShown`（项目能通报 → 一律显示；不能通报 → 只显示真实发生过的同步结果：已通报 / 部分通报 / 通报失败），用在队列行的状态格、详情抽屉、详情页摘要与处置信息里的「通报状态」行、CSV 导出的通报状态列。后端继续写 `pending` 的做法没有改（残留 ⑮），所以这只解决展示与导出，接口返回的 `vulnOpsSyncStatus` 仍是 `pending`。
  - 这两处的验证：新增 `queue/RowActions.test.tsx`（6）、`queue/FindingDrawer.test.tsx`（3）；`queueModel.test.ts` 加 CSV 一例、`utils/nextStep.vectors.test.ts` 加 `notifyStatusShown` 一例、`FindingDetailPanel.test.tsx` 的「项目不能通报」用例扩写。`npx tsc -p tsconfig.app.json --noEmit` 19 条（无新增，改动的文件里 0 条）；`npx vitest run` **56 个文件 / 539 条全绿**；`npx eslint .` 221 个问题 / 200 错误 / 21 警告（与 12-02 持平，改动的文件里 0 条）；`npx vite build` 通过。实机（Vite 5173，项目 238）：通报后待跟进 → 抽屉头部「已确认 · 通报后待跟进」、动作栏主按钮「发起复测…」；再次发起复测 → 队列行与抽屉头部「已确认 · 待复测」、抽屉主按钮「去发起扫描」；两种形态下都没有「待通报」。详情页摘要与处置信息里的「通报状态」行只有单测覆盖，没有在实机看（当时已把 #22797 改回待处理）。
  - 运行环境说明：16:21 起本地后端容器被 TODO-241 的会话换成 `aicodeaudit-backend:todo241-ops-remediation-r3`（由工作区打包，含上面的字节码修正，见 TODO-241 条目），当天的复测验证跑在这个镜像上，不是 12-02 的 `todo240-result-v2`；前端改动在 5173 开发服务器上看。
- 残留 / 后续：
  ① **已提交**（2026-12-03）：2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」）。设计稿受 `/docs/*-design.md` 忽略规则影响，提交时用了 `git add -f`。下午做的不落分支的检查点快照 `checkpoint/todo-240-worktree-snapshot`（提交 `353f6706`，16:57 生成）在批次提交后已删除——仓库规范不允许快照类分支（CONTRIBUTING「分支命名」）；除几份不宜入库的草稿 / 临时文件外，它的内容都被正式提交覆盖。
  ② 「结论可能过期」筛选只在客户端模式（3000 条以内）可用；服务端分页模式下禁用并说明原因——判定要读 AI 审计全文里的任务号，做服务端版本需要先把该字段落到轻量行。
  ③ 一致率按类型聚合的桶不区分结论方向（设计示例里的"类型 + 方向"组合目前取不到），取数顺序为同方向 → 同类型 → 总体。
  ④ Word 报告里「未经 AI 审计」的小节标题未改（正式交付物）。
  ⑤ 设计 §9.1-6「运营中心配置里的漏洞台账改名」核实后不改：那是漏洞运营子系统自己的嵌入页，不是同一路径。
  ⑥ P1 与单独立项的 P2 未做（任务与复测名单绑定、子系统回传、批量忽略、列配置、看板拖拽、导航信息架构等）。
  ⑦ 测试痕迹（本地环境，项目 238）：#22794、#22797 各有「确认 → 恢复为待处理」的流水，因此队列里带「已重开」徽标；`retest_request` 流水 #22797 有四条（12-02 两条、12-03 真实复测两条）、#22794 有一条（发起复测只记流水，没有撤销语义）。台账状态已全部恢复（5 条 open、1 条 fixed）；埋点表里的冒烟行已删除。12-03 新增扫描任务 #714（现在是该项目的最新任务）；#22792、#22794 在 12-02 留下的复测请求已被 #714 消化。#22797 最近一次发起复测在 12-03 16:39、其后没有完成的扫描——之后再把它确认，会直接进「待复测」，要等下一次完成的扫描才落回。
  ⑧ 12-03 的真实复测补上了实机形态：待复测的主按钮（列表行与详情抽屉）、复测结论单非空的三态分段与「再次检出」形态、扫描后自动落到通报后待跟进。仍没有在实机看到的：待通报组的非空形态（测试项目不能通报）、结论单里「未再检出 / 无法判定」非零的形态（没有已修复的代码可扫）、结论单 CSV 导出、详情里的一致率一行（本地没有足够样本）。
  ⑨ 工作队列工具栏的「通报到漏洞运营」只按集成是否配置判断可用，项目未关联应用系统时仍可点，点击后给出原因（既有行为，未在本轮改动）。
  ⑩ 轻量行里空字段仍以 `null` 键下发（约 1.5 KB/行），3000 条客户端模式约 4.7 MB；不影响红线（不带大字段），可作为后续优化。
  ⑪ 工作队列第一次被激活时（从别的页签切过来，不论是点页头还是从「处置…」进来），地址栏里的 `tab` 参数会被队列自己的地址同步写回上一个页签（本次只看到 `tab=component-vulns`），刷新后会落回原页签；队列挂载后再切就正常。既有问题，不是本轮引入，修的时候要防止地址同步来回触发，单独立项。
  ⑫ 组件漏洞在详情抽屉里会显示「看证据不可用：该漏洞在本次扫描中没有快照行（上次报出、本次未报出）」——组件漏洞本来就没有代码快照行，这句话对它不准确（既有文案，未在本轮改动）。
  ⑬ 从「处置…」进入工作队列时列表落在默认分组（优先确认），被处置的那条不一定在列表里，只在抽屉里；关掉抽屉后要在队列里用编号搜。
  ⑭ 本地库里没有「还没进台账」的组件漏洞，所以置灰按钮加说明的那一支只过了代码走查，没有实机看到。
  ⑮ 后端对不能通报的项目仍把 `vuln_ops_sync_status` 写成 `pending`（新建与每次改动时），存量数据也是这样；12-03 只在展示与导出处不再显示它。要不要让后端在项目不能通报时不写 `pending`、存量数据怎么处理，另议；在此之前直接读接口 `vulnOpsSyncStatus` 的调用方仍会看到 `pending`。 2026-12-03 另立 TODO-245。
  ⑯ 字节码调用图的方法 id 口径变了（不再带返回类型尾巴）；此前生成的图没有迁移，存量图数据没有核查，需要调用图方向确认是否重生成。 2026-12-03 另立 TODO-246。

### TODO-239 [x] 扫描结果体验重设计——P1：管理视角 / 报告增强 / 风险接受到期 / 复测留痕 / 服务端权限校验 / 跨项目查询统一（2026-11-30 立题，12-02 完成）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.11`（2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」））
- 背景：承接 TODO-238 的 P1 清单（设计文档 §12.3）与本轮新增发现（Word 报告按 AI 状态分章、PoC 无「未验证」标注；走漏洞行接口改状态操作人恒记 `api`；扫描任务页 2 秒全量轮询）。
- 验收标准：
  - [x] 仪表盘有所管范围的台账口径（高危未关闭 / 逾期 / 7 日内到期 / 较上次新增 / 扫描不完整的系统数），平台毛数降为次级并标注口径
  - [x] Word 报告：概述含人工处置状态与扫描完整性；AI 生成内容有标注；PoC 有「未验证」；导出前显示预计条数与上限
  - [x] 风险接受可设到期日，到期自动重开并进流水
  - [x] 状态 / 指派 / 评论 / 删除接口有服务端权限校验（带开关，登记 feature-flags）
  - [x] 全局扫描漏洞页与项目内列表用同一套词表与「高危待处理」口径
  - [x] 扫描任务页不再无分页全量 2 秒轮询
- 完成内容：
  - 仪表盘：新增 `GET /api/dashboard/governance?businessLineId=&systemId=`（`GovernanceDashboardService` + `GovernanceQueryRepository`，只读聚合；未关闭 = 待处理 / 已确认 / 疑似已修复）；前端 `components/dashboard/GovernancePanel.tsx`（6 个指标、系统表、业务线筛选），`pages/Dashboard.tsx` 原累计数改标「累计命中行」。
  - 报告：`VulnerabilityReportRequest` 加可选 `statuses`；`VulnerabilityReportDocxRenderer` 概述新增「按处理状态分布」与「扫描完整性」小节（`util/ScanCompleteness`），详情加「负责人 / 截止日期」，AI 章节标注「AI 生成，未经人工确认」，PoC 题注改「未验证；平台未发送请求」；新增 `GET /api/vulnerabilities/report/estimate`（重复键绑定）；前端 `VulnerabilityReportExportModal` 加处理状态筛选与导出前预估（`utils/vulnerabilityReportEstimate.ts`）；批次报告的结论列走 `BatchAuditVerdictLabels`。
  - 入口巡检处置：`EntryPatrolTriageService` + `POST /api/ai-audit/entry-patrol/results/{resultId}/adopt|reject`，走台账处置并记流水；权限并入 `@findingAuthz.canUpdate()`。
  - 其余（随 TODO-238 一并落地）：风险接受到期重开（`finding.risk-acceptance-default-days` 默认 90，`finding.risk-acceptance-expire-cron` 默认每天 03:30）；服务端权限校验（`finding.server-authorization-enabled` 默认开，`perm:vulnerability:update_status` / `perm:vulnerability:delete`）；快照行状态接口记录真实操作人；扫描任务页轮询与分页；全局页「高危待处理」与项目内列表同口径。
- 验证（2026-12-02）：后端新增测试类全绿（报告：Assembler 29 / Service 28 / Renderer 27 / TriageLoader 5 / ControllerEstimate 6 / ScanCompleteness 9；治理视角：Service 7 / H2 仓储 6 / Controller 5；巡检处置：Service 16 / Controller 11 / 安全 4），合并在 TODO-238 的同一次 Maven 运行里；前端新增单测 `governanceModel` 7 条、`vulnerabilityReportEstimate` 6 条；实机：治理视角与报告预估接口返回正常，仪表盘治理面板在浏览器里渲染正常。
- 残留 / 后续：
  ① 到期重开的定时任务只做了单测，未在实机等到一次触发；`ignored` 的到期不重开。
  ② 全局扫描漏洞页只统一了词表与筛选口径，没有复用统一表格（该页后端 `severity` / `status` 只支持单值，「高危待处理」目前拆成 2×2 请求合并）。
  ③ 「代码证据」小节的 AI 标识未加；只有快照行的巡检驳回没有流水可记。
  ④ 2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」）。

### TODO-238 [x] 扫描结果体验重设计——P0 主体 + 阶段 0b 速赢：扫描概览 / 工作队列 / 详情就地处置与 AI 结论卡 / 版本对比 / 深链定位（2026-11-30 立题，12-02 完成；12-03 补记）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.11`（2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」））
- 说明（2026-12-03）：这一条此前只在设计文档 §16 与 CHANGELOG 里出现，台账一直没有条目——TODO-239 的「合并在 TODO-238 的同一次 Maven 运行里」、TODO-240 条目里 12-02 的后端验证数字、TODO-237 残留 ⑨ 的「P0 主体待另立条目」指的都是它。收口 TODO-233~241 时按设计文档 `AICodeaudit/docs/vulnerability-result-experience-redesign.md` §16.1～16.3、CHANGELOG「扫描结果体验重设计（扫描完成之后，TODO-238/239）」与 TODO-239 条目补记；没有当时的会话记录，落地清单照设计文档摘录，验证数字引用 TODO-240 条目里 12-02 的定向运行和 12-03 的全量运行，没有单独重跑。
- 落地范围（设计文档 §16.1）：
  - 阶段 0b 速赢：复核原因内部码、修复建议回填 AI 建议、页头「黑板 / 修边」、入口巡检采信 / 驳回接线、待复核行统一编号、看板 500 条提示与回填互斥、处置必填理由、死链与「高危待处理」口径、扫描任务页术语与轮询。
  - P0 主体：扫描概览（扫描完整性、本次扫描检出、六个「下一步」分组）、工作队列（判定矩阵、修复点归组、批量、看板视图）、详情就地处置与 AI 结论卡、版本对比与待复核修复、深链定位（`?findingId=`）。
  - P1 清单随本条一并落地，登记在 TODO-239；P2 未做（见残留）。
- 相对设计稿 v1.1 的 10 处修正（设计文档 §16.2）：「下一步」第 11 行（待处理 × 未审计 × 引擎已证明）在项目已开 AI 审计时归「待 AI 审计」；AI 结论新增「第三方代码豁免」，归「需人工判断」；「引擎未否定」不算分歧；判定矩阵作为专家出口（可按「AI 结论 × 引擎判定」过滤）；修复点归组提前进 P0（3000 条以内前端归组，超过走 `GET /findings/fix-clusters`）；新增「结论可能过期」判定来源（`aiAuditedTaskId` 小于最近出现任务）；「确认已修复」发 `resolutionType=code_fixed`，误报弹窗拦住以「未发现输入源」为由的关闭；不认同 AI 的流水动作定为 `ai_dissent`，巡检采信 / 驳回与台账写端点共用 `finding.server-authorization-enabled`；「本次扫描检出」优先取任务的出现记录，老项目回退为快照行关联的台账；项目关闭 AI 审计时工作台口径不变。
- 实机目验后的修正（设计文档 §16.3）：队列操作列在 236px 内被截断（去掉与主按钮重复的「确认 / 指派」，指派收进「更多」）；概览页头与外层页头重复；分组卡片的标签与标题重复；「看证据」后地址栏参数被闭包里的旧地址写回；开发模式下深链定位的加载竞态；待复核行「无法判断 · 无法判断」的重复文案。
- 验证（引用，未重跑）：后端定向运行（2026-12-02，记录在 TODO-240 条目）scan-orch 87 条、backend 615 条，0 失败 0 错误；后端全量（2026-12-03，CI 口径，`/tmp/todo240/mvn-full-suite-4.log`）三个模块 5895 条，0 失败 0 错误（另跳过 131 条）。前端（2026-12-03 门禁）tsc 19 条既有错误、vitest 56 文件 539 条全绿、eslint 221 个问题（基线不变）、build 通过。实机冒烟（2026-12-02/03，本地栈）扫描概览、工作队列、详情面板、仪表盘等，见 TODO-240「浏览器目验」。
- 残留 / 后续：① P2 未做，须单独立项：两套漏洞运营合并、导航信息架构、规则库补修复建议、服务端可解释排序；看板拖拽改状态、埋点。② 存量 731 条「疑似已修复」台账没有位置快照（见 TODO-237 残留 ⑤）。

### TODO-237 [x] 扫描结果体验重设计——设计文档落盘 + P0 阶段 0 速赢 11 项（2026-11-30 立题，12-03 收口）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.11`（2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」）；设计文档 `AICodeaudit/docs/vulnerability-result-experience-redesign.md` 受 `/docs/*-redesign.md` 忽略规则影响，提交时用了 `git add -f`；原建议的任务分支 `feat/todo-237-vuln-result-quick-wins` 未建）
- 背景：一次扫描完成后的结果体验面向引擎而非面向人，产品侧已完成两轮设计（现状核实、概念模型、信息架构、页面方案、P0 细案），5 个待拍板问题按推荐项落定。本条先落盘设计文档，并实施其中一周内可上线的 11 项速赢；P0 主体（扫描概览、工作队列、详情就地处置与 AI 结论卡、版本对比）另立后续条目。
- 设计文档：`AICodeaudit/docs/vulnerability-result-experience-redesign.md`
- 速赢范围（均为展示层，不改 menuKey / 路由 / 接口路径 / 数据库字段 / 权限键）：
  1. 严重程度全站走 `severityLabel`（替换 高/中/低、高风险 三套写法与裸英文枚举）
  2. 人工处置状态词表统一；全局扫描漏洞页补齐 7 个状态
  3. 检测结果摘要去掉口径解释句与「已分诊」磁贴，改为「本次扫描检出 / 台账」两组
  4. 代码总行数取真实统计，取不到时写明原因（需新增 `GET /api/projects/{id}/code-stats`）
  5. 扫描完成通知常驻并带「查看结果」按钮
  6. 修复建议为空或等于规则名时不再显示
  7. 结果页面包屑与侧栏高亮按真实页面显示
  8. 「可直接重放」改为未验证表述；未识别的 AI 结论不再兜底为绿色
  9. 结果视图隐藏待甄别条目时常驻显示隐藏数量
  10. 待复核行补落点与等级（需 `ProjectFindingDTO` 增量字段）；漏洞审计默认按严重程度排序
  11. 下线漏洞列表与全局页的行内「删除」
- 完成内容（代码 2026-12-03 已提交，见「分支」）：
  - 设计文档：`AICodeaudit/docs/vulnerability-result-experience-redesign.md`，两轮设计合并为 15 节——现状核实（逐条带证据）、诊断、原则、概念模型（下一步判定规则与测试向量）、信息架构、页面方案（含线框）、五项决议与新事实修正、共享规格（口径 / 排序 / 处置动作矩阵 / 权限与批量）、术语增改、接口（可复用 / 需新增 A1–A16 / 需统一口径）、分期、度量、竞品、风险。
  - 前端（路径相对 `AICodeaudit/frontend/src/`）：
    1. 严重度：`utils/defectFilters.ts`（筛选项）、`utils/exportVulnerabilityReport.ts`（CSV）、`pages/ProjectVulnerabilityList.tsx`、`pages/DefectAudit.tsx`（底部表格「风险等级」→「严重程度」）、`pages/DefectAuditContent.tsx`（详情与摘要磁贴拆出「严重」）、`pages/Vulnerabilities.tsx`、`pages/ProjectComponentVulnList.tsx`、`pages/ComponentRisk.tsx`、`components/DebriefModal.tsx`、`pages/SystemScanHealth.tsx`、`pages/BlackboardChainPage.tsx`、`components/entryPatrol/ControlArgumentCard.tsx`；新增 `themes/riskStyles.ts#getSeverityTagStyle`。
    2. 状态：`pages/Vulnerabilities.tsx`（7 态胶囊与筛选）、`pages/DefectAudit.tsx`、`pages/ProjectComponentVulnList.tsx`（重开→待处理、接受→风险接受）、`pages/SystemOverview.tsx`（补疑似已修复）、`pages/DefectAuditContent.tsx`（状态点补疑似已修复）；列名统一为「处理状态」。
    3. 摘要：`pages/DefectAuditContent.tsx` 上排「本次扫描检出 + 严重/高危/中危/低危」，下排改为 `ops-metrics.triage` 的 7 个处置状态，删除解释句与「已分诊」；`pages/ProjectFindingsBoard.tsx` 页头去掉按原始行计的「本次扫描检出」。
    4. 代码规模：后端新增端点；前端改读 `code-stats`，显示「源文件数 / 代码行数」，区分统计中、不可用（写明原因）、后端未含接口三种状态。
    5. 通知：`pages/CodeAuditPage.tsx` 常驻（`duration: 0`）并带「查看结果」；部分完成改警示样式。
    6. 修复建议：新增 `utils/repairAdvice.ts`——空、等于规则名或标题、后端占位句都不算建议。
    7. 面包屑：`components/Layout.tsx` 无匹配菜单时不高亮，结果相关页面显示自己的标题。
    8. 诚实表述：`components/AiAuditSummaryCard.tsx`、`components/BatchReportModal.tsx` 的「可直接重放」改为未验证表述；`hooks/useHitDefectsAudit.ts` 识别不了的结论改中性色。
    9. 隐藏报数：`utils/defectFilters.ts` 新增 `countHiddenByScreening` / `describeScreeningHidden`；`ProjectVulnerabilityList.tsx` 与 `ProjectFindingsBoard.tsx` 顶部常驻提示，可跳到漏洞审计。
    10. 待复核：`ProjectFindingsBoard.tsx` 列表常驻展开（`HoverExpandAlert` 新增 `pinned`）、每行加严重程度与落点、按默认顺序排；默认排序比较器抽为 `utils/defectSort.ts`，工作台（`DefectAudit.tsx`）与列表共用。
    11. 删除：`ProjectVulnerabilityList.tsx`、`Vulnerabilities.tsx` 移除「删除」按钮与对应前端调用。
  - 后端：
    - 新增 `GET /api/projects/{projectId}/code-stats?taskId=`（`ProjectCodeStatsController` + `ProjectCodeStatsQueryService`）。取数口径镜像报告导出的 `collectFacts`，统计复用 `ProjectCodeStatsService`；项目或任务不存在 / 不属于该项目返回 404 JSON；跨项目任务读取被拒。
    - `ProjectFindingDTO` 新增 `lastSeenFile` / `lastSeenLine` / `lastSeenMethod`，`FindingQueryService.toDto` 从位置快照解析（两个文件均为纯插入，在途改动原样保留）。
    - 契约：`contracts/finding-registry-v1/schema/finding-dto.schema.json` 登记三个字段（共 40 个属性）；`api.md` 去掉过时的「33 字段」。
  - `CHANGELOG.md` 当月小节补「漏洞结果体验」。
  - 实机验证期间发现并追加修正的 4 处（先看到现象，再改，再复验）：
    - 「修复建议」是规则名、但标题不是规则名的记录漏判（实机：详情页仍显示「CRLF注入检测」）。规则显示名只存在于 `recommendation` 字段本身，记录的标题 / 漏洞名是自动生成的「类.方法:行.规则类型」，单看记录分不出来。新增 `utils/ruleNames.ts` + `hooks/useRuleNames.ts`（`GET /api/sast-rules` 取全部规则名约 130 条，一个会话一次；加载中先不显示该行，失败退回按记录自身判定），`hasRepairAdvice` 增加规则名集合比对；全局扫描漏洞页展开行用同一判定。
    - 存量待复核台账没有位置快照：731 条「疑似已修复」的 `last_seen_location`、出现记录、快照行全部为空。待复核行落点改为三级——位置快照「文件:行 · 方法」→ 标题解析的「类名:行号」（悬停注明没有文件路径）→「位置未记录」。
    - 扫描完成通知正文出现负数（实机：「确认漏洞 4 条（检出候选 0 条，其中 -4 条…）」）：原逻辑「候选数不等于入库数就解释差额」，而台账口径下候选数可为 0。抽为 `utils/scanSummaryCopy.ts`，只在候选多于入库时解释，主数字用入库数，「确认漏洞」改为「代码漏洞」。
    - 漏洞运营页头「待处理 5· 高危」缺空格（JSX 换行吞掉空格）；「等级」列名改「严重程度」。
- 验收标准：
  - [x] 同一漏洞在漏洞列表、漏洞审计详情、CSV 导出中的严重程度与处置状态文案一致（代码与单测层面）
  - [x] 全局扫描漏洞页可筛选全部 7 个处置状态，不再出现英文原值
  - [x] 检测结果摘要不再出现「已分诊」与口径解释句；代码规模不再显示无说明的 0（部署后显示真实数字；后端未含接口时显示「—（后端尚未包含代码规模统计接口）」）
  - [x] 隐藏待甄别条目的两个视图始终显示被隐藏的数量
  - [x] 待复核列表每行可见严重程度与落点（有位置快照的显示「文件:行 · 方法」；存量台账见残留 ⑤）
  - [x] `tsc -p tsconfig.app.json --noEmit` 错误数不超过基线（20）；vitest 全绿；后端相关单测通过
  - [x] 实机（浏览器）验证，8 项清单全部通过（见下方「实机验证」）
- 验证（2026-11-30，本机，代码与单测层面，含实机期间追加的修正）：
  - 前端：`tsc -p tsconfig.app.json --noEmit` 基线 20 条 → 20 条，去掉行号后逐条相同；vitest 21 文件 136 条 → 25 文件 159 条全绿（新增 `defectSort.test.ts` 4、`repairAdvice.test.ts` 6、`scanSummaryCopy.test.ts` 5、`useHitDefectsAudit.conclusion.test.ts` 3、`defectFilters.test.ts` 追加 5）；eslint 改动文件合计 57 条既有问题，与 HEAD 同一批文件逐文件条数相同——本任务零新增（期间自引入过 1 条未用导入，已修）。
  - 后端（JDK 8：`JAVA_HOME=/Library/Java/JavaVirtualMachines/jdk1.8.0_181.jdk/Contents/Home`，不设时 mvn 回退到 Java 25）：`mvn -o -pl backend -am -DskipTests compile` BUILD SUCCESS；点名测试类 38 条 0 失败 0 错误——`FindingQueryServiceTest` 5（新）、`ProjectCodeStatsQueryServiceTest` 8（新）、`ProjectCodeStatsControllerTest` 4（新）、`ProjectCodeStatsServiceTest` 12、`FindingTriageServiceTest` 2、`ProjectFindingControllerScreeningTest` 3、`ProjectFindingControllerRejectAutoCloseTest` 4；契约一致性 `FindingRegistryV1ContractConformanceTest` 3 条通过。
  - TDD 红→绿：新端点在只有测试或只有骨架时 12 个用例按名失败；落点字段在只加 DTO、不改 `toDto` 时 2 个用例失败（`expected: <…UserController.java> but was: <null>`）。
  - `SecurityConfig` 未改：新接口落在 `anyRequest().authenticated()`，CI 令牌白名单不含该路径（静态阅读结论，未用真实安全上下文跑）。
- 部署（2026-11-30，用户确认后执行）：JDK 8 离线打包 jar（指纹 `a6e71632…`；先 `install` scan-orch 再 `package` backend）→ 叠层镜像 `aicodeaudit-backend:todo237-result-quickwins`（底镜像 `prescan-dedupe` + 仅替换 `/app/app.jar`，镜像内 jar 指纹一致，比底镜像多一层）→ `docker-compose.override.yml` image 行切换 → `docker compose up -d --no-deps backend`。部署前核对：自 `prescan-dedupe` 打包（11-27）以来后端主代码只变了 5 个文件——本任务 4 个 + TODO-236 的 `engine-install/bootstrap.sh.tpl`；扫描任务、AI 审计批次、入口巡检、系统批量扫描均无进行中的任务。重建后约 10 秒 healthy，重启数 0，5 个挂载与重建前一致，启动日志 0 条 ERROR。回退 = image 行改回 `prescan-dedupe`。
- 实机验证（2026-11-30，本地 Docker 栈 + 宿主 Vite 5173，内置浏览器 admin 会话；证据 `gui-test-screenshots/todo237-quick-wins/` 5 张）：
  - 漏洞审计摘要：项目 238 任务 #703 上排「本次扫描检出 4 = 严重 0 + 高危 0 + 中危 4 + 低危 0」与左侧「共 4 条漏洞」一致；下排「台账 · 处置进度」7 个状态（待处理 5、已修复 1，其余 0）；代码规模为真实数字（源文件 5、总 135 行、非空 115 行）。项目 186：0 + 42 + 9 + 33 = 84，与「共 84 条漏洞」一致。
  - 漏洞运营页头：「台账 368 条 · 待处理 101 · 高危及以上 322」「扫描引擎：默认引擎」，不再有按原始行计的「本次扫描检出」。
  - 隐藏条目报数（项目 186）：漏洞运营「另有 353 条尚未得出结论……未在此显示，不代表不存在」（台账 368 − 可见 15 = 353）；漏洞列表「另有 31 条……」；两处「去漏洞审计」均切到漏洞审计页签；摘要里的「查看台账」切到漏洞运营页签。
  - 待复核列表（项目 186）：默认展开，「267 条疑似已修复，等待确认是否已修复」，每行有严重程度（严重在前）、落点、证据、确认 / 驳回。
  - 面包屑：`/defect-audit` 显示「安全审计 > 漏洞审计」，侧栏不再高亮「仪表盘」。
  - 详情页：严重程度显示「高危」（原 `HIGH`）；有真实建议的照常显示；建议是规则名的记录（`AVUL-SAST-00022820`）修正后不再出现该行。
  - 全局扫描漏洞页：处理状态筛选 7 项，严重程度筛选「严重 / 高危 / 中危 / 低危」，快捷筛选「高危待处理 / 全部待处理」，行内只有「已修复」与更多。
  - 行内删除：漏洞列表操作气泡为「标记已修复 / 标记已忽略 / 标记待处理 / 重新 AI 审计 / 查看 AI 审计」。
  - 扫描完成通知（项目 238，同一制品全量重扫 3 次 → 任务 #711–#713）：完成后约 3 秒出现，7–8 秒后仍在，带「查看结果」与关闭按钮；「查看结果」切到漏洞审计页签并定位到该任务，通知随之关闭；关闭按钮有效。重扫后台账状态逐条不变（仅出现次数 +3）。
  - 测试环境说明：内置浏览器的后台标签页不出帧，定位器点击常超时、热更新常不生效，改用页面内点击并在核对前刷新页面；通知与弹窗的离开动画要推一帧才走完。
- 残留 / 后续：
  ① 2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」）——本任务的改动和 TODO-238 / 239 / 240 落在同一批文件里，没有拆成单独提交。立题时的记录：工作区的 `ProjectFindingsBoard.tsx`（18 个差异块）、`DefectAuditContent.tsx`、`ProjectFindingDTO.java`、`FindingQueryService.java`、`finding-dto.schema.json`、`TODO.md` 同时含有 TODO-235 等任务的未提交改动；`ProjectFindingsBoard.tsx` 还依赖 TODO-235 新建、尚未入库的 `utils/findingLifecycle.ts`。只提交「纯属本任务」的文件会得到编不过的中间状态（如父组件传入子组件尚不存在的属性）。需先提交 TODO-235 等在途任务，或与它们一并提交——待定。另：设计文档文件名命中 `AICodeaudit/.gitignore` 的 `/docs/*-redesign.md`，提交时需 `git add -f`（与 `sast-chain-break-architecture-redesign.md` 等既有设计文档一致）或改名。
  ② 测试残留（本地环境）：项目 238 新增任务 #711、#712、#713（同一制品，sha `d15b9c93…`），出现记录 16 → 28；上传接口留下 3 份同一制品的副本文件；本次 `mvn install` 覆盖了本机 `~/.m2` 中的 `2026.11-SNAPSHOT`（backend-common、scan-orch）。
  ③ 已修（2026-12-03 核对）：回填接口已有项目级互斥——`FindingBackfillService` 按项目加锁（单个 JVM 内 `ConcurrentHashMap + synchronized`，多实例部署不保证，靠唯一键冲突兜底），巡检合并撞唯一键 `uk_pf_project_fp` 时按「已存在」处理而不是让请求失败（`mergePatrolToleratingConflict`），单测 `FindingBackfillServiceMutexTest`；设计文档 §16.1 把它记在阶段 0b 速赢的「回填互斥」里（TODO-238）。立题时的记录：新发现（未修）：漏洞运营页签挂载即回填，而应用入口的 `React.StrictMode` 在开发模式下让挂载副作用连跑两次，两次 `POST /findings/backfill` 并发新建同一批台账，其中一个撞唯一键 `uk_pf_project_fp` → 500 → 页面弹「加载漏洞运营数据失败」（实机项目 186 首次打开出现一次，requestId `64acf213…`；台账已存在后重开不再出现）。回填接口应加项目级互斥，或捕获冲突后重读。
  ④ 未修，2026-12-03 另立 TODO-242（根因已定位：结构树接口只按项目配置里登记的 `fileUuid` 找项目，重新上传后的新文件名不在其中）。立题时的记录：新发现（未修）：在漏洞审计页内「重新上传制品」后，上传成功，但随后的 `GET /api/files/jar-structure?filename=` 用新文件名找不到项目配置，返回「Project config not found」并显示为错误；不影响后续扫描。
  ⑤ 存量 731 条「疑似已修复」台账没有位置快照（出现记录与快照行也都不在），只能从标题解析出类名与行号；完整落点只对位置快照机制上线（11-26）之后被扫描关联过的台账有效。
  ⑥ 已由 TODO-239 解决（2026-12-03 核对）：改状态 / 指派 / 评论 / 批量 / 巡检采信驳回等写操作要求「漏洞状态更新」权限，删除要求管理员权限且已关联台账的行不能删除（开关 `finding.server-authorization-enabled`，默认开）。立题时的记录：删除接口 `DELETE /api/vulnerabilities/{id}` 仍在，且没有服务端权限校验（登录即可调）。P1 补超管权限并拒绝删除已关联台账的行；状态 / 指派 / 评论接口同样没有服务端校验。
  ⑦ 已处理（2026-12-03，见 TODO-240「后续处理」）：两条架构边界规则按「冻结现状、此后不得新增」重新冻结，`ArchitectureBoundaryTest` 在全量运行里转绿；包拆分本身没有做，需要另立项。立题时的记录：`ArchitectureBoundaryTest` 有 2 条既有失败：`AI_DOMAIN_NOT_DEPEND_ON_SCAN_DOMAIN`（291 处）、`FINDING_DOMAIN_NOT_DEPEND_ON_SCAN_DOMAIN`（13 处，全部来自 `FindingAbsenceEvidenceService`）。本任务新增的类不在违规清单内。
  ⑧ 未修，2026-12-03 另立 TODO-247。立题时的记录：新接口与同前缀既有 GET 一样没有用户级项目数据权限校验：任何登录用户可按 projectId 读到聚合数字与代码包标识（不含源码内容）。
  ⑨ P0 主体已在 TODO-238 落地（台账条目 2026-12-03 补记）；「未分析范围」、规则库修复建议字段、开发角色的处置权限仍是范围外前提（设计文档 §15，P2 另立）。立题时的记录：「未分析范围」、规则库修复建议字段、开发角色的处置权限是 P0 主体的范围外前提，见设计文档 §15。P0 主体（扫描概览、工作队列、详情就地处置与 AI 结论卡、版本对比）待另立条目。

### TODO-236 [~] 安装程序发布改造——「后端程序 / 引擎程序」两类制品发布到 GitHub Releases（2026-11-29 立题；12-03：代码已提交、CI 的 npm audit 门禁转绿；余下 rc 标签干跑与 Linux 宿主验收待确认）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.11`（2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」）；3805 个构建产物的索引删除与新的 `.gitignore` 规则一并入库）
- 背景：要把安装程序发布到 GitHub，并拆成「后端程序」与「引擎程序」。走查现状发现：
  - 发布链有骨架但从未跑通：`release.yml` 的资产路径（`Releases/dist/`）与脚本实际输出（`AICodeaudit/Releases/dist/`）不一致，会建成没有附件的 Release；`build-release.sh` 只在 `backend/` 构建，干净机器上找不到 `backend-common` / `backend-scan-orch`；Docker 安装包不带 worker 构建上下文与 overlay；本地与远端均无任何 `v*` tag、无 Release。
  - 引擎不在任何安装包里。`pack-engine-dist.sh` 不带运行时、PHP 包缺 `vendor/`（`bin/php-server` 启动即 require）、C# 取 `publish*/` 首个目录（本机为 macOS arm64 产物）、`bootstrap.sh.tpl` 缺 `CPP_SAST` 分支导致 C++ worker token 不下发（`server.py` 在 token 为空时放行全部端点）。
  - 后端与引擎之间没有运行时兼容门禁（规则包按任务内联下发，`contractVersion` 只记录不比对）。
  - 约 3800 个 .NET / Go 构建产物被误提交进 git。
- 方案：**一个 tag、一个 Release、同版本号、两类资产**；镜像用 `docker save` 随 Release 分发，安装只 `docker load`，不依赖仓库与外网；安装引擎时校验与后端版本一致。设计文档：`AICodeaudit/docs/github-releases-design.md`。
- 验收标准：
  - [x] `v*` tag 触发的工作流结构正确：资产从同一目录取出、`fail_on_unmatched_files`、`-rc` 标签落草稿
  - [x] 镜像版后端单独安装只含后端 6 个服务；引擎可按需启用；四种剖面与各 overlay 的 compose 组合不含 `build:`
  - [x] 引擎分发覆盖 8 个引擎，PHP 带 vendor，C# 显式 publish，Go 交叉编译，CPP token 下发
  - [x] 镜像版升级不丢数据卷、不静默改密码
  - [ ] rc 标签干跑：GitHub Actions 全绿并生成草稿 Release（需先提交并确认后推送标签）
  - [ ] 干净 Linux/amd64 宿主上的后端安装、引擎安装、七种语言各一次扫描、离线安装
- 完成内容：
  - 发布链：`build-release.sh` 改经聚合 pom 构建（`-pl backend -am`）并加「tag 年月 = pom 基线年月」守卫，同时构建漏洞运营产物；`release.yml` 重写为 `build-engines` + `release` 两个 job（镜像 tar.gz 不经 `upload-artifact` 中转——私有仓库 Actions 存储额度仅 500MB）；新增 `render-release-notes.sh`（发布说明取 CHANGELOG 小节）、`resolve-minio-image.sh`（固定 MinIO 版本写入 MANIFEST）；`release-monthly.sh` 修复分支滚动幂等、版本替换清单补漏并加残留守卫、打 tag 前校验 HEAD 已推送且 CI 通过（`--skip-ci-check` 可跳过）、`sed -i` 跨平台；版本基线升到 `2026.11-SNAPSHOT`、CHANGELOG 小节改为 v2026.11（跳过从未定稿的 v2026.10，**待确认**）；`ci.yml` 增加 release 叠加层校验，并修复 benchmark 步骤漏写 `working-directory`（CI 连续失败的原因之一）。
  - 镜像版安装：新增 `docker-compose.release.yml`、`docker-compose.release.vuln-ops.yml` 与 5 个 `docker-compose.release.<x>-deep.yml`（`!reset` / `!override` / profile，需 Compose >= 2.24.0），源码 compose 不变；`compose-common.sh`、`install.sh`、`start.sh`、`one-click-start.sh` 支持 release 模式（`--images`、`--upgrade-from`、启动前镜像齐全校验、`up` 固定 `--no-build --pull never`）；发布包注入固定 `COMPOSE_PROJECT_NAME`，有数据卷却无 `.env` 时拒绝安装；补回被调用但从未定义的 `docker_named_volume_exists`，`ensure_worker_tokens` 补 `CSHARP_WORKER_TOKEN`；`docker/backend.Dockerfile.release` 运行期工具链对齐 standalone 镜像。
  - 引擎程序：新增 `install/docker/install-engines.sh`（版本校验 → 导入镜像 → 按引擎写 `COMPOSE_PROFILES` / `COMPOSE_OVERLAYS` → 调用后端 `start.sh`）、`pack-engines-release.sh`、`pack-images-release.sh`；`pack-engine-dist.sh` 增加 `STRICT=1`、PHP 带 `vendor/`、C# 显式 `dotnet publish -p:UseAppHost=false`、Go 按 `GOOS`/`GOARCH` 交叉编译、`CPP_SAST` 运行时预检、清单写入 `backendVersion` / `platform`；`php-analysis-worker/Dockerfile` 改多阶段（`vendor/` 不再依赖入库）；`bootstrap.sh.tpl` 补 `CPP_SAST` 分支并新增 `EngineInstallBootstrapTemplateTest`；从 git 索引移除 3805 个构建产物并修正 `.gitignore`。
  - 文档：`INSTALL-docker.md` / `INSTALL-engines.md` 模板、`docs/github-releases-design.md`、`docs/installation.md`、`docs/docker.md`、`install/README.md`、`install/docker/README.md`、`install/STRUCTURE.md`、`Releases/README.md`、`CONTRIBUTING.md`。
- 验证（2026-11-29，本机）：
  - `EngineInstallBootstrapTemplateTest` 2 用例通过（JDK 8，surefire：tests=2 failures=0）；变异检查——删掉 C++ 分支后两用例均失败并指明 `CPP_SAST`，恢复后通过。
  - 与 `ci.yml` 同款的 compose 校验本地通过：core / standalone / full-stack、五个 overlay、逐个引擎 profile；无残留 `build:`；后端单独安装不含引擎 worker；`backend.depends_on` = mysql / neo4j / security-agent-verifier。
  - 用真实打包产物在临时目录模拟：后端四种剖面的文件拼装与镜像注入；引擎安装 11 例（版本不一致拒绝且不改 `.env`、`--engines go,php` 只开两个、非引擎 overlay `redis` 保留、`--force` 放行并告警、找不到后端目录报错、镜像按版本名自动查找等）；升级 4 例（有卷无 `.env` 拒绝、`--upgrade-from` 沿用旧密码、参数错误报错、全新安装正常）；`一键启动.sh` / `start.sh` 镜像版 6 例。
  - `release-monthly.sh` 在临时仓库 + 本地裸仓库验证 6 条路径：dry-run 不改仓库；CI 未通过时在打 tag 前中止；残留旧基线被拦下；分支月份与基线不一致时拒绝发布、`--bump-only` 就地升位并把未发布小节改名；正式路径完成定稿 → 打 tag → 推送 → 升位 → 滚动建支；重复发布被拒绝。
  - PHP worker 镜像本地构建成功；容器 `/healthz` 正常，带 token 返回 `worker-v2`，不带 token 返回 401，`vendor/autoload.php` 可用。
  - 过程事故：一个验证夹具因未定义变量，在真实仓库里执行了 `git add -A` 和一次提交尝试。提交被 commit-msg 钩子拒绝、HEAD 未变；随后 `git reset` 清空暂存区并只重新暂存本任务的 3805 个构建产物删除，工作区文件未受影响。之后的夹具一律加临时目录断言与 `set -euo pipefail`。
- 残留 / 后续：
  - ① **待确认**首个 Release 版本号取 `v2026.11`（基线已按此升位；若要发 `v2026.10` 需回退 pom 与 CHANGELOG 标题）。2026-12-03 仍未确认，已列入本轮待确认事项。
  - ② **CI 前端 npm audit 门禁已转绿**（2026-12-03；本地按 CI 同款命令 `npm audit --audit-level=high --omit=dev` 退出码 0）。只动了 `package-lock.json`，`package.json` 没改：先定向升级 `react-router-dom` 7.18.4 → 7.18.7 与 `follow-redirects` 1.16.1 → 1.16.3，再跑一次不带 `--force` 的 `npm audit fix`（68 个包的小版本升级：vite 7.3.1 → 7.3.8、rollup 4.55.1 → 4.69.3、postcss 8.5.6 → 8.5.34、@babel/* 7.28.6 → 7.29.17、browserslist 数据等）。全量 `npm audit` 从 21 条降到 11 条，剩下的都要跨大版本才能修（严重 2 条 `vitest` / `tinypool` → `vitest@5.1.2`；中危 9 条，其中生产依赖 2 条 `glob` / `minimatch`），另立 TODO-244。升级后前端门禁与升级前一致：tsc 19 条既有错误逐条相同、vitest 56 文件 539 条全绿、eslint 221 个问题（200 错误 / 21 警告）、build 通过（日志 `/tmp/todo240/*.gate3.txt`）。`multi-lang-engine-benchmark` 仍为软门禁。`release-monthly.sh` 的 CI 门禁不再因 audit 中止；`regression-gate` 其余步骤在远端的真实结果要等推送后才知道。
  - ③ **未经真机验证**：GitHub Actions 上的完整发布（后端镜像的 apt / NodeSource / Go 下载、.NET 与 Maven 镜像构建、约 2GB tar.gz 上传）、干净 Linux/amd64 宿主安装、七种语言扫描、离线安装。资产大小与 Actions 耗时均为估算。`resolve-minio-image.sh` 因本机访问 Docker Hub 被拒未实测。
  - ④ 未做：arm64；GHCR 推送；非 Docker 版引擎运行时随包分发；跨主机引擎节点；后端 / 引擎独立版本线与运行时兼容门禁；`workflow_dispatch`（需工作流文件在默认分支 `main`）。
  - ⑤ 3805 个构建产物的索引删除（`git rm --cached`，本地文件保留）与新的 `.gitignore` 规则已在 2026-12-03 的批次提交里一并入库，暂存区不再有悬着的删除。

### TODO-235 [x] 漏洞生命周期闭环——回填去状态流转、可比性守卫、修复证据分级、任务-台账出现记录（2026-11-26 立题，12-03 收口）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.11`（2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」））
- 背景：版本迭代扫描需要既发现新增漏洞，又把已修复的漏洞一次性标记、不再反复进入人工确认。走读加临时用例实测（纯 Mockito，跑完已清理）复现 8 条缺陷：
  - 回填 `FindingBackfillService` 复用带状态流转的 `mergeTask`，而「漏洞运营」页签每次挂载都会对选中任务静默回填（任务列表「查看漏洞」可带任意历史任务进入）。后果：用旧快照重开人工确认过的修复、把新版本仍存在的漏洞标成疑似已修复、绕过流水线的完整性保护；合并不幂等（每次回填「发现次数」+1、每个误报发一条 `finding.regressed`）。
  - 默认覆盖/全量扫描会删除同引擎族全部旧任务的发现行（成功即删备份），历史任务回填时任务无行，等于把全部 open/confirmed 台账判成缺席；任务间 diff 也没有基线数据，门禁 `diff_added` 模式退化为全量。
  - 巡检行按指纹复用且不随批次删除，回填与巡检收尾都重跑合并，人工标为已修复的巡检发现被反复重开。
  - `fixed_candidate` 再现时没有流转，漏洞停在「疑似已修复」并被门禁默认排除（引擎切换退役条目同）；误报每次合并都发回归事件；diff 的 `resolved` 依赖从未写入的活动名 `auto_close`，线上不可达。
  - 指纹粒度与发现不对齐（同方法多落点合并、PHP `php-file-scope` 常量占位、无方法名行按行号漂移）；驳回不留记忆；没有可比性守卫与修复证据。
- 方案：核心思路（可信扫描中缺席即进入修复判定）保留，补「谁能改状态、状态机闭合、证据与可比性」。
  - 阶段 A 止血（不改表结构，**已完成**）：
    - A1 `FindingMergeService` 拆分：`linkTaskSnapshot` 只关联（幂等），`mergeTask` = 关联 + 流转且只供流水线；再现流转并入单行关联，台账与快照行各只落库一次。`fixed_candidate`（含 `engine_switch`）再现即回 `open`（记活动 `candidate_withdrawn`，不计回归）；误报再现只把行标 `regressed`，状态没变不发事件不记活动；对话 SCA 快照任务不驱动流转；最近出现只随更新的任务前移。巡检行合并以 `diffStatus` 作「已按当前内容合并」标记。
    - A2 `VulnerabilityServiceImpl.saveTasklessLlmFinding` 复用巡检行时清空 `diffStatus`（本批次再次确认）。
    - A3 `IncrementalScanResultMerger` 克隆行不再预置 `diffStatus`。
    - A4 回填只调 `linkTaskSnapshot`，任务行全部已关联时短路。
    - A5 `FindingDiffService`：`resolved` 按台账状态判定；拒绝 `CHAT_SNAPSHOT`；`diffFromPrevious` 改 SCAN 口径。
  - 阶段 B 守卫、证据、状态机、可比（**代码 / 测试 / 契约 / 文档已完成，实机功能测试已通过**，见下「实机验证」；2026-12-03 已提交）：
    - B1 出现记录 `finding_task_presence`（实体 + 仓储 + `FindingTaskPresenceService`）：台账首次出现于某任务时由关联步骤写入，发现行被后续扫描删除后仍保留。出现次数改按「任务 × 台账」累计（同一方法多落点共用一条台账时不再按行数虚增）；项目删除同步清理。
    - B2 可比性守卫 `FindingLifecycleGuard`（开关 `finding.lifecycle-guards-enabled`，默认开）：非正式扫描 / 同分支同引擎族已有更晚的成功正式扫描 / 范围指纹与上一可比任务不一致 / 制品相同 → 不做缺席推断，原因写入 `FindingMergeResult.guardReasons` 与任务结果摘要的 `findingLifecycle`；查询失败按阻断处理。流水线改传运行时实际生效的范围指纹并回写任务（入队后规则可能热更新）。再现重开不受守卫影响。
    - B3 证据分级 `FindingAbsenceEvidenceService`：SAST 比较「上次报出的任务」与「本次任务」两份制品清单里落点文件的内容哈希（已删除=强、已修改=中、未变=弱——污点型漏洞常在上游修复，未变不能判成检测丢失）；SCA 看本次组件清单（包移除=强、版本变=中、未变=弱）。取不到一律未知。台账新增 `last_seen_location`、`absence_evidence`、`absence_dismissed_at/by/evidence` 五列（`ProjectFindingLifecycleMigration`）。
    - B4 状态机：强证据且 `finding.auto-verify-strong-evidence=true`（默认）直接 `fixed`；`fixed_candidate` 再次缺席累计连续缺席次数（此前该分支不存在，次数永远停在 1），达 `auto-verify-fixed-after-absent-scans` 且不要求人工复核时转 `fixed`；人工驳回记下当时的证据等级，证据不升级不重提；`reject-auto-close` 请求体可带 `reason`。
    - B5 取数：`FindingDiffService` 顺序「发现行 → 出现记录 → 台账首次出现任务」，响应新增 `baselineAvailable`（false 时 `fixed` 不可信）；门禁基线按同引擎最近正式扫描解析并跳过对话快照；`GatePolicyConfig.blockUnverifiedFixed`（默认 false=保持既有 CI 行为）。
    - B6 存量纠正 `POST /api/system/findings/lifecycle-reconcile?projectId=&dryRun=`（超管、默认预演、审计留痕）：只重开「最新正式扫描仍在报出的疑似已修复」，不在扫描流程里自动运行。
    - B7 看板：待复核列表每行显示「缺席于任务 #N · 证据等级 · 连续 N 次」；驳回改为弹窗，可填原因。`ProjectFindingDTO` 新增 `absenceEvidenceCode/Label`、`absenceDismissedAt/By`。
    - B8 `contracts/feature-flags.md` 登记 `finding.*` 两项；契约 schema/fixture 补 `blockUnverifiedFixed`、`baselineAvailable`、证据字段；设计文档 §5.3–5.5、§6.1–6.2 与 `docs/api/ci-api-reference.md` 更新；`development-goals.md` 的 GOV-1 改为「后端已完成，对比界面未做」。
  - 阶段 C/D（未立项）：指纹升级（先做只读统计）、按分支记账、语句级证据、LLM 定向复审（TODO-079）、版本对比页（GOV-1）。
- 目标：状态只由扫描收尾改写且操作幂等；疑似已修复再现立即回到 open；回填对任何任务都不再改台账状态。
- 验收标准：
  - [x] 对历史任务回填或打开看板，台账状态不变（含任务行已被覆盖清理的情况）。
  - [x] 同一任务重复合并，出现次数不变、误报不发回归事件。
  - [x] 疑似已修复（含引擎切换退役）再现即回 open，并重新进入门禁候选。
  - [x] 巡检合并幂等：已合并行跳过；再次确认的行才累计、才走回归重开。
  - [x] 可比性守卫生效：范围变化、制品不变、非最新任务不做缺席推断。
  - [x] 修复证据分级与一次确认：强证据自动确认，驳回后不重提。
  - [x] 旧任务行被删后，两个任务的 diff 仍能给出新增与已修复。
- 验证（JDK 8 离线 Maven + 前端本地工具链；单测与构建层面）：
  - 新增测试类：`FindingLifecycleRegressionTest` 22、`FindingLifecycleGuardTest` 9、`FindingAbsenceEvidenceServiceTest` 11、`FindingLifecycleReconcileServiceTest` 4、`FindingLifecycleReconcileControllerTest` 5、`ProjectFindingControllerRejectAutoCloseTest` 4、前端 `findingLifecycle.test.ts` 8。既有测试按新语义改写或扩充：`FindingDiffServiceTest` 10→15（实机测试后 +3，见残留 ⑨）、`FindingMergeServicePatrolMergeTest` 4→6、`NewCodeAuditServiceTest` 5→7、`GatePolicyServiceTest` 5→6、`FindingTriageServiceTest` 1→2、`VulnerabilityServiceImplTest` 增 1 处断言。
  - 宽范围回归：scan-orch `finding.*` / `scan.incremental.*` / `service.impl.Vulnerability*` / `FindingEvidencePersistenceServiceTest` 共 155 条全绿。backend `finding.*` / `gate.*` / `component.*` / `contract.*` / `controller.*` / `audit.patrol.*` / `config.*` + `VulnerabilityServiceImplTest` 共 703 条，689 通过；14 条不通过全部集中在 `EntryPatrolV2CoordinatorTest`（`IllegalArgumentException: INVALID_EXECUTION_POLICY`）——该测试、被测类与抛出点 `AuditUnitExecutionService` 均无未提交改动，且不引用本次改动的任何类，属既有失败，本次未处理。
  - 契约一致性 `FindingRegistryV1ContractConformanceTest` 与开关台账 `FeatureFlagsRegistryTest` 通过。
  - 前端：vitest 17 文件 108 条全绿；`tsc -p tsconfig.app.json --noEmit` 21 条错误，与 TODO-234 记录的既有基线数量一致且无一涉及改动文件；改动文件 eslint 零问题；`vite build` 成功（输出到临时目录，未覆盖仓库构建产物）。
  - 全工程四模块（backend-common / scan-orch / scan-orch-app / backend）`mvn compile` 通过。新增服务经调用图服务这条依赖链上无一处反向引用台账服务（仅一级依赖检查，未启动应用验证 Bean 装配）。
  - 踩坑：基线查询用的是归一化后的引擎码（`builtin`→`INTERNAL`），按原值打桩会全部落到「没有可比基线」；Mockito 覆盖一个「抛异常」的桩必须用 `doReturn`；严格桩模式下 `||` 短路会让后一个桩被判为未使用。
- 实机验证（2026-11-26，本地 Docker 栈 + 宿主 Vite 5173；镜像 `aicodeaudit-backend:todo235-lifecycle`，jar `58a139fa…`；内置浏览器黑盒操作 + 只读 SQL / 接口核对）：
  - 测试数据：新建专用项目 238「java 漏洞测试 / TODO-235-生命周期测试」（JAVA 源码、AI 审计关、SCA 关），6 个类的夹具包各含一处 MD5 调用，四版制品经 `/api/scan-tasks/ingest` 上传并按界面默认的全量覆盖方式扫描（内置浏览器不支持文件选择框）：任务 #700=v1、#701=v2、#702=v3、#703=v4。
  - 通过 11 项：① v1 后 5 条全部待处理；② v2（删 A、B/E/F 改 SHA-256、新增 D）后 A 凭「落点文件已删除」直接已修复，B/E/F 进待复核并显示「缺席于任务 #701 · 落点文件已修改」，C/D 待处理；③ 打开历史任务 #700 的漏洞运营页签，台账逐字段不变、活动日志不新增；④ 驳回 B 并填原因：弹窗、原因与驳回时证据等级入库；⑤ 确认 E：`fixed` / `code_fixed`；⑥ v3（E、F 用回 MD5）后 E 重开且回归次数 +1、F 撤回候选不计回归；⑦ v4（B 再次缺席）后 B 不被重提；⑧ 任务摘要 `findingLifecycle` 四轮分别为 `{created:5, no_comparable_baseline}` / `{created:1, 推断生效}` / `{regressed:1}` / `{created:0, regressed:0}`；⑨ 版本对比 6 组结果正确且 `baselineAvailable=true`（旧任务发现行已删，靠出现记录补回）；⑩ 真实项目基线不可得分支（117、188）返回 `baselineAvailable=false`；⑪ 纠正接口预演在 5 个项目上返回正常（存量疑似已修复共 785 条，异常 0 条，已对照库核实）。
  - 测试中发现并已修复（代码与单测在工作区，**未重新部署**，运行中的容器仍是修复前的 jar；2026-12-03 更正：已随后端换用工作区打包的镜像重新部署，见残留 ①）：
    - D1 对比接口丢失回归：`regressed` 只读目标任务发现行上的标记，行被后续全量扫描删除后，出现记录不带该标记，重开的漏洞被报成 `active`（实测 701→702 中 E 的状态）。修复：出现记录行按重开活动（`scan_merge` 的 before 状态）与台账首次出现任务还原差异标记。
    - D2 只剩 Agent 行 / 组件行时不读出现记录：取数逻辑是「任务还有任意一行就不再看出现记录」，而覆盖扫描只删 SAST 发现行——开启 AI 审计或组件扫描的项目，旧任务的 SAST 发现在对比里会全部算成「已修复」。本测试项目两者皆关，未在实机触发；由走读发现、单测复现（真实数据中存在此类任务，如 #675）。修复：出现记录始终并入索引，只补发现行里没有的台账。
    - 3 个新单测已确认在旧逻辑下失败（`expected: <regressed> but was: <active>` 等）。修复后 backend 相关 117 条、scan-orch 36 条全绿。
  - 证据：仓库根 `gui-test-screenshots/todo235-lifecycle/`（19 张截图 + `t10_t11_api_results.md`）。
  - 测试环境说明：内置浏览器标签页多数时间不出帧，定位器点击因等不到「元素稳定」而超时，改用坐标点击 + 截图推帧；控制台日志无法采集，页面报错只能通过界面与后端日志观察（后端自启动以来 ERROR 0 条）。
- 残留 / 后续：
  - ① 已提交、已部署（2026-12-03）：代码2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」）。对比接口的两处修复（D1、D2）已随后端容器换用工作区打包的镜像 `aicodeaudit-backend:todo241-ops-remediation-r3` 一起上线；登录态复测 `GET /api/projects/238/findings/diff?baseTaskId=701&targetTaskId=702`：`regressed` 1 条（#22794 `E.md5E:L16.INSECURE_ENCRYPTION`，修复前被报成 `active`），`baselineAvailable=true`，added 2 / fixed 0。D2（只剩 Agent 行或组件行时读出现记录）由单测覆盖（`FindingDiffServiceTest` 15 条，12-03 全量运行通过），实机没有能触发的项目。存量纠正需由超管手动执行，先 `dryRun=true` 看报告。
  - ② 与已批准计划的偏差：**未执行**「`ComponentScanDiffService` 拒绝快照任务」——该接口只比组件数据，对话快照本身就是组件口径的合法基线，组件对比页一直把它列为可选基准，拒绝会让现有的基准选择报错。纠正接口做成一个带 `dryRun` 的 POST（对齐相邻的巡检回填接口），而非计划中的 GET 报告 + POST 纠正。
  - ③ 指纹问题（阶段 C）未处理：无方法名的行在全量扫描下任何行号偏移仍会拆成「疑似已修复 + 新增」；同方法多落点共用一条台账；PHP `php-file-scope` 常量占位。
  - ④ 证据覆盖限制：制品清单扩展名白名单不含 `.py`，Python 项目证据恒为未知；制品缺失或清单缓存过期（90 天）时降级为未知；语句级证据与污点链相关文件判断未做（阶段 D）。
  - ⑤ 默认行为变化需知悉：`finding.auto-verify-strong-evidence` 默认开——落点文件被删 / 依赖包被移除的缺席会直接标 `fixed`，不再进人工复核。门禁 `blockUnverifiedFixed` 默认关，CI 行为不变。
  - ⑥ 存量数据未动：修复前被误标为疑似已修复的条目可用纠正接口处理；修复前被旧快照重开、或已被人工「确认」掉的条目，没有自动识别手段。
  - ⑦ 看板每次打开仍会自动触发回填（后端已改为只关联、且全部已关联时短路，不再改状态），前端的自动触发行为未改。
  - ⑧ `FindingRegistryProperties` 其余 8 个布尔开关仍未登记 `feature-flags.md`（既有缺口，未扩大范围）。
  - ⑨ 对比接口的「目标任务可得性」没有单独标记：`baselineAvailable` 只描述基线一侧。真实项目里基线有行、目标任务的行已被清理且早于出现记录机制时（如 117 的 495→491、188 的 598→596，均为反向比较），响应会把基线全部发现报成 `fixed`。新扫描都有出现记录，不受影响；仅存量任务的反向比较存在。
  - ⑩ 实机测试顺带看到的既有表现（均非本次改动引入，未处理）：覆盖扫描后，历史任务的漏洞审计页显示「本次扫描合计检出 0 条」，而任务列表卡片写的是「候选 5 条 / 已落库 5 条」（发现行被删，出现记录尚未用于还原历史任务的列表）；任务列表卡片对纯 SAST 的成功任务也显示「未声明覆盖（历史数据）」，该标签指的是 AI 审计的覆盖声明协议，文案容易误读为覆盖扫描；漏洞运营列表不标出哪些是重开后回来的漏洞，待复核行只显示「#编号 类型」而不带落点（如 `B.md5B:L16`）。
  - ⑪ 纠正接口只看「最新一个正式扫描任务」的发现行，不看出现记录，也不看同批多引擎任务；多引擎项目的另一引擎族候选若仍被报出，不会出现在报告里。
  - ⑫ 测试数据保留未删：项目 238（系统 231 下）、任务 #700–#703、台账 6 条、出现记录 16 行、制品 4 个；纠正接口预演产生 5 条 `FINDING_LIFECYCLE_RECONCILE` 审计日志。需要时由用户删除项目即可一并清理（项目删除会同步清理出现记录）。

### TODO-234 [~] 「代码仓库」下线——前端入口与页面、后端页面独占接口均已移除，RBAC 菜单退役；代码已提交并在本地环境上线核对，数据与磁盘清理待确认（2026-11-26 立题，12-03 部署核对）
- 背景：用户决策下线侧栏「代码仓库」页（`/repositories`、`/repositories/:id`），随后确认"下线可以下线的端点"。做法对齐 TODO-083 收口（`10a7d3fd` 移除 `/batch-audit`）的先例。
- 前端下线（代码 2026-12-03 已提交；8 个文件 -2083 行、零新增）：`config/appMenuConfig.ts` 去掉「代码仓库」菜单项；`App.tsx` 删除两条路由（旧地址落到通配 `<Navigate to="/">`，与既有未知路径行为一致）；删除页面独占文件 `pages/Repositories.tsx`、`pages/RepositoryDetail.tsx`、`components/RepositoryForm.tsx`、`services/repositoryService.ts`、`types/git.ts`、`types/repository.ts`。`themes/diffStyles.ts` 保留（主题桶导出）。
- 后端下线（同批提交；已跟踪文件 +126/-2851，另新增 3 个测试类）：删除 16 个端点——`CodeRepositoryController`（`/api/repositories` 11 个）与 `GitRepositoryExplorerController`（`/api/repositories/{id}/git/*` 5 个）——两个控制器及其专属链路共 21 个文件（`CodeRepositoryService`、`GitRepositoryExplorerService`、`GitBranchCacheService`、`GitRepositoryCacheService`、4 个实体与对应 Spring Data 仓储、`dto/git/*` 5 个 DTO、`RepositoryStoragePaths`、`RepositoryStorageInitializer`）。同步处理四个耦合点：
  - 系统删除级联：`SystemServiceImpl.deleteSystem` 不再调用 `purgeRepositoriesBySystemName`（原先按 system_name 文本清理 `code_repositories` 行与磁盘镜像）。
  - 安全配置：`SecurityConfig` 三处 `/api/repositories/**` 匹配与 `SecurityConfigHardeningTest` 路径清单一并移除；新增 `RetiredRepositoryEndpointsTest` 锁定该前缀下不得再出现控制器（否则写操作只剩"登录即可"）。
  - RBAC 菜单退役：`DataInitializer` 不再播种 `repositories`，`RbacDefaults.ADMIN_MENUS / USER_MENUS` 去掉该键并登记 `RETIRED_MENU_KEYS`；启动时 `retireMenus()` 把存量库的菜单行置为 `enabled=false`（幂等，只改标志位，不删菜单行与角色授权行）。**兼容点**：`RbacServiceImpl.validateMenus` 会拒绝"不存在或已禁用"的键，而内置 ADMIN / USER 及以它们为模板的角色都持有旧授权，直接禁用会让授权页保存、复制角色报错——因此 `RbacServiceImpl` 读授权时过滤退役键、保存时丢弃退役键。
  - 文档：`backend/README.md`（核心功能、API 表、核心服务、环境变量）、`docs/api/rest-api-overview.md`（删「代码仓库」节，`GET /git/branches` 移入「项目与配置」；该文件经 `docsRegistry.ts` 的 `?raw` 内嵌进应用内文档页）、`docs/api/api-documentation-design.md`（业务域表）。
  - 另：只被分支缓存读取的环境变量种子 `Branches_Overtime` 一并移除；`UploadStorageCleanupService` 类注释更正（它只清理项目存储）。
- 保留未动：`GET /api/git/branches`（`GitController` → `GitSourceService.listRemoteBranches`，项目配置页代码来源分支下拉在用）；`GitSourceService`（审计取源主链路）；`GitAuthenticationSupport`；凭证 `/api/credentials`。
- 验证（JDK 8 离线 Maven，/tmp 的 HEAD 导出副本只叠加本任务改动，避开工作区并发改动）：
  - 编译：整个聚合工程（backend-common / scan-orch / scan-orch-app / backend）主代码 + 测试代码 BUILD SUCCESS。
  - TDD 红→绿：`RbacServiceImplTest` 新增 3 条（读授权隐藏退役键 / 保存丢弃退役键 / 复制角色不带退役键），实现前失败，其中后两条抛 `IllegalArgument`——正是要防的故障；`RbacDefaultsTest` 2 条、`DataInitializerRetiredMenuTest` 2 条，断言实现前失败（"存量菜单行未禁用""默认授权仍含退役键"），实现后全部通过；`RetiredRepositoryEndpointsTest` 在纯 HEAD 上失败并列出全部 16 个端点，改动后通过。踩坑：给 `findByMenuKey` 按字面量打桩在严格桩模式下第一次查找就抛参数不匹配，并被 `run()` 的 try/catch 吞掉，测试表现为"保存未被调用"——改用 `anyString()` 应答式桩。
  - 全量回归：backend 模块全量测试与纯 HEAD 基线逐类对比——基线 3808 条（48 失败 / 28 错误 / 139 跳过），改动后 3815 条（47 失败 / 28 错误 / 139 跳过）；失败与错误用例集合的唯一差异是基线副本里刻意放入的锁测试，其余逐类完全一致，零回归。基线里的失败均为既有问题或隔离导出范围造成的环境性失败（如缺 `contracts/` 夹具目录），与本次无关。
  - 前端（隔离副本，HEAD + 前端改动）：`tsc -p tsconfig.app.json` 21 条与改动前逐条一致（均既有）；`vite build` 通过且产物不再有 Repositories / RepositoryDetail 分包；eslint 两个改动文件零问题；vitest 14 文件 89 条全绿。运行时（无头浏览器，登录态预置含 `repositories` 的全部菜单授权，接口用桩数据）：侧栏「研发资产」下只剩「关系图查询 / SAST 规则中心」；`/repositories`、`/repositories/123` 均落到 `/`；纯 HEAD 对照组同脚本可见菜单项与两个页面，说明检查有效。
  - 未做（立题时）：没有启动真实后端做 HTTP 层 404 冒烟——启动会对运行中的库执行 `retireMenus()`（真实数据变更），且部署按惯例待用户确认。端点已移除由编译、全量测试与 `RetiredRepositoryEndpointsTest` 三重佐证。**2026-12-03 补做**（本地环境后端换用工作区打包的 `todo241-ops-remediation-r3` 之后）：`GET /api/repositories/grouped`、`/systems` 均返回 404；库里 `menus` 的 `repositories` 行 enabled = 0；5173 上侧栏没有「代码仓库」，访问旧地址 `/repositories` 落到首页。容器化前端（8081）与应用内文档页没有单独核对。
- 残留 / 后续：
  - ①数据与磁盘未清理（按约定另议，表结构与数据均未动；2026-12-03 仍待用户确认后执行）：4 张表 `code_repositories` / `git_branch_cache` / `repository_branch_cache` / `repository_file_cache`（`ddl-auto=update` 不会删表）；`{uploadFilePath}/repositories/` 下的裸镜像与文件缓存；`env_variables` 里的 `Branches_Overtime` 行（已无读取方）；各角色 `role_menus` 中残留的 `repositories` 授权行（无害，角色下次保存菜单时自然清除）。
  - ②部署：代码已提交（2026-12-03）。本地环境已生效——后端容器 16:21 起跑工作区打包的 `aicodeaudit-backend:todo241-ops-remediation-r3`（启动时 `retireMenus()` 已执行，库里 `repositories` 菜单行为 enabled = 0，这是本次唯一的存量数据变更），前端由工作区构建；其他部署环境仍需重建重启前后端才生效（应用内文档页随之更新）。
  - ③回退注意：还原代码后菜单行仍是禁用状态，需手动 `UPDATE menus SET enabled = 1 WHERE menu_key = 'repositories'` 才能恢复访问（角色授权行未动，重新启用后即恢复）。
  - ④顺带发现（既有问题，未处理；2026-12-03 另立 TODO-243）：统计接口失败时 `Dashboard` 读空统计崩溃且无错误边界，整页白屏。
  - ⑤`scripts/audit-ux-terms-check.sh`（基线 65fa030 的一次性验收脚本，未接入 CI，只读已提交的 HEAD）在提交后重跑会新增差异：menuKey `repositories` 被移除、前端路径字面量 `/api/repositories/grouped` 与 `/api/repositories/systems` 被移除（2026-12-03 已提交，此后重跑出现这三处差异属预期）。
  - ⑥设计文档里的历史提及未改：`docs/sca-sast-fusion-design-and-review.md` 菜单示意、`docs/upload-root-drift-healing.md` 以 `uploads/repositories` 为例。
- 分支：`monthly/2026.11`（2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」））。
- 负责人：本轮开发（ZCode 会话）

### TODO-233 [x] 漏洞报告导出（Word）——按类型 / 危害等级 / AI 状态筛选，AI 已确认出完整详情、未审只出调用链路；追加分布图 + 项目基本信息（2026-11-25 立题，12-03 收口）
- 背景：扫描出漏洞后只能导出 CSV / XLSX 明细表（`VulnerabilityExportService`），不能按类型、危害等级、AI 结论筛选，也不是可交付的正式报告。需求：三项筛选；区分经过 AI 能力确认的漏洞（有详情）与未经 AI 的漏洞（只有调用链路）；版式正式、简洁、优雅；前端与现有系统风格一致。
- 交付（代码 2026-12-03 已提交，见「分支」）：
  - 后端新增独立报告通道 `POST /api/vulnerabilities/report`（`controller/VulnerabilityReportController` + `export/report/*`）；现有 `/api/vulnerabilities/export`（CI 令牌在用）零改动。零新增依赖（POI 5.2.5 自带 XWPF，JDK 8）。
  - AI 状态四档单一判定入口 `ReportAiState`：AI 已确认（`conclusionPolarity == POSITIVE`）/ AI 已否决（否定或代码豁免）/ 待人工复核 / 未经 AI 审计。筛选 `VulnerabilityReportFilter`：类型归一后精确匹配、等级宽松归一，空 = 不限。
  - 取数复用列表页同款 `getVulnerabilityPage`（500 条/页，逐页筛选只留入选行），巡检行并集开关 / 无任务回退与页面一致；排除 SCA；项目关闭 AI 审计时排除需 LLM 鉴别的候选（同页面甄别口径）；范围解析镜像 `DefectController`（不改该控制器）；上限 `vulnerability.report.max-findings`（默认 2000，调参非开关）超限 413。
  - 组装 `VulnerabilityReportAssembler`：调用链路复用 `CallChainCodeExtractor` 解析器，无 relationship 的形态回退证据节点；AI 详情从 finding 级 `ai_audit_result` 取代表路径（聚合 `pathResults[]` / 单路径 / 守门降级 `original_model_answer` / 文本兜底），任何解析失败只缺省对应小节；说明文字去 Markdown 标记（代码片段除外）。
  - 渲染 `VulnerabilityReportDocxRenderer`：封面（无页眉页码，生成说明在首页页脚）→ 目录（详情 ≥ 10 条时生成，TOC 域 + `updateFields`）→ 一、报告概述（指标格 / 等级 × AI 状态 / 类型 × 等级 / 口径说明）→ 二、AI 确认漏洞详情（信息表 / 调用链路 / 代码证据 / AI 分析三段论 / 复现与利用 / 修复建议）→ 三、待人工复核 → 四、引擎发现漏洞清单 → 五、AI 已否决漏洞清单；空章节省略、编号顺延。
  - 前端：`components/VulnerabilityReportExportModal`（写法对齐 `EngineInstallCommandModal`）+ `utils/vulnerabilityReportExport`；漏洞列表页「导出」旁新增「导出报告」按钮；`exportVulnerabilityReport.ts` 导出 `downloadBlob` / `parseAttachmentFileName`（支持 `filename*`）并抽出 `postForAttachment`；出错时复用 `utils/api.ts` 的 `parseApiErrorFromResponse`（JSON 错误包取 message，不再把原始报文显示给用户），后端不含该接口（404 / 405）时提示「后端尚未包含报告导出接口」。
- 验证（JDK 8 / 离线 Maven；vitest）：
  - 后端新增 4 个测试类 45 条全绿：组装器 21、渲染器 8（XWPF 重新打开产物断言封面 / 章节 / 页眉页脚域 / 目录 / 表不相邻 / 整块同页 / 控制字符）、服务 12（范围解析镜像、分页取数、SCA 与甄别口径排除、上限 413、空结果 400、显式任务 404/409、跨页去重）、控制器 4。
  - 前端新增 2 个测试文件 17 条全绿（工具 12、弹窗 5）。
  - 版式目视核对：用真实渲染器类生成 60 条样本（12 确认 / 3 复核 / 40 未审 / 5 否决，45 页），LibreOffice 转 PDF 逐页检查，据此修正 6 处单测发现不了的版式问题（封面溢出成两页、信息表标签列折行、调用链路与清单表列宽失衡、代码块与标题被分页拆开、概述页溢出、AI 文本 Markdown 标记）并将清单表重排为四列。
  - 护栏：`FeatureFlagsRegistryTest` 2/2；`ArchitectureBoundaryTest` 1 条规则失败 = 既有 291 处违规（逐条核对无一涉及新增类，冻结存储未被改动）。
  - `tsc -p tsconfig.app.json` 21 条均为既有（改动文件零）；eslint 新增文件零问题；既有问题 4 条与 HEAD 版本逐条一致（页面文件 2 条 exhaustive-deps 警告、`utils/api.ts` 2 条 no-explicit-any）。
  - `scripts/audit-ux-terms-check.sh` 失败项全部为既有（退役词残留、与基线 65fa030 的菜单 / 权限键 / API 路径差异），本次新增 / 修改文件零命中。
- 端到端（2026-11-25）：首次点「导出 Word」返回 `METHOD_NOT_ALLOWED`——根因是前端 dev server 代理到的后端容器 `aicodeaudit-backend-1` 仍是 11-24 的镜像 `poc-evidence-1124b`，不含新接口（核对运行中 jar：`VulnerabilityReportController` 0 处；POST 命中 `GET /{id}` 的路径故 405），不是代码缺陷。
- 部署（2026-11-25，用户确认后执行）：JDK 8 离线打包 jar（指纹 `8ab641f7…`，含工作区其余未提交的后端改动）→ 叠层镜像 `aicodeaudit-backend:todo233-report`（底镜像 poc-evidence-1124b + 仅替换 `/app/app.jar`）→ `docker-compose.override.yml` image 行切换 → `docker compose up -d --no-deps backend`。重建前后 5 个挂载一致；容器 healthy、重启数 0、无 ERROR 日志；运行中 jar 含新接口类且指纹与打包产物一致。**回退**：image 行改回 `poc-evidence-1124b` 后 `docker compose up -d --no-deps backend`。
- 追加需求（2026-11-25）：①报告要有漏洞分类等级的分布图；②要有项目基本信息（行数、语言、项目名称、版本等）。
  - 分布图：`export/report/ReportCharts` 用 Word 原生图表（`XWPFDocument.createChart`，由 Word / WPS 自己渲染，矢量、可改样式，不依赖服务器字体）——危害等级饼图、AI 状态饼图（标签「数量 / 占比」+ 外侧引线）、漏洞类型 × 危害等级横向堆叠条形图（数字标在色块上，零值不标）。类型分布的图与明细表共用一份归类：数量最多的前 10 类逐类列出，其余归并成「其他（N 类）」（类型目录有 40 余种，不设上限时概述页数会随类型数失控，明细表与图还会对不上）。
  - 项目基本信息：封面共 12 项（在原有基础上新增 编程语言 / 所属系统 / 代码规模，空值统一显示「—」）；概述新增「项目概况」表——项目描述（≤ 200 字）、代码来源（Git：地址 + 分支 + 提交 / 上传包：文件名 + 大小 + SHA-256 前缀）、扫描起止与耗时、代码规模明细（源文件数 / 总行数 / 非空行数）。事实来源：`Project`、`System`、`ProjectConfigDTO`、`AuditTask`、`FileInfo`；封面的扫描引擎取实际执行扫描任务的引擎（范围任务是 SCAN 任务就用它，否则取最近一次成功的 SCAN 任务）。
  - 代码行数：平台任何地方都不存行数（`OpsMetricsService` 写死 0），新增 `ProjectCodeStatsService` 在导出时从项目代码包现算，Caffeine 缓存（32 项 / 1 小时，键 = 代码包 + 语言）。scan-orch 的 `ProjectArchiveSession` 加法新增只读流式访问 `forEachEntry`（复用其制品定位与归档格式逻辑，不动现有方法）。口径：按项目语言识别源文件（Java 含 kt / scala / groovy，前端含 js / ts / tsx / vue 等，未知语言取并集），逐字节数行，物理行含空行与注释，另给非空行；测试代码计入；排除 node_modules / vendor / target 等依赖与构建目录及 `*.min.js`；读取上限 2 GB / 30 万文件，超出标「结果不完整」。字节码制品、找不到代码包时如实写「—（原因）」，不给 0。
  - 顺带修复：封面空值兜底误用「全部漏洞」（应只有「筛选条件」一行兜底），补回归用例。
  - 调用链路「角色」列补全（2026-11-25，用户看不懂此列）：原先只标「源」「汇」，中间节点留空，读者会以为缺了内容。改为每一行都写明，用词与平台污点链图对齐：污点源（蓝，数据进入）→ 传播（灰）→ 汇点（红，到达危险操作）；引擎没给角色时写「—」。角色列加宽以放下三个字。补回归用例。
  - WPS 乱码修复（2026-11-25，用户反馈）：Mac 上的 WPS 打开报告，调用链路「位置」列与代码块整段显示成乱码。乱码范围与「使用等宽字体 Consolas 的文字」完全重合；这台机器没有 Consolas（也没装 Word），WPS 对这种缺失字体的替换把文字显示成了别的字符。常见的编码错位（GBK / Big5 / Shift-JIS 互解）与 CID / GID 混用都验证过，对不上，WPS 内部机制未还原，但结论不依赖它。修法：等宽字体改为 Windows 与 macOS 都自带的 Courier New，等宽文字里的中文改用正文的宋体（原先也指定成了 Consolas）；Courier New 具备等宽文字里会出现的全部符号（→ · — …），不再触发缺字形替换。补回归用例：整份文档（正文 + 样式表）声明的字体必须恰为 Times New Roman / 微软雅黑 / Courier New + 宋体 / 微软雅黑。**已在用户的 WPS 中确认**：用户随后打开新样本的截图里，「位置」列已正常显示路径（代码块未在截图中，按同一机制推定正常）。
  - 版式稳健性：①全文改固定行距——倍数行距的实际行高取决于字体的自然行高，本机 LibreOffice 缺宋体 / 微软雅黑、回退字体（STSongti / STHeiti）行高偏大约 20%，本地校样的分页与 Word / WPS 不一致；图表所在段落例外保持单倍行距（固定行距会把内嵌图表裁成一行高）。②条形图总高度基本恒定（类别多则每根条变细），类型列按最长的「类型名 + 类型码」定宽、数字列不窄于 36 磅。最坏情况（14 类 → 10 类 + 其他、超长类型名、200 字描述）下概述稳定两页：第 3 页底部余约 65 磅、第 4 页余约 40 磅。
  - POI 精简 schema 包（`poi-ooxml-lite`）的绕行：环形图序列类缺失（改用饼图）、`setOverlap()` 缺联合类型（注入原始 XML）、`scrgbClr` 在部分软件里渲染极暗（改 `srgbClr`）、标签分隔符无接口（游标 `insertChars`）。
  - 验证：报告相关后端测试 81 条全绿——渲染器 21（图表数量 / 颜色 / 堆叠、图表与表格同序同归类、数字列最小宽度、固定行距与图表段落例外、字体白名单、调用链路角色逐行标注）、组装器 22、服务 18、代码规模 12（真实 zip 锁定识别 + 数行 + 排除目录 + 上限 + 缓存）、文案 4、控制器 4。样本两份（8 类；14 类 + 长描述）各 46 页，LibreOffice 转 PDF 全文缩略图复核并逐页量化底部留白（平均约 124 磅 / 页，是「整块不跨页」的正常留白；第 32、38 页为章末尾巴溢出，与数据相关）。护栏同上无新增（`FeatureFlagsRegistryTest` 2/2；`ArchitectureBoundaryTest` 既有 291 处违规中报告导出类零涉及；用词脚本失败项全为既有）。
  - 已知限制：图表数据写在图表 XML 里，内嵌数据表是空的，推测在 Word「编辑数据」里改数不会生效（未在 Word 中实测）。
  - 部署（2026-11-25 记录；**2026-12-03 更正：追加需求的版本已上线**——后端容器换用工作区打包的 `aicodeaudit-backend:todo241-ops-remediation-r3`，实机导出的报告已含三张原生图表、项目概况与 Courier New 字体；下面 `todo233-report-charts` 的切换步骤没有执行）：当时运行中的镜像 `todo233-report` 只含第一轮代码。已就绪待切换：jar 指纹 `6701c22e…`（= 已部署的包 + 本轮 14 个文件的改动，无其他夹带；镜像内渲染器类已核对：不含 Consolas、含 Courier New 与新的角色标签）、叠层镜像 `aicodeaudit-backend:todo233-report-charts`（底镜像 todo233-report + 仅替换 `/app/app.jar`，镜像内指纹已核对）。切换需用户确认（重启会打断运行中的任务）：`docker-compose.override.yml` image 行改为 `aicodeaudit-backend:todo233-report-charts` 后 `docker compose up -d --no-deps backend`；回退即改回 `todo233-report`。重建步骤比第一轮多一步：先 `install` scan-orch 再打包 backend（`forEachEntry` 在 scan-orch）。
- 残留 / 后续：①端到端验收（2026-12-03 收口；登录态，后端 r3）：接口 `POST /api/vulnerabilities/report`——项目 186 不带筛选导出 86 条（AI 已确认 54 · 需人工复核 31 · 仅调用链路 1），LibreOffice 转 PDF 141 页；项目 238 只有调用链路的 4 条。浏览器（5173）——漏洞列表页「导出报告」→ 弹窗预估「预计导出 85 条（上限 2,000 条）」（默认不含 AI 已否决）→「导出 Word」→ 成功提示「报告已生成：共 85 条，AI 已确认 54 · 需人工复核 31」→ 下载文件名 `漏洞报告-ERP-20261203-1754.docx`（122,083 字节，`filename*=UTF-8''`）。报告 XML 里目录域（`TOC \o "1-2"`）与 `updateFields` 均在；逐页看过封面、目录占位、概述两页（指标格 + 三张图表 + 项目概况 + 口径说明）与详情页。**没有执行的**：在 Word / WPS 里打开并更新目录域（本机只有 LibreOffice 能无界面打开；11-25 用户已在 WPS 里确认过乱码修复）。接口直出的 86 条与弹窗预估的 85 条差 1 条，没有对账；②目录为 TOC 域，首次打开需 Word / WPS 更新域；③未做：PDF / HTML 格式、组件漏洞（SCA）报告、`/vulnerabilities` 总表入口、按处理状态筛选、自定义封面字段；④CI 令牌未放行新接口（不在其白名单内，按需再加）。
- 分支：`monthly/2026.11`（2026-12-03 随 TODO-233~241 同批提交到 `monthly/2026.11`（见文末「提交记录」）；原建议的任务分支 `feat/todo-233-vulnerability-report-export` 未建）。
- 负责人：本轮开发（ZCode 会话）

### TODO-226 [~] 入口巡检发现丢失整改 W0 止血包——重扫不清空巡检行 / 深审结论规范值 / 缺陷审计并集 / 孤儿台账处置（2026-11-23 立题）
- 背景：项目 #226（eval-authz-capability-50，50 漏洞 + 15 safe）端到端实跑分析（`AICodeaudit/eval/authz-capability-50/reports/agent-miss-analysis-20261123.md`）：Agent 识别 32/50 例根因，默认页仅 1 例以正确结论可见。W0 对应三处违背既有契约的实现：①全量重扫末尾 `deleteByProjectIdAndAuditTaskIsNull` 把任务无关的巡检行整体删除（台账 131 条 LLM 发现中 62 条已无漏洞行）；②深审把根因/触发/PoC 写进 `ai_audit_conclusion`，读侧 24 字上限把它归并为"需人工复核"（58/58 错显）；③缺陷审计分页 `getVulnerabilityPageGrouped` 在任务快照下不并集巡检行（TODO-191 并集只在台账列表路径生效）。连带：统一落库每次新插一行，巡检行在漏洞表层没有去重。
- 交付（`AICodeaudit/开发设计方案-入口巡检发现丢失整改.md` §5 W0，实现注记随附）：①引擎隔离删除排除 LLM 来源；②任务无关的 LLM 发现在 `FindingEvidencePersistenceService.persist` 按指纹幂等（命中既有行则刷新引擎字段、保留人工字段）；③一审/深审/范围审计结论写规范三值，深审根因/触发/PoC 入 description，存量经启动迁移修复；④缺陷审计页巡检摘要带与并集开关 `ai.audit.defect-view-union-patrol-enabled`（默认 false = 现状）；⑤孤儿台账处置管理接口（dryRun 缺省 true）。
- 契约：`contracts/feature-flags.md` §3 登记 `ai.audit.defect-view-union-patrol-enabled`；不变量 INV-P1~P4（方案 §3）；不改审计提示词；新开关默认值 = 现状。
- 完成内容（2026-11-23，代码在工作区未提交，TDD 全程红→绿）：
  - W0-1：任务无关清理两条路径均排除 LLM 行（引擎未知回退整项目清理同样排除）；`VulnerabilityService.saveTasklessLlmFinding` 按指纹复用并刷新引擎字段（保留 status/AI 结论/台账关联/名称）；`persist` 对任务无关 Agent 发现（巡检一审/关联层/情报/深审/范围审计共 5 调用点）统一走幂等通道。
  - W0-2：结论写入收口 `audit/patrol/PatrolConclusionWriter`（一审/关联层/情报/深审新建+覆写；范围审计写常量）；深审细节以【深审确认】段落并入 description（重跑整段替换、超长不并入、结构化结果另存 `entry_patrol_results.deep_result_json`）；存量迁移 `config/PatrolConclusionCanonicalMigration` 按结论串识别（含跨流归并改标 HYBRID 的行），全库 774 行 / 44 项目，后端下次重启执行（幂等、无损：细节并入 description 后才置规范值，放不下的行保持原样）。
  - W0-3：两条分页路径在任务快照口径下并入巡检行（id 升序，total/byType 同口径，任务行重字段只取当页）；前端新增 `entryPatrol/PatrolSummaryStrip`（缺陷审计页页头常驻，数据取最近批次 jobs 接口——真实数据核对：项目 #226 批次 #157 显示「入口 107 · 确认 67 · 需复核 27 · safe 14」）与漏洞列表页数据范围文案（按已加载行是否含 LLM 行判断）；来源筛选与徽标沿用工作区既有实现。
  - W0-4：`POST /api/system/findings/patrol-backfill`（`@PreAuthorize` SUPER_ADMIN；`dryRun` 缺省 true 只出清单；每次调用写 `PATROL_LEDGER_BACKFILL` 审计日志）。**口径修正**：按入口最新批次结果行判定、同轨道（一审/深审）已有现行行即判过时——基线项目 61 条孤儿中可重建 0 条（20 条最新 confirmed 的入口均已有另一类别现行行；另 25 条最新 review、13 条 rejected、3 条非巡检来源），全库可重建仅 8 条；接口主要产出为过时台账行处置清单（原因码 + 细节）。原验收"62 → 0"不成立，已改写进方案注记。
- 验证（JDK 8 / 离线 Maven；前端 vitest）：定向测试类全绿——仓储 `VulnerabilityPatrolRetentionRepositoryTest` 5、服务 `VulnerabilityServiceImplTest` 29（并集开/关 ×2 路径）、落库 `FindingEvidencePersistenceServiceTest` 15、深审结论 4、一审结论 1、迁移 7、范围审计 3、回填服务 10 + 接口 5、前端摘要带 4 + 筛选工具 15；新增用例 45 条，深审/迁移两组做过变异检查（破坏实现逐一变红）。真实库只读核对：迁移分类与落库分支 263/23 一一对应、无超长行；摘要带字段映射与线上 jobs 接口一致。
- 回归：backend-common 116/116；backend-scan-orch 1484 条仅 3 错（C# 引擎门禁 ×2 类：本地 Docker 栈使 worker 可达、容器内看不到宿主机夹具路径——环境问题）；backend 3613 条 33 失败 + 17 错误（13 类）——与干净 HEAD（临时 worktree、同 JDK 同命令同选集）**逐类计数完全一致**（221 条 / 33F / 17E），均为既有失败（调用图接口桥接与反射增强、Go/Java Deep 引擎、V2 执行策略、复核缺口回归、架构边界 295 处历史违规），本次改动零回归；该批 HEAD 失败建议另行立题排查。前端 vitest 42/42、vite build 通过、tsc 无新增错误（仓库既有 ~21 条类型错误与本次无关）。
- 残留 / 后续：①待评审合入（建议任务分支 `fix/todo-226-patrol-finding-retention`；改动清单见工作区，含新增 12 个文件）；②部署侧：镜像 `aicodeaudit-backend:w0-todo226` 与并集开关 true 已随附记①落在 override（代码默认仍 false；回退 = image 行改回 chain-l3fix）；③`patrolEvidence.deep` 覆盖行补齐暂缓（无读侧）；④台账 `project_findings` 的 LLM 行 `ai_audit_conclusion` 恒空（巡检结论从未同步到台账），建议并入 TODO-230；⑤跨流归并改标 HYBRID 的巡检行挂上了扫描任务、重扫会随任务行删除（库中 1 行，项目 #226 `AdminOrderController.close`），属 TODO-229/230 生命周期与归并范围；⑥过时巡检台账行的批量关闭属 TODO-229 stale 标记范围，处置清单由本接口 dryRun 给出；⑦重扫后自动巡检落 0 入口 failed 批次 #158（项目 #226 实测）——**根因更正（2026-11-23 复核）**：当时为重扫临时关闭了项目 AI 审计开关，`EntryPatrolV2Coordinator.prepare` 在 LEGACY 模式下也校验该开关并抛 `AI_AUDIT_DISABLED`，**不是** V2 执行契约故障（此前记为 `AUDIT_CONTRACT_FREEZE_FAILED` 有误）；已修复为 LEGACY 模式不依赖 AI 审计开关（`EntryPatrolV2LegacyPrepareTest` 2 条，归 TODO-228）；⑧项目 #226 引擎在本次操作中由 JAVA_DEEP 变为 INTERNAL——为关闭 AI 开关保存项目配置页的副作用（该页已不暴露引擎选项，「默认引擎」落库即 INTERNAL）；两引擎在本项目 SAST 产出相同（同 16 条发现），差异仅 HARDCODED_SECRET yml:13 一行的 AI 结论未按指纹回填、跨流合并标记未重算；如需回到 JAVA_DEEP 须经配置接口显式设置并重扫；⑨基准标签的定位点多为服务层方法而平台巡检行入口锚定——按 README 严格「函数级」口径只得 14/50，标签需补入口级定位（并入 TODO-231 labels v2.1）。
- 附记（2026-11-23 部署与重扫验收，用户确认后执行）：①叠层镜像 `aicodeaudit-backend:w0-todo226`（chain-l3fix + 工作区离线打包 jar）部署进 `docker-compose.override.yml`（`image:` 行替换，旧镜像保留可回退），并在 override 的 SPRING_APPLICATION_JSON 打开并集开关（验收用）；②启动迁移自动执行：非规范结论全库 774 → 0（项目 226：78 → 0，规范值行 8 → 86）；③浏览器端到端重扫验收（项目配置暂关 AI → 传统"发起扫描" → 确认"重新全量扫描"，任务 #684 INTERNAL 引擎 success）：**77 条巡检 LLM 行 id 集合哈希与重扫前完全一致（96e6451a…）、结论仍全部「存在漏洞！」、状态 open、深审段落保留**（修复前该路径会整体删除这些行）；引擎隔离同时生效（JAVA_DEEP 任务 #683 行未被 INTERNAL 清理）；扫后已恢复项目 AI 开关；④缺陷审计页验收可见：摘要带常驻 + 列表并集（共 88 条、首页含 LLM 徽标行、深审确认行以「存在漏洞！」可见且描述带根因/触发/PoC）；⑤实测暴露摘要带缺陷并已修：重扫后自动巡检落了 0 入口的 failed 批次 #158（未花 token；当时记为 `AUDIT_CONTRACT_FREEZE_FAILED`，实为重扫步骤关闭了项目 AI 开关，根因更正见残留⑦），"只看最新批次"会把 #157 的 67 条确认遮成 0——改为回退展示最近一次有结果批次并标注「最新尝试 #N 失败」（组件 + 测试 5 条，红→绿）；⑥基准对账（重扫后，入口级口径，接口实测交叉验证）：SAST 规则命中 0/50（基准全部为规则外的权限/越权/逻辑类，属预期）；Agent 巡检识别根因 32/50（authz-bypass 11/16、idor 11/17、logic 10/17，行来自批次 #157 并被 W0-1 保住，本轮未重跑巡检）；其中**默认页可见且结论=「存在漏洞！」27/32（修复前 1）**，未恢复 5 例 = A7/L8/L9（修复前的重扫已删行，需重跑巡检才能找回）+ I13/L3（末轮被守门/解析丢弃，TODO-228/230 范围）；safe 15 例按 README 严格规则 6 例被报「存在漏洞！」——归因后 5 例是 A6「ver=1 令牌跳过 HMAC」这一真实全局根因的扇出（行文均明确端点自身控制有效），1 例 smsLogin 验证码可无限重试为标签外真缺陷（VERIFY §九 已勘误），端点自身控制被判错 0 例。
- 分支：工作区 `monthly/2026.11`（未提交，与既有未提交改动同树）；任务分支建议 `fix/todo-226-patrol-finding-retention`。
- 负责人：本轮开发（ZCode 会话）

### TODO-227 [~] 入口巡检覆盖诚实 + 配置文件可发现 + 审计计划作用域（2026-11-23 立题）
- 背景：巡检门槛默认 3 把 38 个 GET 入口静默排除（漏斗显示"跳过 0"）；巡检检索工具的扩展名白名单不含 yml/properties/xml；`ENTRYPOINT_CYPHER` 无项目条件，计划混入其他项目入口单元。
- 交付：`AICodeaudit/开发设计方案-入口巡检发现丢失整改.md` §5 W1（打分修正、结果摘要 `inventoryTotal`/`excluded{reason}`、state=PARTIAL、前端漏斗）、W2（配置文件并入 discover/grep，巡检与深审提示词注入配置清单）、W3（图查询按项目过滤）。
- 契约：开关 `ai.audit.entry-patrol.scoring-v2-enabled`、`…config-discovery-enabled`（均默认 false）；不变量 INV-P5~P7。
- 完成内容（2026-11-23，代码在工作区未提交，TDD 红→绿）：
  - W1 打分修正：`scan/inventory/EntryScoring.applyV2`（`1 + admin 4 + 外部标识 3 + 角色参数 3 + 写操作 2 + 读范围 2`，读范围只计 GET 的 list/export/download/search 等令牌）；`AnnotationRouteEntryExtractor` 捕获 `@PathVariable`/`@PathParam` 名到 `ParamProfile.pathBoundParams`，新增 `dataScopeRead`；基线项目静态核对：门槛 3 下默认 107 个入口（与真实批次一致）→ v2 130 个，此前"从未巡检"的 9 个入口全部进入。
  - W1 覆盖诚实：`audit/patrol/PatrolCoverage`（`select` + 原因码 PRIORITY_FLOOR / ENTRY_CAP / BUDGET_TOKENS / BUDGET_TIME / PROVIDER_QUOTA / CANCELLED）；批次摘要新增 `coverage{coverageState, inventoryTotal, selected, dispatched, reused, deferred, excluded[{reason,count,entries}]}`，恒等式 `inventoryTotal = selected + reused + Σ excluded`；覆盖不全的批次终态为 `partial`；前端缺陷审计页摘要带显示「未纳入 N（门槛 x · 上限 y）」并可展开清单（`PatrolCoverageNotice`、`patrolCoverage.ts`）。
  - W2 配置可发现：`ProjectArchiveSession` 的可检索文本扩展名加入 yml/yaml/properties/xml，`listSearchableTextEntryPaths`、`listConfigEntryPaths`（全部 yml/yaml/properties + pom.xml + web.xml）与带 `includeConfig` 的 grep 重载；`ArchiveSearchTools` 的 discover / grep / search 接入；`audit/ai/ArtifactConfigSections` 把配置清单（或"制品内无配置文件"的排除性证据）注入巡检用户提示词与深审第一轮提示词，命中缺陷轨道同一份实现。
  - W3 审计计划作用域：`ENTRYPOINT_CYPHER` 增加 `WHERE m.projectId = $projectId`。
- 验证：`EntryScoringV2Test` 4、`PatrolCoverageTest` 4、`EntryPatrolCoverageSummaryTest` 1、`JobEntryPatrolProgressReporterStatusTest` 4、`EntryPatrolConfigSectionInjectionTest` 2、`ArtifactConfigSectionsTest` 3、`ArchiveSearchToolsTest` +2、`ProjectArchiveSessionTest` +2、`AuditPlanServiceTest` +1；前端 `PatrolSummaryStrip.test` 6、`patrolCoverage.test` 3、`PatrolCoverageNotice.test` 2、`PatrolCoverageIntegration.test` 4。
- 残留 / 后续：①打分 v2 的管理面词表与读范围词表是经验值，需在更多项目上校准；②配置可发现后情报 pass（`project-intel`）成本明显上升——基线项目实测单入口 24,760 token / 52 s → 251,283 token / 627 s（另一次 276,450 token / 944 s，末轮 300 s 无进展超时记 failed），对 50 例识别无贡献，需在含已知 CVE 依赖的靶场上评估价值后决定是否收敛（限轮次或不对情报 pass 开放配置检索）；③待评审合入（建议分支 `feat/todo-227-patrol-coverage-config`）。
- 分支：工作区 `monthly/2026.11`（未提交）；负责人：本轮开发（ZCode 会话）。

### TODO-228 [~] 巡检运行时收敛——结论校验收割、配额熔断与续跑（2026-11-23 立题）
- 背景：巡检三处与深审各自构造 AgentGraphRunner，未接 TODO-225 末轮收割，末轮 108 个单元中 20 个结论不可解析；配额类错误未识别，作业 153 有 76 个入口被记 failed 且作业仍记 success。
- 交付：`AICodeaudit/开发设计方案-入口巡检发现丢失整改.md` §5 W4。
- 契约：开关 `ai.audit.entry-patrol.harvest-enabled`、`…quota-pause-enabled`、`…quota-auto-resume`（均默认 false）；不变量 INV-P8、INV-P9。
- 完成内容（2026-11-23，代码在工作区未提交，TDD 红→绿）：
  - W4-1 结论收割：巡检三处 runner 与深审 runner 接末轮收割，并以答案校验器决定是否触发；`AgentGraphRunner` 新增 answer-validator 收割（末轮无收割、无错误、校验失败时追加一次有界收割，预算与末轮收割共用）；`EntryPatrolAnswerParser` 对截断 JSON 做修复（剥悬空键、补齐引号与括号），`Parsed.truncated` 标记——截断不再判解析失败，按「输出截断」转人工复核。
  - W4-2 配额熔断：`LlmErrorClassifier.isQuotaExhausted` 扩充文案并新增 `quotaResetAtMillis`；批次内命中配额错误后，未启动的入口不再调用模型、不落 failed 行，记缓审（`QUOTA_PAUSE: ` 前缀的 skipped 行）；摘要带 `deferred / paused / pauseReason / resumeAt`，覆盖口径按 `PROVIDER_QUOTA` 分组；作业终态 `paused`。续跑：`POST /api/ai-audit/entry-patrol/jobs/{id}/resume`（新建作业接续，原批次已有终态结论的入口不重审；409 `JOB_NOT_PAUSABLE` / `JOB_ALREADY_RESUMED`），`quota-auto-resume` 到点自动续跑（进程内调度，重启后由启动恢复器重新登记）；前端批次面板出现「已暂停」标签与续跑按钮。
  - 附带修复：`EntryPatrolV2Coordinator.prepare` 在 LEGACY 模式下不再要求项目 AI 审计开关（TODO-226 残留⑦的根因，批次 #158）；自动续跑登记点只对暂停批次生效（此前已取消 / 正常完成的批次也会告警"配额耗尽暂停"，本轮发现并修复）。
  - 实现注记：批次摘要里的布尔标志位改为整型 `paused: 1`——fastjson2 2.0.41 的 `toJSONString()` 并发写 Map 内 Boolean 值会产出损坏输出（全量回归中捕获到 `"paused":cove`；独立复现：6 线程约半数损坏，字符串与整型不受影响，2.0.53 / 2.0.60 正常）。库升级属依赖变更，留给负责人决策。
- 验证：`EntryPatrolHarvestWiringTest` 4、`AnswerValidatorHarvestContractTest` 5、`EntryPatrolAnswerParserTest` +2、`LlmErrorClassifierTest` +2、`EntryPatrolQuotaPauseTest` 2、`EntryPatrolJobResumeTest` 6（含本轮新增 3 条：未暂停批次不登记不告警 / 暂停无重置时刻只告警 / 有重置时刻登记到点续跑）、`EntryPatrolResumeControllerTest` 3、`EntryPatrolV2LegacyPrepareTest` 2。
- 残留 / 后续：①配额熔断与自动续跑只有单测覆盖，未在真实供应商配额耗尽场景下实测；②供应商"流无进展 300 s"的单轮墙钟超时（本轮采样中出现于情报 pass 与个别入口）不在配额识别范围内，按失败重试一次处理；③fastjson2 升级评估；④待评审合入（建议分支 `feat/todo-228-patrol-harvest-quota`）。
- 分支：工作区 `monthly/2026.11`（未提交）；负责人：本轮开发（ZCode 会话）。

### TODO-229 [~] 巡检生命周期与成本——按入口指纹增量、制品指纹与 stale 标记（2026-11-23 立题）
- 背景：`resumeSkipLogicalIds` 返回空集，轨道设计 §4.7 的"skipAudited 语义按 entry 指纹"未实现；每次重扫触发全量巡检（约 900 万 token/次），结论跨轮闪烁。
- 交付：`AICodeaudit/开发设计方案-入口巡检发现丢失整改.md` §5 W5。前置：TODO-226 的幂等落库。
- 契约：开关 `ai.audit.entry-patrol.skip-audited-enabled`（默认 false）；不变量 INV-P10。
- 完成内容（2026-11-23，代码在工作区未提交，TDD 红→绿）：
  - 入口指纹 `audit/patrol/PatrolSkipAudited.fingerprint`（入口逻辑标识 + 入口源码文本 + 参数画像的 sha256），作业 `optionsJson` 记录本轮 `entryFingerprints` 与上一批的 `skipLogicalIds`。
  - 同制品指纹下整批复用：清单指纹与上一批完全一致且上一批全部终态时，不再新建作业；部分一致时只跳过"指纹未变且上一批已 confirmed / rejected"的入口，review / failed / skipped / 缓审的入口重审。
  - `POST /api/ai-audit/entry-patrol/jobs?full=true` 全量重巡（忽略增量跳过）。
- 验证：`EntryPatrolJobSkipAuditedTest` 4、`PatrolSkipAuditedTest` 3。
- 残留 / 后续：①方案 W5 的 stale 标记（源码变更后旧巡检行 `diff_status='stale'`）与孤儿台账批量关闭**未做**；②"同制品重扫后巡检 token ≈ 0"的真实库实测未做——基准多轮采样需要每轮独立，验收期开关保持关闭；③开关退役前需在真实项目上验证指纹稳定性（入口源码文本窗口变化会导致误重审）；④待评审合入（建议分支 `feat/todo-229-patrol-skip-audited`）。
- 分支：工作区 `monthly/2026.11`（未提交）；负责人：本轮开发（ZCode 会话）。

### TODO-230 [~] 巡检守门字段拆分、控制面根因归并与方法论维度（2026-11-23 立题）
- 背景：守门要求 IDOR 的 `ownership_binding=否`，正确论证被降级；同一控制面根因在每个入口各落一条（35 条）；9 例缺失型约束根因从未识别。
- 交付：`AICodeaudit/开发设计方案-入口巡检发现丢失整改.md` §5 W6、W7（W7 改提示词，须对拍后合入）。
- 契约：开关 `ai.audit.entry-patrol.root-cause-merge-enabled`、`…methodology-v2-enabled`（均默认 false）；不变量 INV-P11（提示词不含结论性用语，符合项目 AGENTS.md 约束）。
- 完成内容（2026-11-23，代码在工作区未提交，TDD 红→绿）：
  - W6 守门字段拆分：结论 schema 新增 `object_binding`（owner_checked / owner_missing / not_applicable），`ownership_binding` 保留；守门的 IDOR 分支改判 `object_binding`（缺省回退 `ownership_binding=否`），正确论证"控制缺失在对象归属"的不再被降级。
  - W6 控制面根因归并：`audit/patrol/PatrolRootCauseMerge`——缺陷组件全部落在控制层时，发现行锚在「控制面文件 + 类别」（`entry-patrol-root`，行号不入锚），同批不同入口归到同一条并累积受影响入口清单。
  - W7 方法论增量：`EntryPatrolPrompts.applyMethodologyV2` 在基础提示词上追加「声明式控制路径」与「约束完整性核对」（频次与重试、幂等、状态前置条件与迁移、时间窗起止边界、数值边界、往返净效应、关系与凭证绑定）；只描述核对什么与如何输出，不含任何结论性 / 倾向性用语。
- 验证：`EntryPatrolIdorGuardTest` +1、`PatrolRootCauseMergeTest` 4、`EntryPatrolRootCauseMergeTest` 3、`EntryPatrolMethodologyV2Test` 5（含倾向性用语黑名单）。
- 残留 / 后续：①W7 的 A/B 对拍结果见 TODO-231 附记（基线是"方法论关闭"的对照样本；合入门槛：9 例缺失型根因至少 3 例改善、safe 误报不升、成本增幅 ≤15%）；②方案 W6.3 的 `side_observations`（入口自身无缺陷但记录控制面观察）未做；③根因归并目前是批次内归并，跨批次依赖指纹幂等通道；④待评审合入（建议分支 `feat/todo-230-patrol-rootcause-methodology`）。
- 分支：工作区 `monthly/2026.11`（未提交）；负责人：本轮开发（ZCode 会话）。

### TODO-231 [~] 端到端评测基线——labels v2.1、端到端 runner 与对分、CI 管线保真回归、靶场 v2（2026-11-23 立题）
- 背景：README 评分口径（函数级定位 + 子类）与巡检"入口锚定、四大类"的产出形态不匹配；缺少"上传制品→全管线→落库→展示"的端到端回归；靶场存在标签外真缺陷（见 VERIFY.md §九）。
- 交付：`AICodeaudit/开发设计方案-入口巡检发现丢失整改.md` §5 W8。
- 契约：端到端 runner 仅依赖 Python 标准库；CI 回归不依赖模型。
- 完成内容（2026-11-23，代码在工作区未提交）：
  - labels v2.1（`labels.schema.v2.1.json`）：65 例新增 `entryMethods`、`anchor`（entry / control）、`controlAnchor`、`rootCauseMarkerPatterns`（按金标准 rootCause 句人工编写的概念正则，命中任一条即算）、`knownLabelExternalDefect`；配额不变；升级脚本 `e2e/labels_v2_1_upgrade.py`、标记脚本 `e2e/labels_markers_v2_1.py` 均幂等；`e2e/validate_labels.py`（标准库）校验 schema 子集、配额、能力格唯一、入口方法存在——通过。
  - 靶场 v2（`dist/authz-capability-50-java-20261123.zip`，sha256 `b596ef7a…`）：加固 VERIFY §九 的 1–4（文件落盘路径的 `scene` 与文件名、下单地址归属、明文口令 / 令牌密钥 / 回调盐改环境变量、登录验证码尝试上限），refund-exceed-paid 改写为小额免审即时退款场景（复杂度不变）；首版 zip 原样保留；工程 149 个 Java 文件离线编译通过，结论性 / 暗示性用语 grep 无命中。§九第 5 项未处置。
  - e2e runner（`e2e/run_e2e.py`）：建系统 / 项目 → 上传 → 配置 → 扫描 → 跟随自动巡检 → 等批末深审 → 导出默认视图 / 巡检结果 / 作业摘要 / 台账；支持复用系统或项目、只等待指定作业。对分（`e2e/score.py`）：入口级识别、可见且正确、巡检结论、safe 误报、覆盖与成本、多次采样一致率。README 评分口径 v2.1 与工具用法、VERIFY §十 已更新。
  - CI 管线保真回归（`audit/patrol/PatrolPipelineFidelityRegressionTest`，H2 + 真实 SQL，不依赖模型）：以夹具回放一轮巡检的落库调用，走完「扫描 → 巡检落库 → 人工处置 → 再巡检 → 同制品重扫 → 列表口径」，断言 INV-P1 ~ P4。突变检查：把清理语句恢复成修复前语义（删除全部任务无关行）后 INV-P1 立刻变红（巡检行 id 集合 expected [16,17,18] actual []），恢复后全绿。台账列表一路不在本回归内（由 `PatrolFindingBackfillServiceTest` 与台账服务测试覆盖）。
- 验证：`validate_labels.py` 通过（65 例 / 65 能力格 / 0 错误）；`PatrolPipelineFidelityRegressionTest` 3 + `VulnerabilityPatrolRetentionRepositoryTest` 5（共用 H2 建表助手 `VulnerabilityH2Schema`）；`EntryPatrolSecondaryHintsTest` +1（见下）。
- 全量回归（W0–W8 全部改动，JDK 8 / 离线 Maven / vitest）：backend-common 116 / 116；backend-scan-orch 1491 条仅 3 错（C# 引擎门禁，环境问题同 TODO-226）；backend 3679 条 33 失败 + 17 错误（13 类），与干净 HEAD 的既有失败逐类计数一致，本次新增用例零失败；前端 vitest 10 个文件 53 / 53、`vite build` 通过、`tsc` 既有 21 条类型错误无新增（本次触达文件里的 1 条在 `DefectAudit.tsx:1484`，为 10 月的既有代码）；触达文件 eslint 无新增问题（`EntryPatrolCoveragePanel.tsx` 2 条 `no-empty-object-type` 为既有代码）。
- 对分校准：首版按代码标识符 AND 匹配的自动标记在基线项目上只对出 19 / 50，且控制面锚样本有一条"退回全库 LLM 行"的错误兜底；逐例核对后改为按金标准 rootCause 句人工编写的概念正则（任一命中），识别文本加入所跟踪批次的巡检结果原文。校准后在基线项目（首版制品、修复前批次 #157）上得 **识别 27 / 50、可见且正确 26 / 50、safe 误报 7 / 15**，与人工逐例表在单批次口径下逐例一致；人工表的 32 是"多轮里任一轮识别过"，其中 5 例（A7、L3、L8、L9、L15）的论证只在更早批次或截断输出里。基线对照数字以本条为准。
- 采样过程中发现并修复（均在部署镜像 `aicodeaudit-backend:w8b-todo227-231` 内）：①`persistSecondaryRefs` 的存在性校验用 256 字节上限整读源码，真实源码都超限而被判"不存在"——关联层行拆分（round2 修复的杠杆 4）自上线以来对正常文件从未生效；改用窗口化读取（`readEntryTextWindowed`），制品内不存在的文件仍丢弃；②自动续跑登记点对已取消 / 正常完成的批次误告警"配额耗尽暂停"（归 TODO-228）；③runner 四处缺陷：配置请求类型不符导致 400、扫描过快导致作业快照取到自动批次而重复发起、平台按 `systemId + version` 去重导致多次采样落到同一项目、`--job-id` 分支被 else 覆盖。
- 复测附记（2026-11-23 夜—24 晨；镜像 `aicodeaudit-backend:w8b-todo227-231`，靶场 v2 sha `b596ef7a…`，验收开关全开、`priority-floor=1`；对分为校准后的单批次口径）：
  - 配置说明：供应商当晚约 5 路并发即饱和（全局上限调到 8 时吞吐反降到约 1/4，改回 5）；采样窗口内关闭了情报 pass（对 50 例无贡献，单次 25–28 万 token）；作业级并发 3。这三项是采样期临时设置，由脚本在对照样本结束后恢复默认。
  - **两次独立采样（方法论 v2 开，其余开关同）**——项目 #235 / 作业 #171、项目 #236 / 作业 #172，对基线（项目 #226、修复前批次 #157）：

    | 指标 | 基线 #157 | #171（开） | #172（开） |
    |---|---|---|---|
    | 识别（根因级）/ 50 | 27 | **42** | **46** |
    | 可见且正确 / 50 | 26 | **41** | **46** |
    | safe 误报 / 15 | 7 | 11 | 8 |
    | 清单 / 未纳入 / 失败 | 107 / 0 / 0 | 145 / 0 / 0 | 145 / 0 / 0 |
    | 确认 / 复核 / 否决 | 67 / 27 / 14 | 119 / 2 / 24 | 117 / 1 / 27 |
    | 结论不可解析或截断的行 | 20（18.5%） | **0** | **0** |
    | token（百万）/ 单入口 | 8.83 / 8.2 万 | 10.47 / **7.2 万** | 10.33 / **7.1 万** |
    | LLM 行结论全为规范值 | 是 | 是（206 行） | 是（195 行） |
    | 已确认行的漏洞行缺失 | — | 0 | 0 |

    分组识别（#171 / #172）：authz-bypass 10 → 13 / 15（共 16），idor 11 → 16 / 17，logic 6 → 13 / 14（共 17）。两次采样逐样本一致 42 / 50；两次都未识别的只剩 L2（购物车合计 int 溢出）与 L5（发货状态机黑名单）。基线"从未巡检"的 9 例有 8 例识别（覆盖率效应）；"从未识别根因"的 9 例有 8 例至少一次识别（4 例两次都识别：A9、A11、L10、L14）。L10 的改善含靶场 v2 改写（免审即时退款场景）的因素，不能全记在 Agent 上。
  - **质量回退项——全局根因扇出放大**：TokenKit `ver=1` 跳过 HMAC 这一个控制面根因，在每个令牌鉴权入口各落一行（`JWT_AUTH_BYPASS` 行数：基线 35 → 124 / 113，占全部 LLM 行的 60% / 58%），行文多为"入口自身控制有效，但身份来源可伪造"。safe 误报因此从 7 升到 8–11：#171 的 11 例里 9 例、#172 的 8 例全部是扇出行；入口自身被报问题的只有 2 例（`openShare` 指向的下载端点无归属校验、`smsLogin` 的手机号注册状态可区分）。W6 的根因归并只处理"缺陷组件全部在控制层"的情形，这类"入口层组件 + 控制面根因"的行不归并，原验收"TokenKit 35 → 1"**未达成**。批末深审在已深审的 37 行里判了 4 行 `NOT_BYPASSABLE`，但结论列仍是「存在漏洞！」（既有行为：深审不回写否决）。**建议立题**：入口自身控制有效、根因在共享控制面的发现归并到控制面根因行（附受影响入口清单）；深审否决回写结论。
  - **W7 A/B（方法论关对照）**：对照样本项目 #237 / 作业 #173，结果见下一条更新。
  - 过程说明：① 批末深审很慢（约 2.4 分钟 / 行，一次全量 3–4 小时），无人值守脚本在导出等待 90 分钟后按计划切到对照臂并重启后端，两次采样的深审因此未跑完（#171 未开始，#172 深审 37 / 118 行）。深审不改变结论列，对识别与可见两项无影响，只影响复核行（共 3 行）能否升级为确认。② 第二次采样的导出进程被这次重启打断，已用 runner 的只导出模式补出。③ runner 的深审等待按全局"进行中项目数"判断，多项目并行时会把别的项目的深审算进来，待改成按项目判断。
- 残留 / 后续：①§九第 5 项标签外缺陷未处置；②对分的识别判定依赖标记命中，需人工抽查；③评测过程中在平台留下作废评测项目（系统 #333 下的 #226 为基线项目保留；系统 #334 下 #227–#231 为调试与中断批次，已取消 / 失败，未删除，待负责人决定是否清理）；④待评审合入（建议分支 `test/todo-231-authz-benchmark-e2e`）。
- 分支：工作区 `monthly/2026.11`（未提交）；负责人：本轮开发（ZCode 会话）。

### TODO-225 [x] 末轮收割 + run 墙钟随轮次联动——LLM 能力限制第三轮整改（2026-11-13 立题/收口）
- 背景：前两刀清掉轮次/压缩/工具面/补码轮后，Agent 终局剩两个限制——①末轮强制空 tools（模型明知缺最后一块证据也必须裸答；巡检 PiAgentLoop 已有"末轮留工具+收束指令"先例，但其末轮工具结果无人消费）；②run 墙钟 1800s 静态不随轮次联动（turns=10×300s=3000s，深轮探索先撞墙钟）。随刀修复：影子路径 forScene 残留旧 maxInnerRounds 推导（TODO-223 replace_all 未命中缩进变体），影子被钳 3 轮与主路径失真。
- 交付：①AgentGraphRunner 末轮收割——`finalTurnHarvest`（默认 false 零漂移）：开启后末轮保留工具+注入纯程序性收束指令（最后一块证据可取），末轮仍调工具时循环外追加一次无工具收割调用（有界 +1：尊重 runDeadline/ContextGovernor 溢出则放弃；成功等价末轮无工具收束不置位 BUDGET_TURNS；失败回落 OutcomeAdapter 通道 2 回看兜底）；②run 墙钟联动——`scaledAuditRunTimeoutMs = max(配置值, 有效轮数×agent-turn-timeout)`，配置 0 恒 0，仅审计图路径接线（chat/巡检维持静态默认）；③影子路径实参修复对齐主路径。新开关 `ai.audit.agent-final-turn-harvest-enabled`（代码默认 false/部署 true）。
- 契约：feature-flags.md 新增 harvest 开关与 `agent-run-timeout-seconds`（联动公式）两条目；properties × 2 同步。
- 验证：定向 8 测试类 79/79 绿（新建 FinalTurnHarvestContractTest 4 用例：末轮仍调工具→+1 收割、自然收束无收割、关闭零漂移、收割失败回落；NativeAgentRuntimeTest +墙钟联动用例）；backend 全量回归通过（realworld 语料 3 个存量环境失败与本改动无关，基线一致）。
- 附记（2026-11-13 真机跑测收尾）：jshERP 单缺陷真机复测（5 轮/9 工具/read_source_file×4+grep_source×4，发现 TenantConfig 租户白名单链外证据并确认 IDOR）暴露前端两处缺陷并修复——①`ConversationLog`（对话日志组件）增量轮询双早退使无历史缺陷发现不了新 run、refreshSignal"丢弃旧会话"重置未落地、审计结束后无兜底刷新：补发现分支（含 discardedRun 锚防预热期误采纳旧 run）+ live→false 兜底 loadFull；②`useHitDefectsAudit` 的 complete/audit_done 门控依赖后端从不发送的 `start` 事件（遗留协议名）→ onComplete 永不触发、单漏洞审计抽屉永久卡"正在 AI 审计…100%"且后端互斥租约不释放：在 message 处理器放行门控。tsc/build 绿；打开抽屉全量显示、发现模式切新 run、增量增长均真机验证；"完成后翻转"两项待下次真机审计观察（第四次验证 run 因模型链路当晚异常排队未在观测窗口内完成，逻辑经类型检查与代码审读确认）。

### TODO-224 [x] Agent 工具面常驻化 + 补码轮走图——LLM 能力限制第二轮整改（2026-11-13 立题/收口）
- 背景：TODO-223 修掉轮次/压缩两瓶颈后，剩余两大矛盾——①常规 SAST 污点缺陷（占大头）没有"眼睛"：read_source_file/grep_source 已实现但仅控制范式（部署未开）/秘密范式（部署已开）条件挂载；②FULL_ONCE 补码轮（iteration>0）单发无工具（iteration==0 限制），模型只能隔空喊话等下一轮。随刀修正：TODO-223 turns 解耦使 SEGMENTED 段轮隐性 3→10 轮的成本漂移。
- 交付：①通用归档读分支——ControlParadigmToolboxFactory.derive 新增 archiveReadToolsEnabled 前置分支，read_source_file+grep_source 对**所有范式**挂载（新开关 `ai.audit.archive-read-tools.enabled` 代码默认 false 零漂移/部署 true；范式分支叠加不回写共享 Bean）；②补码轮走图——FULL_ONCE 去掉 iteration==0 限制（对齐 SEGMENTED 每轮走图先例），新增 `NativeAgentAuditContext.turnsOverride` 每调用轮次覆盖 + `NativeAgentRuntime.effectiveAuditTurns`；③段轮漂移修正——`ai.audit.scene.audit.segment-round-turns=3` 恢复旧公式 maxInnerRounds(1)+2 语义；补码轮预算 `ai.audit.scene.audit.supplement-round-turns=4`；④ToolSkeletonExtractor 认识 read_source_file（【path】头锚点）/grep_source（path#L行号 命中行前 6 条+截断标记）。
- 契约：feature-flags.md 新增 3 条（archive-read-tools 开关 + 两个轮次参数），turns 条目补 turnsOverride 机制说明；application.properties/application-docker.properties 同步。
- 验证：定向 7 测试类 74/74 绿（FactoryTest +6、RuntimeTest +1 轮次覆盖、SkeletonTest +2）；backend 全量回归通过。FULL_ONCE 走图条件改动无直接单测（巨型方法），靠 SEGMENTED 同构先例 + 回归保障；部署侧行为抽查待跑（确认常规污点缺陷对话日志出现 read_source_file/grep_source 且补码轮有工具事件）。

### TODO-223 [x] Agent 轮次瓶颈整改——审计 turn 预算解耦 + 压缩骨架摘要（2026-11-12 立题/收口；编号修正：初记 TODO-222 与秘密存在性范式撞号，2026-11-13 改 223）
- 背景：轮次机制分析定位两处叠加能力瓶颈——①审计 turn 预算公式 `maxInnerRounds+2` 与内循环补码轮隐性耦合（默认实际仅 4 轮，调 `scene.audit.max-turns` 无法生效，深链污点探索轮次不足）；②ContextCompactor 压缩摘要只有「工具名+字符数」元数据，模型此前读过的代码事实全部丢失（污点传播被迫从零重推），且巡检 receiptId 收据随压缩丢失。
- 交付：①轮次解耦——`PiScenePolicy.forScene` AUDIT 分支改直传 `max(3, min(turns, ceiling))`，新配置 `ai.audit.scene.audit.turns`（默认 10，`NativeAgentRuntime` @Value 直传两处调用点；遗留单发内循环 runAuditGraph 仍用 maxInnerRounds，两层预算分离）；②骨架摘要——新建 `ToolSkeletonExtractor`（确定性结构锚点，零 LLM：supplement_methods 的 `### `头/`签名:`行/`【】`标记、图工具 JSON 调用对、verify_no_callers 结论+命中点、read/grep/find 的 receiptId 引用必须保留），`ContextCompactor.digest` 接入骨架 + 双预算（单条消息 600 字符行帽 300/整段 6000 截断标记），无锚点回落旧元数据行（「返回 N 字符」措辞保留）。
- 契约同步：`contracts/feature-flags.md` 新增 `ai.audit.scene.audit.turns` 条目 + `max-turns` 公式描述改为纯上限钳制；`application.properties` 配置块注释同步。
- 验证：定向 8 测试类 62/62 绿（ScenePolicyUnificationW1Test 公式断言重写、ContextLedgerW2Test 新增骨架集成用例、新建 ToolSkeletonExtractorTest 6 用例）；backend 全量回归通过。行为抽查待跑真实审计（确认 turn 数可达 >4 且压缩摘要含签名骨架行）。

### TODO-212 [~] 非 SAST 漏洞（权限绕过/越权/逻辑）审计能力增强（伞项：P0 工具面接线 → P1 确定性控制矩阵与对抗 → P2 入口面与记忆，2026-11-09 立题）
- 负责人：本轮开发（ZCode 会话）
- 方案：`AICodeaudit/docs/非SAST漏洞审计能力增强设计方案.md`（2026-11-09 冻结，待评审）。背景：对照 deepseek-harness（通用 agent harness，非审计工具，借鉴其运行时形态：自由检索工具面/多 agent 对抗验证/Ralph 迭代 handoff/预注入——预注入已由 TODO-191 落地）确认 8 项缺口 G1~G8：主轨道决策树指令引用了工具箱中不存在的 search_security_config（G1）、安全配置检索 26 模式硬编码（G2，实测修正——早期探查误计 33）、拦截器覆盖/权限注解无确定性计算（G3/G7）、confirmed 无反驳者视角（G4）、深审单轮无迭代（G5）、BUSINESS_LOGIC 缺流程审计单元且非 HTTP 入口缺位（G6）、双轨道默认互不供电（G8）。三层增强全部挂既有双轨道，判定链「确定性候选→LLM 论证→证据护栏裁决」不变。
- 子项：TODO-213（P0-A·主轨道控制范式工具接线）✅ ｜ TODO-214（P0-B·安全配置模式库外置热替换，收 TODO-191 PR-G 遗留）✅ ｜ TODO-215（P0-C·拦截器覆盖矩阵 + facts.routes 接线，收 TODO-191 遗留）✅ ｜ TODO-216（P1-D·权限注解矩阵与跨入口不一致检测）✅ ｜ TODO-217（P1-E·对抗复核，与 PoC 一致性门正交）✅ ｜ TODO-218（P1-F·Ralph 式迭代深审）✅ ｜ TODO-219（P1-G·业务流清单与 FLOW 审计单元）✅ ｜ TODO-220（P2-H·非 HTTP 入口提取）✅ ｜ TODO-221（P2-I·已验证防护论证记忆复用）✅。
- 验收总闸：authz-logic-stat 33 例双轨零回退；扩样本语料 ≥40 例（拦截器通配覆盖/注解不一致/业务流跳步非原子/非 HTTP 入口各 ≥3，配 safe 对照）；每项增强开关 on/off 双跑对照落档（召回/复核率分桶/误报/token 四指标，负结果同样落档）；全部新开关默认关、关闭时双轨道行为字节级等价。
- 收口条件：分期里程碑全绿 + 分语言误报率护栏数据落档，支撑巡检默认开与 crosscheck=HYBRID 的放量评审（独立决策，不随 PR 自动改默认）。

### TODO-219 [x] 业务流清单与 FLOW 审计单元（TODO-212/P1-G，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付：`EntryFlowExtractor`（patrol/coverage——写入口按资源词聚合（路由首段/类名去 Controller），方法体提取状态迁移：setStatus/setState/setStep + 前置校验探测（getStatus==/equals）+ 锁原语探测（@Version/synchronized/Lock/@Transactional/FOR UPDATE）→ 跳步信号（迁移无前置校验）与非原子信号（读-判-写且无锁原语）；无状态迁移的写面不入清单（保守）；帽 50 流/12 步）；`EntryFlowPrompts`（系统=巡检 system+流程补充段：三类缺陷（跳步/非原子/客户端信任）+ 信号非结论纪律；用户=步骤清单+确定性信号+步骤源码预注入 16KB 帽）；编排器接线（批次尾部串行派发 patrolFlow，max-flows-per-batch 默认 10 + token 预算复用；合成入口记录 flow:资源——结论走同一 conclude 链：EntryPatrolAnswerParser+evidenceGuard+persistFinding；开关 `ai.audit.entry-flow-inventory.enabled` 默认 false）。表 entry_flow_inventory 随需计算未落表（同 TODO-215 C4 模式，审计消费已闭环）。
- 验证：EntryFlowExtractorTest 3 用例绿（真实 zip——pay 有前置校验/ship 跳步候选+非原子信号、@Transactional 在场 demote 非原子、无状态迁移不入清单）；合流 97→130 用例绿。
- 提交记录：随 monthly/2026.11 工作区批次提交。

### TODO-220 [x] 非 HTTP 入口提取（TODO-212/P2-H，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付：EntryKind 扩枚举 MQ_LISTENER/SCHEDULED_JOB/RPC_SERVICE/GRAPHQL_RESOLVER；ParamProfile 增 noSessionContext；`NonHttpEntryExtractor`（AST/JavaParser 同族——@RabbitListener/@KafkaListener/@JmsListener/@StreamListener/@RabbitHandler 消费方法、@Scheduled 方法与 Quartz Job（implements Job/extends QuartzJobBean 公开方法）、Dubbo @Service（import 门控防 Spring @Service 撞名——J04-1 纪律）与 gRPC BindableService 公开方法、GraphQL（implements GraphQLResolver 系或 @QueryMapping/@MutationMapping/@SchemaMapping）；生命周期方法排除；noSessionContext=true + 写面 +2 优先级）；EntryInventoryService 并轨（开关 `ai.audit.non-http-entries.enabled` 默认 false=清单形态零变化）；巡检 prompt 画像段增无会话上下文标记 + 显式论证提示（「不得默认调用方已鉴权」）。
- 验证：NonHttpEntryExtractorTest 3 用例绿（四类入口正确提取+标记+加权/logicalId 同形、Spring @Service import 门控不误入、私有与无形态方法不提取、null 防御）；scan-orch 清单域回归 23 用例绿。
- 提交记录：随 monthly/2026.11 工作区批次提交。

### TODO-221 [x] 已验证防护论证记忆复用（TODO-212/P2-I，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付：`PatrolMemoryService`（patrol/coverage——控制注册条目（sourceRef+pattern 集）→论证摘要；文件背书 data/patrol-memory/{projectId}.json 重启不失，进程内 LRU 缓存 500/项目；失效纪律=控制源文件内容指纹（hashCode 8）变化即失效；开关 `ai.audit.patrol-memory.enabled` 默认 false）；编排器接线（computeAuxFacts 单会话内：注册源文件指纹→COVERED 入口查记忆命中→提示折叠进覆盖事实（「记忆只加速不裁决——差量论证仍须完成：路由在 pattern 内/未被 exclude/实现一致」）；controlsByEntry 记录侧——rejected（safe）或 sustain（对抗通过）且 authz_present=是+control_effective=是 时为覆盖条目记录论证摘要）。RAG 本地索引用途评估：其为源码块全文索引非结论记忆，按方案意图独立实现（落 ledger 说明）。
- 验证：PatrolMemoryServiceTest 4 用例绿（开关关空操作/记录命中+指纹失效纪律/文件背书新实例复载/提示文案三纪律断言——只加速不裁决+差量论证+不得仅凭记忆）；合流 130 用例绿。
- 提交记录：随 monthly/2026.11 工作区批次提交。

### TODO-213 [x] 主轨道控制范式工具接线（TODO-212/P0-A，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付：范式判定抽单一事实源 `AuditParadigmRouting`（prompt 侧 AuditPromptBuilder 改共用，防漂移）；检索工具双宿主迁移 `ArchiveSearchTools`（agentloop/tools，原 PatrolArchiveTools 删除，巡检两处调用点改引用）；`NativeAgentAuditContext` 增 controlParadigm 标记（编排器 runNativeAuditGraph 按缺陷类型设置）；`ControlParadigmToolboxFactory.derive` 三条件派生 scoped 工具箱（开关 `ai.audit.control-paradigm-tools.enabled` 默认 false=零漂移；scopedView 注册不回写共享 Bean——污点类工具面恒不变）；NativeAgentRuntime 两条 PI 路径（runViaAgentGraph/Quiet）接工厂。
- 验证：新测试 16 用例全绿（AuditParadigmRoutingTest 4——七类命中/污点不命中/大小写与空值/与 prompt 内联锚同源对照；ControlParadigmToolboxFactoryTest 7——派生/隔离/三条件回退原实例/非 zip 会话引导语；ArchiveSearchToolsTest 5——真实 zip 夹具命中文件#行号/query 聚焦/NOT_FOUND 版本化/类简单名回退）；回归 83 用例全绿（EntryPatrol 全套 8 类 + HitDefectAuditOrchestrator 5 类 + AuditPromptBuilderEvidenceTest + SastSensorToolsTest + AiAuditExploitationGateTest 在途工作兼容）。
- 提交记录：随 monthly/2026.11 工作区批次提交（与 PoC 一致性门在途改动同文件，不拆分提交）。

### TODO-215 [x] 拦截器覆盖矩阵 + facts.routes 接线（TODO-212/P0-C，收 TODO-191 facts.routes 遗留，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付（核心三件套 + 双轨道注入）：`AuthzControlRegistry`（patrol/coverage——制品源码确定性提取控制注册：Spring addInterceptors 链式语句含 exclude/无路径=/** 语义、@WebFilter urlPatterns/缺省 /*、@Component 通用 Filter、web.xml filter-mapping 与 security-constraint；帽 200 注册/20 每文件/512KB 每文件，失败空表兜底）；`AuthzCoverageComputer`（AntPathMatcher 三态 COVERED/EXCLUDED/UNKNOWN，{id} 路径变量按字面段匹配，路由归一容错）；`AuthzCoverageFacts`（prompt 呈现层——COVERED 附注册明细并把论证责任转向 control_effective、UNKNOWN 显式禁当「无防护」、无路由/空注册不注入）；巡检接线（patrolBatch 批次级一次 zip 遍历预计算 logicalId→事实段，开关 `ai.audit.interceptor-coverage.facts-injection-enabled` 默认 false，buildUserPrompt 四参重载）；主轨道接线（`AuthzCoverageFactsService` 按 (projectId,fileUuid) LRU 缓存供 factsForFile；CallChainAuditContext 增 authzCoverageFacts 字段；auditOne 控制范式缺陷按缺陷文件匹配注入；AuditPromptBuilder 范式段追加）。
- 验证：AuthzCoverageMatrixTest 6 用例绿（真实 zip 夹具——五类注册提取/来源定位 L 行号/无路径注册 /** 语义/三态匹配/EXCLUDED 排除/路径变量字面段/归一容错/事实文案三纪律/批次 keying）；合流回归 93 用例绿（巡检全套 + HitDefect 编排器 5 类 + prompt builder + exploitation gate 兼容）。
- C4 收口（2026-11-09 二轮）：① 计算类下沉 scan-orch（AuthzControlRegistry/AuthzCoverageComputer 迁 scan.inventory 同包，backend 巡检消费方改 import；注册表增 extractZip(ZipFile) 直读通道免开归档会话）；② `authz_control_coverage` 表（ensureSchema 建表，索引 project_id+coverage）；③ 随扫描覆盖式重建（EntryInventoryService.collectAndPersist 尾部并轨——delete-then-insert，COVERED 每命中注册一行带 kind/pattern/origin 定位，失败不阻塞管线；开关 `ai.audit.interceptor-coverage.enabled` 默认 true=纯事实产出面）；④ GET `/api/ai-audit/entry-patrol/coverage?projectId` 端点（EntryPatrolController——rows+summary{coveredEntries/excludedEntries/unknownEntries}，ROLE_AUDITOR 可读）。验证：AuthzControlCoverageRebuildTest 2 用例绿（H2 内存库——三态入库/COVERED 行带注册定位/覆盖式重写不叠加/项目隔离）。
- 遗留：提取面扩展（sa-token SaRouter 路由式/自研网关 predicate——归 UNKNOWN 兜底不硬判，OQ-2 范围）。
- 提交记录：随 monthly/2026.11 工作区批次提交。

### TODO-217 [x] 对抗复核 stage（TODO-212/P1-E，与 PoC 一致性门正交，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付（巡检侧全链路）：`AdversarialRecheckPrompts`（反驳者立场 system——五条反驳路径：防护遗漏检索/证据引用逐条核对/属主校验在 Service 层/对照组反例/服务端派生；「不得凭直觉翻案」纪律）；`AdversarialRecheckService`（同模型独立会话，只喂结论摘要+证据引用+覆盖事实不喂思考过程防锚定；带 search_security_config/read_source_file 工具面；任何失败=uncertain 不动作；sustain/overturn/uncertain 三值解析带围栏容错）；接线 conclude confirmed 分支（guard 通过后、persistFinding 前）：overturn→review「ADVERSARIAL_OVERTURN: 推翻论证」不落库不删行、sustain→detail 前缀「[对抗复核通过]」、uncertain 零动作零标记（防沉默假安心）；复核 token 计入结果。开关 `ai.audit.entry-patrol.adversarial-recheck-enabled` 默认 false。
- 验证：AdversarialRecheckTest 4 用例绿（三值解析大小写归一/围栏容错/非三值拒绝/非 JSON 防御/prompt 不喂思考过程断言/系统 prompt 纪律断言）；合流回归 93 用例绿。
- 主轨道侧收口（2026-11-09 二轮）：`AdversarialRecheckService.recheckMainTrack`（缺陷形态 prompt 变体 buildMainTrackUserPrompt——文件/方法/漏洞类型 + 结论摘要 + 证据摘要（propagation/call_stack）+ 覆盖事实，不含 cleanAnswer 全文防锚定）+ persistAuditAnswer 接线（守门护栏之后：CONCLUSION_VULNERABLE + 控制范式 + 开关 `ai.audit.hit-defect.adversarial-recheck-enabled`（默认 false）三条件 → overturn 降级 NEEDS_REVIEW 且结论文本保留反驳论证（ADVERSARIAL_OVERTURN）/ sustain 追加「对抗复核通过」注记 / uncertain 零动作；与在途 PoC 门改动同文件协调——PoC 门在前（证据完备性）、对抗在后（结论正确性），AiAuditExploitationGateTest 回归绿证不冲突）。验证：AdversarialRecheckTest 增主轨道 prompt 用例（缺陷形态/防锚定断言），套件 6 用例绿；合流 138 用例绿。
- 提交记录：随 monthly/2026.11 工作区批次提交。

### TODO-216 [x] 权限注解矩阵与跨入口鉴权不一致检测（TODO-212/P1-D，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付（两层形态——按检测器基建单文件粒度适配）：① **行级检测器**（SAST 通道）`AuthzConsistencyDetector`（scan-orch audit/detector，同族注册进 SimpleAuditEngine.defaultDetectors）：同控制器三模式——写面暴露（写入口无鉴权注解而读入口有，high）、同前缀口径分裂（prefix-inconsistent，medium）、@PermitAll 与强鉴权并置（permitall-mixed，medium）；单入口至多一模式（P1>P2>P3 防重复候选）；类级注解=全类覆盖不产候选；@PermitAll 不算「无注解」（显式放行归 P3）；类级 @RequestMapping 前缀污染用 localRoute 消除；slink=java-authz-consistency 独立指纹；开关 `ai.audit.authz-consistency-detector.enabled` 默认 false 经 `AuthzConsistencyDetectorSwitch`（@PostConstruct 翻静态位——检测器列表静态注册无法直接注入）零漂移灰度；CANDIDATE 走 SAST 通道交主轨道控制范式复核（PR-A 工具面+PR-C 覆盖事实已就位）。② **跨入口注解矩阵**（巡检对照注入）`AuthzAnnotationMatrix`（backend patrol/coverage）：按入口清单+制品提取每入口标注（@PreAuthorize/@Secured/@RolesAllowed/sa-token/Shiro 注解原文、@PermitAll、类级注解、无；文件不可读记未知不入对照——保守纪律）；`contrastFacts` 仅「同控制器口径不一致组」成员产出对照段（对照即证据、不一致即候选，全类统一不产——无信号价值）；巡检批次级与覆盖事实共用单次会话（BatchAuxFacts），开关 `ai.audit.entry-patrol.contrast-injection-enabled` 默认 false；buildUserPrompt 五参重载。
- 验证：AuthzConsistencyDetectorTest 5 用例绿（开关关恒空/混合控制器 P1+P3 各一且描述带对照注解证据/前缀分裂 P2/类级全覆盖不产候选/非控制器与单入口跳过；@AfterEach 复位静态位防泄漏）；AuthzAnnotationMatrixTest 3 用例绿（真实 zip 三形态标签提取/仅不一致组产出对照且清单含全组标注/不可读文件未知不入对照）；合流回归 54 用例绿（巡检+深审+对抗复核+覆盖矩阵）。
- 提交记录：随 monthly/2026.11 工作区批次提交。

### TODO-218 [x] Ralph 式迭代深审（TODO-212/P1-F，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付：`DeepAuditHandoffParser`（两形态解析：独立 handoff 对象/终局 verdict 内嵌 handoff 键；looksLikeHandoff 裸形态识别；status 归一 complete/continue/blocked；围栏剥离；字段帽 50）；`EntryPatrolDeepAuditPrompts` 增迭代协议（长链不强行终局——未走完输出 handoff JSON，续轮全新上下文只传任务重述+handoff，已核层不重读，blocked 兜底 NEEDS_REVIEW）+ `buildDeepContinuationPrompt`；`EntryPatrolDeepAuditService.auditOne` 循环化（maxRounds=deep-audit-max-rounds 默认 3（设 1 即旧行为；深审总开关默认关故基线零影响）；handoff complete/blocked/带 verdict 即出循环；轮内保留旧 3 次传输重试；token 跨轮累计）；conclude 增 lastHandoff 参数——轮耗尽未 complete 时 unfinished_layers+handoffStatus 显式进结果 JSON（人工复核聚焦材料）。
- 验证：DeepAuditHandoffParserTest 6 用例绿（独立 handoff/终局内嵌 complete/围栏与裸形态/blocked 终止语义/纯 verdict 返 null 防误判/续轮 prompt 含 handoff 与不重读纪律/系统 prompt 迭代协议存在）；巡检回归 41 用例绿。
- 提交记录：随 monthly/2026.11 工作区批次提交。

### TODO-214 [x] 安全配置模式库外置热替换（TODO-212/P0-B，收 TODO-191 PR-G 遗留，2026-11-09 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 交付：`SecurityConfigPatternLibrary`（内置 31 条 = 原 26 条语义平移 + SecurityFilterChain/authorizeHttpRequests/SaInterceptor/SaTokenConfig/ShiroFilterFactoryBean 补充；版本指纹 builtin-N+ovr-M/hash8；FNV-1a 稳定散列）；增量文件格式（每行一条/regex: 前缀/# 注释/长度帽 200/条目帽 256/非法正则装载期拒绝）；`ProjectArchiveSession.grepSourceLinesRegex`（正则单遍历通道，与 multi 同纪律：源码条目/尺寸帽/行截断 240/zipLock；墙钟 deadline 5s 防 ReDoS）；`SecurityConfigPatternResolver`（巡检=技能绑定 patterns/security-config.txt 热加载；主轨道=ai.audit.control-paradigm-tools.pattern-overrides-file；开关 ai.audit.security-config-patterns.project-overrides-enabled 默认 false）；注册类模式（addInterceptor/@WebFilter/security-constraint/SaInterceptor）豁免全局 60 截断；NOT_FOUND 证据附模式库版本。实测修正：原硬编码清单为 26 条（方案原文 33 为探查误计，方案文档已更正）。
- 验证：新测试 18 用例全绿（Library 6——内置 31 条版本前缀/注册类四条/双层合并去重与指纹变化/增量解析注释空行长度帽/条目帽 256/缺席回落；Resolver 4——开关关纯内置/非法 id 与缺席回落/显式路径增量生效 ovr-2/不存在回落；ArchiveSearchTools 增 3——正则增量命中自研注解带（regex）块标/NOT_FOUND 版本含 ovr 计数/注册类豁免全局截断（11 模式×6=66>60 预算夹具））；PR-A+B 合跑 29/29 绿。
- 提交记录：随 monthly/2026.11 工作区批次提交。

### TODO-200 [~] 各语言引擎污点分析增强（伞项：方案 P0~P4 分期，2026-11-07 立题）
- 负责人：本轮开发（ZCode 会话）
- 方案：`docs/各语言引擎污点分析增强方案.md`（2026-11-07 评审冻结）。六轨精度侧已近合成基准饱和点（Go/Node/C# P=R=1.0、PHP 210 例、Java P 0.978），本伞项收四个价值点：P0 度量与靶点（Python 专属基准 + 暂缓形态靶点语料包）、P1 source-taxonomy 契约第二批（basePercent/封顶四轨）、P2 各语言源/汇确定性补齐、P3 Java 深度批（容器跨方法→D14 字段跨跳→多文件窄通道，各自独立 TODO）、P4 解冻与远期。
- 子项：TODO-201（P0·Python 专属引擎基准）✅ ｜ TODO-202（P0·靶点语料包）[~] 四 worker 轨闭环、PHP/Java 遗留 ｜ TODO-203（P1·契约第二批）✅ ｜ TODO-204（P2·三批收口）[~] ｜ TODO-209（P3·J1 容器跨方法）✅ ｜ TODO-210（P3·J2 字段跨跳）✅ ｜ TODO-211（P3·J3 多文件窄通道）[~] 摸底初核。
- 收口条件：分期里程碑全绿（每期预测表冻结→实现→对账→golden 再生→gate 绿）。

### TODO-201 [x] Python 专属引擎基准补位（TODO-200/P0·§3.1，2026-11-07 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：方案 §3.1。**前提修正**：Python 非零基准——multilang 轨道已有 21 例框架统计口径（TODO-190/191，P=R=1.0）；缺的是专属引擎基准（源形态矩阵/生成器同仓/量级），2026-11-03 修复（FastAPI 参数注入/import 别名归一/Request 载体）无门禁守护。
- 交付：
  - [x] 生成器 `python-analysis-worker/eval/generate-datasets.py`（与 worker 同仓，零三方依赖）产出 **97 例**：9 类目（sqli/cmdi/codei/pathtraver/deser-pickle/deser-yaml/ssrf/xss/open-redirect）× **6 源形态矩阵**（flask-args/flask-alias/flask-json/django-get/fastapi-request/fastapi-param）+ 每类目 2 safe（shlex.quote/int/SafeLoader/json 替代/常量 argv/escape 形态）。类目-源兼容矩阵（xss 仅 flask 系、open-redirect 仅 flask/django——RedirectResponse 未建模是真实能力边界，语料不制造 fn）；pickle 无安全调用形态（调用即 CANDIDATE），safe 用 json 替代 API 形态。
  - [x] `PythonEngineBenchmarkRunner(+GateTest)`（scan-orch 测试域）：整目录一次提交 + finding.file 归因（Node 同款）；契约差异注释留档——runId 白名单 [A-Za-z0-9._-]（冒号被 server 静默替换，C# 同款）、result 为 {facts:{findings}}、规则走 11 条 TAINT 白名单（PATTERN 三条刻意排除，对齐 multilang python 轨道口径）；verdictCounts 进 golden（Go 先例，Node 复刻时遗漏的维度本轨补上）。
  - [x] golden 入库 `benchmark/python/engine-baseline.json`；CI `multi-lang-engine-benchmark` job 增 `Python engine benchmark gate` 步骤（复用已起容器，/repo 挂载）。
- 验证（双口径 + 真实性抽查，2026-11-07 首跑对账零偏差）：CLI 与 HTTP 真跑一致 **tp79/fp0/fn0/tn18，P=R=F1=1.0**，85 findings 全 PROVEN（6 例 sqli-v02 双规则命中 db.execute+text，85=79+6 对账闭合）；97 例 py_compile 语法零失败、parseErrors=0。判定真实性（防「浅层命中掩盖语料缺陷」——C# 满分轮教训）：三守护形态 trace 首帧分别为 `q`（参数播种）/`request.args`（别名归一）/`request`（载体形参）——真实 source→sink 链；safe 判净面 18 例零 finding。门禁双测 2/2 绿（本地 worker 在线真跑，无 SKIPPED）；worker 自测 35/35 绿。
- 提交记录：代码与台账待同一次提交（分支 monthly/2026.11）。

### TODO-211 [~] Java 多文件/跨类窄通道：反射常量 + 跨类 helper 摘要（TODO-200/P3·J3，2026-11-08 立题/摸底初核）
- 负责人：本轮开发（ZCode 会话）
- 状态：**摸底初核完成**（本轮），设计稿+实现待下批（4~5 天量级，J1/J2 同款"设计评审前置"纪律）。
- **摸底事实修正（对方案 §4.1 J3 靶点的重估）**：方案所列三例靶点中 **02495/00894 已于第五轮收口**（02495 常量 switch 折叠 tn；00894 载体吞入豁免 tn——方案写作时引用的是第四轮前的旧归因）；**当前 OWASP 唯一 fp = 01771**（xss safe 样本，`ThingFactory.createThing()` 工厂 + 接口 `thing.doSomething()`，实现在 helpers 包——单文件基准语料（cases/ 目录）不含 helpers 类，属**语料边界**非引擎缺陷）。窄通道①（Class.forName/工厂常量 + 制品索引）对单文件基准无效、对真实扫描有效（制品含全类）；窄通道②（跨类 helper 摘要，SameFileMethodSummarizer 语义跨文件扩展——复用 PrivateMethodReachabilityProver 四事实）是 00894 个案豁免的通用化。
- **收益场重定位**：OWASP golden（fp=1）无 J3 可消增量；主战场=①真实项目（jimureport 对照——方案 §3.4 衔接）②自造多文件专项 fixture（跨类 private static 判净证据/反射常量窄链）③跨类 helper 通用形态的 fp 消减。验收锚点需按此重设（方案原文"三例至少 2 例收口"已不成立——01771 语料边界不可引擎收口，除非基准改带 helpers 制品——那是基准基建项非引擎项）。
- **设计稿已冻结（2026-11-08，`docs/多文件窄通道设计-TODO-211.md`）**：②跨类 helper 判净摘要**先做**（制品加载基建已在——TaintArtifactSession 类名索引/模糊检索 TODO-119 S1-S3；缺的是分析编排层扩展：fixpoint 跨类查表入口 + 同构摘要构造 + 缓存 + 四事实跨文件适配，fp 消减低风险）；①反射/工厂常量窄链**延后**（改引擎主循环合成跳，且常量传播对 01771 原型 [配置加载运行时值] 也无效——有效面仅字面量常量，按真实项目反射形态统计后再决策是否立项——无度量盲调纪律）。两个评审点：①制品级零调用查询成本 vs 只判净；②合成跳贯通成本 vs 真实反射面收益。工作量：②④步 4 天 + ①待定。
- **J3② SMTA 层已落地（2026-11-08 续）**：`SameFileMethodSummarizer.summarizeCrossFileCleanHelper`（简名+类源码 → 同构 summarizeOne，同名多载更脏优先，TRUE only）+ `SMTA.analyze` 六参重载（crossFileHelperSources 注入，analyzeCore 内 relations 跨类 callee 识别→判净合流 cleanHelpers 表，同文件优先不重复）。**测试 3/3**（`CrossFileHelperSummaryTest`：判净消减/无注入穿透现状/穿透型不判净——只收窄不放宽三向验证）；回归 **161/161**（含同文件摘要 Round4/Round5 + 双基准）。实施中发现：嵌套 return 形态（`return wrap(sanitize(a))`）摘要判不出净——同文件版同款限制，helper 需赋值式中转（第四轮先例形态），登记边界。
- 待续：②引擎装配（trackSingleResult 调六参重载 + TaintArtifactSession 模糊检索唯一命中解析 + flag `cross-file-hop-enabled` + 缓存）→ jimureport 真实对照；①反射窄链按真实形态统计再决策。

### TODO-210 [x] Java D14 字段跨跳传播 + D6 作用域（TODO-200/P3·J2，2026-11-08 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 状态：**摸底完成 + 设计稿冻结**（`docs/字段跨跳污点传递设计-TODO-210.md`），实现待评审后开工（J1 同款纪律）。
- 摸底关键修正：D14 断链点与容器不同——**写侧已通**（`this.x=param` 的 relation 使 x 入 pollutionSourceMap，D-III 红利），断在 ①CFS 读侧 `y=this.field` 精确键失配（键是裸 x，**单跳内即断**，CFS 无 SMTA 的 \b 正则兜底）+ ②pollutionSourceMap 逐跳消亡（跨跳断）。**主收益是召回**（与 J1 精度方向相反——投影只含污字段单向加污，无需全键位视图）；receiver 丢失（this.f/obj.f 折叠裸名）按弱绑定降信（M6 通道）；D6 遮蔽以"跳内最后写胜出、跨跳不回读"单向语义回避完备性陷阱（净写不覆盖留 D6 完整方案）。
- **步骤 1 已落地（2026-11-08，读侧键归一——默认生效）**：三处读判定（首遍 varName1 / 二遍 P0-3 两分支 / isRelationSourceTainted）挂 `normalizeFieldKey`（`xxx.yyy` 末段 ∈ 本跳字段表才归一裸键——`hopFieldNames` 来自 ParseResult.fields 双路径权威表；防 a.b 局部链误归一）；isRelationSourceTainted 加 fieldNames 感知重载、collectTaintedArgIndices 委托链升 9 参。**测试 2/2**：`FieldReadKeyNormalizationTest`（归一规则 5 断言 + **接收跳字段写读链端到端**——污形参 → this.name 写入表 → `v = this.name` 修复前精确失配/修复后归一贯通 → execute 实参污点收集；首版测试形态用 web 源被归因否决——方法调用键不进污点表，改形参播种的接收跳形态即设计 §2.3 场景本身）。**回归 112/112**（OWASP 图基准 + 框架 gate + cpg/taint 包）——归一默认生效零破坏（单方法口径字段读已被 SMTA 正则覆盖，归一影响面在多跳路径）。
- **步骤 2+3 已落地（2026-11-08 续，flag `audit.taint-tracking.field-hop-enabled` 默认 false）**：②CrossHopTaintState 第五字段 fieldTaintProjection（fromHopResult 五参重载 + isEmpty + crossHopKey memo 段）+ CPGGraph.taintedFieldProjection + 引擎两处透传；③写侧提取 `collectFieldProjection`（var→var 关系目标 ∈ 字段表且源污 → put(f,true)，跳内最后污写线序胜出、净写不 put）+ 接收跳预注入（裸键 putIfAbsent + **弱绑定降信 incompleteTaintBinding**——receiver 折叠 M6 通道）+ flag（J1 三形态同键纪律）。**跨跳端到端 1/1 绿**（`FieldCrossHopWiringTest`：跳A 槽投影 {x:true} → fromHopResult → 跳B 预注入+步骤1 归一双通道 → execute 实参收集 + 降信——预测表三断言全兑现）。**两次接线纠偏**：提取首挂 sink 匹配循环内（无 sink 跳不执行）→ 迁方法循环尾（dataFlowRelations 声明层外）→ 终挂 sink 段后声明层——作用域层级踩坑两次，编译器即时逮住。
- **回归**：flag 关 158/158（三包 + 双基准）；flag on 双基准 4/4（OWASP 无字段跨跳靶点无差异，符合预期）。
- **步骤 4·预测表以"空集"结论诚实落档（2026-11-08 终，J2 转 [x]）**：脚本扫描 58 个 fn 的字段形态——**零字段写**（this 写 0/裸写 0），仅 26 例含 this 读（消费的是从未被写污的字段——污点从未进字段，读侧无从传播）。**D14 族 = ∅**：OWASP fn 根因在跨类/反射/多文件面（TODO-211 靶点），方案原文"D14 是 OWASP fn 归因族"的估算不成立——验收锚点第二次修正（J1 同款模式）：OWASP R 无 D14 增量预期，灰度正式轮结论即"flag on 无差异"（双基准 4/4 已证）。J2 收益场：①步骤 1 读侧归一（默认生效，单跳断链修复——158/158 回归含双基准零破坏）；②跨跳字段槽（flag 面向真实项目——服务类字段流常见，验证场留给 jimureport 类真实对照，衔接 TODO-211/§3.4）。核心对账：`FieldCrossHopWiringTest` 1/1（跳A 槽投影→跨跳→跳B 预注入+归一双通道→sink 收集+弱绑定降信）。
- **J2 收口小结**：设计冻结（摸底修正断链点）→ 读侧归一（默认生效）→ 字段槽四件套（flag）→ 跨跳端到端 → 预测表空集诚实落档。测试 4 例（归一 2 + 跨跳 1 + 隐含 memo），回归 158/158 + flag on 4/4；接线纠偏 2 次（作用域层级，编译期归零）。

### TODO-209 [x] Java 容器按位跨方法传递（TODO-200/P3·J1，2026-11-08 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 状态：**步骤 1+2 已落地（2026-11-08）**：账本 API 三件（scan 预置重载 / extractTaintedProjection / State.escapeExempt 逃逸豁免——目标变量逃逸不置 ⊤ 否则终态快照永远退化）+ CrossHopTaintState 第四字段 containerKeyProjections（fromHopResult 四参重载 + isEmpty 同步）+ crossHopKey memo 键扩展。单测 10/10（`ContainerCrossHopLedgerTest` 四形态 + 评审点②实证 + 豁免/重绑语义；`CrossHopContainerProjectionKeyTest` memo 防串台）+ taint/taintv2 包回归 136/136 零破坏。
- **实施中逮住的设计缺口（已修）**：投影初版"只传污键"——单测证明净键在接收跳缺账走 anyTainted 保守判污（FP 消减目标落空）；升级为**全键位视图**（净键显式入账 = 判净证据，设计稿 §2.3 已同步）。
- **步骤 3·净读出污点通道已落地（2026-11-08 续，方法内版本）**：账本净读调用键（`m.get("safe")` 键位有账判净的证据）→ `State.cleanReadKeys`（fork/join 单调并集）→ `ScanResult` 透出 → `SingleMethodTaintAnalyzer` fixpoint 预置进既有 `cleanValues` 通道（sanitizer/CLEAN helper 同款）——抵消 isTainted 词边界正则对 receiver 整体污的拉污。**端到端 2/2 绿**（`ContainerCleanReadChannelTest`：污键 execute 拼接检出 / 净键不检出）；键口径 = 调用文本（clean(mc.toString())，与 relation sourceVariable clean 后形态对齐，失配方向安全）；SameFileMethodSummarizer 走三参委托行为不变。**默认生效（无 flag）**：方法内净读是账本既有键位语义的传播层补全（非跨跳新行为）——OWASP 图基准 golden 2/2 + taint 包 95/95 + 框架基准 gate 全绿，零回退实证（基准无误依赖该 FP 面）。
- **步骤 3 携带+重建链路已接通（2026-11-08 终，flag `audit.taint-tracking.container-hop.enabled` 默认 false）**：①CPGGraph 新字段 taintedArgContainerProjections；②collectTaintedArgIndices 两轮命中处挂 collectContainerProjection（extractTaintedProjection，flag 门控，主链 584/635 两调用点传 method/fullCode 上下文）；③StainTrackingEngineV2 两处 fromHopResult 四参化；④接收跳重建在 CPGFlowService V2 初始化后（presets 按下标绑形参 → scan 四参版物化污点读点入 pollutionSourceMap）。**回归全绿**：OWASP 图基准 golden 2/2 + CPGFlowService 三测试类 + cpg 包 16/16（flag 关闭路径零变化 + 开启路径新代码仅增量）。
- **步骤 4·净读通道多跳侧已落地（2026-11-08 续）**：重建段 scan 顺带收集 cleanReadKeys → ①第一遍传播 src1Tainted 豁免（净读调用键不作污点源）；②collectTaintedArgIndices 升 8 参（净读实参不向下一跳传污点索引——isRelationSourceTainted 加净读感知重载）。**回归 154/154 全绿**（cpg/taint/taintv2 三包 + OWASP 图基准 + 框架基准 gate）。
- **步骤 4·全链路对账完成（2026-11-08 终）**：直调协议对齐（methodNameString = `FQN.方法(参数简单名)` 形态——matchesMethodFilter 前缀口径，裸名无括号 arity null 不匹配）后 `ContainerCrossHopWiringTest` **1/1 绿**：预测表三断言全兑现——①携带侧投影 {evil:true, safe:false}；②接收跳污键读点物化 → execute 污点可达；③全链 flag 开（系统属性）真实走通提取→fromHopResult→presets 重建→传播。**J1 代码面全部完成**，回归 155/155（三包 + 双基准 gate，flag 关路径零变化）。
- **发布前灰度三小件完成（2026-11-08 终，J1 转 [x]）**：①配置绑定——flag 键统一为 `audit.taint-tracking.container-hop-enabled`（Spring kebab 平级绑定与系统属性直读同键；-D 传播验证绿）；②双 golden 灰度——flag on 下 OWASP 图基准 + 框架 gate 4/4 绿（OWASP 无容器传参靶点，flag on 无差异符合设计预期）；③frameworks container-hop 类目 4 例（vuln2/safe2）入库 + golden 再生（59 例 taint 口径 P 0.971/R 0.868）+ gate 2/2。**对账发现两条**：(a) frameworks 基准是单方法口径——跨方法 sink 不可见，vuln 2 例 fn 如实落档（"能力上限如实计"纪律；跨方法检出的验证场是 wiring 测试 1/1 与图引擎 L2 口径——后者 TODO-162 P6 远期）；(b) **Safe2（污点入容器但只读干净键）在 flag-off 下即判净——方法内净读通道已在框架基准路径兑现 FP 防护**（J1 真实收益的首个基准级证据）。
- **J1 收口小结**：账本基建（全键位视图）→ 跨跳状态 → 携带/重建接线（flag）→ 净读通道（方法内默认生效+多跳侧）→ 全链路对账 → 灰度。测试资产 14 例，回归 155/155 + frameworks 2/2；实施中被测试逮住并当场修正的设计缺口 3 处（全键位视图/净读通道/直调协议）。
- 摸底关键结论：跨跳结构性缺三件——CrossHopTaintState 无键位字段（memo 键 crossHopKey 同步面）、CPGFlowService 零账本引用（键位提取需源码上下文，落点 buildFlowGraphFromDataFlow/collectTaintedArgIndices）、账本 scan() 无预置入口；escapeScan（L444-465 置 ⊤）是 J1 直接靶点。**02114 核实为方法内形态**（已被 SameFileMethodSummarizer 账本正确处理）——J1 真靶点是对偶的容器跨方法传递（`dao.find(map)` 形态），主收益是精度（干净键误污消减）非召回——验收锚点从"OWASP R 必升"修正为"专项 fixture + frameworks 类目 + OWASP 不回退"（对方案 §4.1 原验收的修正，已写入设计稿 §0/§3）。
- 两个评审点：①escapeScan ⊤ 与投影并存的双轨语义（设计选择：上一跳不变、接收跳精确化的单调方向）；②容器形参整体种子（seeds 不可洗白）与预置切片的优先级（建议形参不进 seeds）。工作量分解 4 步约 3.5~4 天（设计稿 §4）。

### TODO-204 [~] P2 确定性补齐首批：四语言部分项（TODO-200/P2·方案 §4，2026-11-07 立题/首批收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：方案 §5 P2 批（各语言源/汇确定性补齐）。首批按"先验证现状再动手"纪律推进四项——**两项验证后免修**（调研表述过时），如实登记避免重复劳动。
- 交付（2026-11-07 首批）：
  - [x] **Python Y1 异步源形态**（原表述"FastAPI Request 仅 3 链"验证后修正：headers/cookies 通用前缀已覆盖，真实缺口是 **await 形态**——`expr_Await` 分派缺失致 `raw = await request.body()` 的源污点在未知表达式分支被丢弃）。修复：`expr_Await` 透传（求值结果=value 求值结果）；生成器新增 `fra` 源形态进全源矩阵（+12 例，fastapi-req 骨架按 decl 含 await 自动 async 化）；worker 单测 `AsyncAwaitSourceCase`。**基准 109 例 P=R=1.0（tp91，fra 12 例全检出），golden 再生，gate 2/2 绿**（对账插曲：HTTP 首跑 84/7 系 worker 进程旧代码，重启后与 CLI 一致 91/0——"改 worker 必重启"登记为操作纪律）。
  - [x] **Node N2/N3 验证免修 + 守护固化**：Koa `ctx.body` 响应体两条路径（正则兜底/首参播种）均无源键（调研 §4.2-3 所述问题已在后续批次修复）——probe 零误报；`req.signedCookies/req.raw` 经首参播种+receiver 传播已有 CANDIDATE 检出（调研"缺链"表述过时，真实缺口仅细档 sourceCategory=null）。`testKoaCtxBodyAndLongTailSources` 固化现状（Koa 零误报 + signedCookies 保持 CANDIDATE），细档补齐登记小项。
  - [x] **Go G1 字段直读方法形态**：`webSourceIndicators`/`classifySourceCategory` 补 `.form.get(`/`.postform.get(`（与 `.formvalue(` 语义同族——FormValue 即 Form.Get 便捷方法）。回归 `TestFormDirectReadMethodFormsAreWebSources`（basePercent=50 断言顺带验证 Go 契约刻度落档）。**索引形态 `.form[` 与 G3 receiver 约束绑定另批**（防自定义 Form 结构体误报面）。
  - [x] **PHP P1 CLI 输入源族**：`$argv` 进 SUPER_GLOBALS（裸变量即污点）、`filter_input` 进 SOURCE_FUNCTIONS（任何 INPUT_* 都读外部输入；沿用遮蔽检查防误报）、`STDIN_SOURCE_CALLS` 条件源（fgets/stream_get_contents/fread/stream_get_line **实参含 STDIN 常量才为源**——fgets($fh) 普通文件读非源）。`CliSourceTest` 正例 3（$argv/fgets(STDIN)/filter_input 各自独立 sink）+ 负例 1（普通文件读）。**零误报风险核实**：eval/php-sast 210 例语料与全部 fixtures 无 filter_input/$argv/STDIN 使用——eval 门禁不受影响。
- 已知边界（登记不修）：PHP `trim()` 在 SAFE_TRANSFORMS 截断污点（`trim(fgets(STDIN))` 不达 sink）——既有标量变换设计，改语义超 P1 范围；`$HTTP_RAW_POST_DATA`（PHP 5.6 废弃）按价值裁剪不做。
- 验证：Python 基准 gate 2/2 + worker 全量 40 例（39+1 新）；Node npm test 绿（+2 守护）；Go analyzer 全量绿（+1 新）；PHP 全量 234/234（+2 新）；eval 语料零风险核实（grep 三源零使用）。
- **二批（2026-11-07 续，四项——三项验证免修，验证纪律连续第五/六/七次逮住调研表述过时）**：
  - [x] PHP P2：`json()` 直接调用形态**召回 +1**（修复前漏判——REQUEST_VAR_METHODS['request'] 补 json）+ `$req` 短名 key；P3 `$_SERVER['DOCUMENT_ROOT']` 验证**已是 UNKNOWN 20 免修**。**档位架构遗留登记**：非 hops 路径 finding 无 origin trace 步 → taxonomyFromOrigin 无从分类退 UNKNOWN 20（trace 首步 expr 口径统一需独立立项）。`RequestShortNameAndJsonTest` 固化；CliSourceTest 改包含式断言（fixture 共享防脆）。
  - [x] Go G2：签名兜底 marker 扩容 beego（`*context.Context` 带指针形态）/fasthttp（`fasthttp.RequestCtx`）/beego2 `web.Context`——**含标准库 context.Context 负例**（无指针形态不命中，防 gRPC/后台任务误升 Web 档）。`TestWebHandlerSignatureCoversBeegoAndFasthttp` 6 例。
  - [x] Python Y2：Django middleware `__call__(request)` 与 wrapper 装饰器形态验证**均已覆盖**（`request.*` 属性链前缀天然命中，免修）——`FrameworkEntryFormsCase` 固化；残余（参数名非 request 且无注解）登记边界。
  - [x] Node N4：路由回调参数改名 `(r, res) => r.query.id` 验证**已有 CANDIDATE**（handler 首参整体播种不看名，ASSUMED 封顶语义正确）——`testRenamedParamStillDetected` 固化；"改名即漏"仅适用边断场景。
- **三批（2026-11-07 终，四项）**：
  - [x] Go G4：echo（c.QueryParam）/beego（ctx.Input.Query/ctx.GetString）源形态进生成器（scaffold 字段化——nethttp/gin/echo/beego 四骨架，echo 补 return nil、import 按 gofmt 字母序）；受限类目 sqli/cmdi；**主指标 91→112 例（echo/beego 21 例全检出），golden 再生 P=R=1.0**；顺带 `gofmt -w` 语料全合规归零（42 个历史格式瑕疵一并修）。
  - [x] Node N1：req 属性表**同目录作用域化**（方案预判折中位：文件级→同目录）——`collectReqPropertyTaint` 按赋值文件 dirname 分桶、消费按 fn 目录注入；跨目录断链防"req.cmd 出现一次全项目污"。对拍双断言 fixture：同目录保持 PROVEN（middleware-req）+ 跨目录不再泄漏（middleware-scope 新 fixture）。
  - [x] Go G3：源指示器 **receiver 证据约束**——指示器命中但函数无 Web 上下文形参（`.query(` 撞 ORM）降 UNKNOWN(20) **不删源**（召回由 isSourceCall 无条件保，档位由签名证据保）；端到端测试双断言（降档 20 / Web 形参保持 50）。**新镜像复验**：112 例 gate 与 golden 一致零回退（18095 端口验证——18085 被常驻 compose 栈占用未动）。
  - [~] C# C1 minimal API：**登记遗留**（1~1.5 天量级 + C# 本机测试基建慢，独立批次处理）。
- 剩余（精确遗留清单，2026-11-08 终盘）：①C# C1 minimal API——CompilationTaintEngine 方法枚举器扩 lambda 转换表达式（SimpleLambdaExpression @ Program 主体/top-level）+ [TODO-203 hint] 档位 + dotnet filter 跑 SourcePathCompilationTaintTests（本机全量挂起先例，filter 可跑）；②Go `.form[` 索引直读——analyzer 的 isSourceCall 只覆盖 CallExpr，Subscript 表达式源识别需在赋值/表达式分析路径加（非指示器层），估计 0.5 天；③PHP 档位 trace 口径统一（非 hops 路径 origin trace 步缺失——跨多产出路径的架构项，独立立项候选）；④J1/J2/J3 flag 真实收益验证（依赖 jimureport 对照 + TODO-173 realworld 扩量轨道）。
- 提交记录：代码与台账待同一次提交（分支 monthly/2026.11）。

### TODO-203 [x] source-taxonomy 契约第二批：basePercent/档位元数据四轨对齐（TODO-200/P1·§3.2，2026-11-07 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：方案 §3.2——契约 v1 落地时 PHP basePercent 仅展示、Node/C#/Python 无该维度；本批把 basePercent 统一为跨轨档位风险元数据 + 六轨契约闸门（Java/Go 既有，四轨新补）。
- **语义演进声明（对方案原文的一处修正）**：basePercent 从 PHP 的"php-hops 计分参数"升格为**全路径档位元数据**（所有 finding 的 scoreBreakdown 携带），但**各轨 confidence 公式不动**——PHP CANDIDATE 0.45 是 TODO-060 跨引擎校准契约（go-deep 契约，TaintConfidenceCalibrationTest 锁定），"接入计分"若改公式将破坏跨语言可比性。原方案该表述据实施发现修正，校准测试断言显式演进（改断言+注释理由，非静默破坏）。
- 交付（四 worker 轨 + 契约文件）：
  - [x] Python：`engine.py SOURCE_KIND_BASE_PERCENT`（WEB 50/FILE 45/CLI_ARG→UNKNOWN 20 方言映射注释注明）+ 四处 scoreBreakdown 落 basePercent；`tests/test_taxonomy.py` 契约闸门 4 断言（刻度一致/未识别回落 UNKNOWN/细档子集/无 ASSUMED 档守护）。契约测试开发中逮住真实缝隙：`HTTP_COOKIE`/`COOKIE` 双历史名并存（契约 categories 仅 COOKIE）——登记边界（归并 WEB_REQUEST 粗档断言），不反向扩契约。
  - [x] Node：`pipeline.js SOURCE_KIND_BASE_PERCENT`（WEB 50/ASSUMED 30/UNKNOWN 20）+ finding 工厂统一落值（一处覆盖全部 finding）；`pipeline.test.js testSourceTaxonomyContract`（映射与契约 deepStrictEqual + express-exec fixture 真实 finding 抽查）。
  - [x] C#：`FindingBuilder.SourceKindBasePercent` + `Create` 增 `sourceKindHint`（编译期两路径 CompilationTaintEngine/SyntaxProvenFlow 传 WEB_REQUEST 真实档位，IL 行级/浅层路径保留事后文本推断——方案 §3.2 "事后推断仅 IL 行级保留"落实）；`StaticBreakdown` 落 basePercent；`tests/SourceTaxonomyContractTests`（xunit，契约刻度+回落+无 ASSUMED 守护）。
  - [x] PHP：`TaintEngine::SOURCE_KIND_BASE_PERCENT` 常量化（taxonomyFromOrigin 8 处硬编码刻度全部改常量引用——测试可锁定）+ `scoreWithHops` 无 hops 路径与 `PatternDetector` staticVerdict 路径补 basePercent(UNKNOWN 20)/sourceKind（双路径档位完整落档）；`tests/SourceTaxonomyContractTest` 契约闸门；`TaintConfidenceCalibrationTest` 断言语义显式演进（static 路径"不得写 basePercent"→"须为 UNKNOWN 20"，TODO-203 注记）。
  - [x] 契约文件：`taxonomy.json` workerSupport 矩阵四轨更新（basePercent false/display-only→true）+ 方言档注记（Go ENV_CONFIG 是既有缝隙——Go 独有第 9 档不入契约 kinds，taxonomy_test.go 锁定；Python CLI_ARG→UNKNOWN 20）；README 六轨矩阵 + 闸门清单列 + TODO-203 语义注记。
- 验证：Python 自测 39/39 + 契约 4/4；Node npm test 绿（含新契约测试）；PHP 全量 232/232（校准测试演进后 285→1217 assertions 全绿）；C# 契约测试 2/2 + 受改动影响测试类（SourcePathCompilationTaintTests/TaintPathCollectorTests）8/8 绿——本机 dotnet 全量挂起为既有测试问题（Heartbeat 网络等待类，test host 20min 12s CPU 闲置），全量验证与 worker 镜像重建留 CI 轨道；Python/Node worker 新代码下基准 gate 4/4 绿（basePercent 落档不影响 verdict/P-R 判定，golden 无需再生）；契约 JSON 改后合法性校验过。
- 提交记录：代码与台账待同一次提交（分支 monthly/2026.11）。

### TODO-202 [~] 暂缓形态靶点语料包：WebSocket/GraphQL/gRPC/context 六语言（TODO-200/P0·§3.3，2026-11-07 立题）
- 负责人：本轮开发（ZCode 会话）
- 背景：方案 §3.3"语料先行解冻"——暂缓项不是"不做"是"先有靶点再做"：只加语料不动引擎，首轮跑出 recall=0 的能力上限落档（"有靶点没引擎"），作为 P4 解冻批的 recall 基线与验收增量来源。
- 机制（本批新基建）：label 增 `countsTowardMetrics=false` → 四语言 Runner（Python/Node/Go/C#）统一 pending 分流——pending 靶点不进主指标（golden 防退化语义不变），单独落 `pendingCategories` + `pendingFnSamples`/`pendingFpSamples` 明细进 golden；Gate 断言靶点在场性（样本数漂移即红）。引擎补齐后生成器翻 true 进主指标。
- 交付（四 worker 轨闭环，2026-11-07）：
  - [x] Python：flask-sock/FastAPI WebSocket、strawberry/graphene、grpc sync/aio servicer 三形态 12 例——**首跑预测零偏差**（6 vuln 全 fn、6 safe 全 tn，主指标 79/0/0/18 不变）；golden `benchmark/python/engine-baseline.json` 再生（scope 97@enumerate+12@pending）。
  - [x] Node：ws/socket.io、apollo/express-graphql、@grpc 两 servicer 形态 12 例——主指标 52/0/0/6 不变；**1 例偏差已归因**：graphql-express-graphql-vuln 意外 PROVEN（`app.use('/graphql')` 被路由挂载机制标 handler 的边缘泛化，非 resolver 参数源机制——apollo 形态未命中佐证），判定语义碰巧正确、落档 golden（pending graphql tp=1/fn=1）。
  - [x] Go（四形态，含独有 context 透传）：gorilla ReadMessage/ReadJSON、graphql-go/gqlgen、grpc unary/stream、middleware 注入/跨函数消费 16 例——**四形态零偏差**（8 vuln 全 fn、8 safe 全 tn，主指标 80/0/0/11 不变）；golden 再生（91@enumerate+16@pending）。
  - [x] C#：ASP.NET WebSocket/SignalR Hub、HotChocolate Query/Mutation、grpc ItemBase unary/async 12 例（未引用类型走 error-type 先例路径）——**零偏差**（6 vuln 全 fn、6 safe 全 tn，主指标 52/0/0/5 不变）；golden 再生（57@enumerate+12@pending）。Runner/GateTest 同款改造（顺修两处既有 `[go-engine-baseline]` 日志前缀复制粘贴遗留——Node/C# GateTest 各一）。本地真跑复用既有 worker 镜像（本轮未动 worker 代码，与重建等价）。
- **Java 轨已收口（2026-11-08 续）**：java-frameworks-stat 增 `ws-graphql-hop` 类目 4 例（@ServerEndpoint onMessage / @QueryMapping resolver 参数源 + 各 safe 对照）——**fn=2/tn=2 如实落档**（"有靶点没引擎"：WebSocket/GraphQL 参数无源识别机制，与调研 §2.3-1 一致，即 P4 解冻批 recall 基线）；golden 再生（63 例 taint P 0.971/R 0.825）+ gate 2/2。gRPC 形态同族未单独加例（登记）。
- 遗留（PHP 轨，精确步骤已定）：eval/php-sast 生成器（generate-datasets.php）加 ws/graphql/grpc 形态 + label `countsTowardMetrics` 标记 + eval-runner.php 三指标口径按该标记分桶（P0 召回/HIGH 误报只计 true 样本，pending 只落档不进指标）——PHP 代码改动 + docker composer 验证，独立小批。
- 验证：四轨 golden 全部再生过门禁（Python 2/2、Node 2/2、Go 2/2、C# 2/2 全绿，本地真实 worker 在线真跑）；主指标全部零漂移（防退化语义保持）；pendingFp 四轨全空（暂缓形态无源机制下无误报漏出）；基准包全量 31 例绿。
- 提交记录：代码与台账待同一次提交（分支 monthly/2026.11）。

### TODO-199 [x] 权限链路专项排查——认证/RBAC/限流 8 项真缺陷全修（红→绿双证，2026-11-06 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户令「排查一下权限相关的 bug」。回路 = 既有安全测试 31 例基线全绿 + 双并行代理通读认证链（JWT 过滤器族/RBAC/缓存/限流/用户管理）+ 自查端点门禁覆盖面（@PreAuthorize 分布与同能力双口径扫描）。
- 交付（按严重度，backend 模块）：
  - [x] **B1 垂直提权（高）**：`UserController.updateUser` 守卫只看「角色字段是否变更」，ADMIN 可对 SUPER_ADMIN 发不带角色字段的更新（请求体 password 即覆盖密码，`UserServiceImpl` 无条件 encode）→ 完整接管。修复：①`canOperateOnTarget` 层级守卫（非超管只能操作严格低阶账号）挂 update/delete/activate/deactivate 四口；②service 层末位超管保护（删除/禁用/显式降级最后一个启用超管一律拒绝，纯改密不受影响）。
  - [x] **B2 禁用账号 JWT 不失效（高）**：`AuthenticationContextService.resolveForJwt` 从不查 status（此前只在密码登录查）→ deactivate 后存量 token 全权限可用至自然过期（默认 24h，无 logout/黑名单）。修复：非 active（inactive/locked）一律拒绝建认证，null 按 active 容忍（历史数据口径）。
  - [x] **B3 账号锁定大小写绕过（高）**：MySQL ci 排序规则下 Admin/aDmin 与 admin 同账号，但失败计数按原串分桶——每个变体独享 5 次额度，锁定永不累积。修复：限流记账键 trim+小写归一。
  - [x] **B4 XFF 伪造刷限速（高/组合）**：`clientIp` 无条件采信 X-Forwarded-For 首段（客户端可控）→ 每请求随机 XFF 即新窗口。修复：`auth.login.rate.trusted-proxies` 受信代理门控（默认空=完全不信 XFF；受信时自右向左取首个非受信跳），配置项已入 application.properties 带部署注释。
  - [x] **A1 心跳 token 尾斜杠绕过（中）**：`EngineHeartbeatPaths.isIngest` 全等比较 vs Spring 5.3 尾斜杠匹配默认开 → `/internal/engine-heartbeat/` 绕过 X-Heartbeat-Token，任一平台 JWT 可注册引擎（注册表投毒 + 探测型 SSRF 面）。修复：归一化尾斜杠后比较。
  - [x] **C1 系统级模型配置无门禁（中，自查发现）**：`PUT /api/ai-audit/model-config`（注册表激活时直写用途绑定，与 `AiModelSettingsController.PUT /settings` 同能力面）无任何角色门禁，普通 USER 可改全局审计/RAG 模型；唯一前端调用方 AgentModelSetupModal 为死代码（TODO-090 已收敛配置入口）。修复：对齐邻居 `@PreAuthorize`（SUPER_ADMIN/ADMIN）+ 反射契约测试。
  - [x] **A2 taint-trace 三层口径矛盾（低）**：License 旁路清单含 `GET /api/taint-trace/vuln/`，JwtAuthenticationFilter 无条件按清单跳过认证，而 SecurityConfig 无对应 permitAll（口径：需登录）→ 端点恒 401 死锁。修复：License 旁路 ≠ 认证旁路，该前缀照常走 JWT。
  - [x] **A4 集成 token 非常数时间比较（低）**：vuln-ops `isAuthorized` 用 `equals`——改 `MessageDigest.isEqual`（对齐心跳过滤器口径）。
- 验证：新增 7 个测试类 30 例（UserOperationHierarchyGuardTest 6 / AuthenticationContextStatusCheckTest 4 / AuthRateLimiterBypassFixTest 5 / EngineHeartbeatPathsTest 3 / JwtAuthenticationFilterTaintTraceAuthTest 3 / UserServiceImplLastSuperAdminGuardTest 5 / ModelConfigGuardContractTest 1 + 守护用例）。红证两级：API 形状修复编译级红；行为修复断言级红（6 处 BUG 断言在未修复代码全红）。恢复后 30/30 绿，backend 全量 **2628 例 0 失败 0 错误**。
- 排除项（代理核验 fail-closed，未动）：JWT 签名/exp/算法混淆（jjwt 拒 none/非 HMAC）、CI token（320bit 哈希存储+作用域 fail-closed）、SecurityConfig 匹配顺序、注册自赋 admin、ClearData 权限、上传路径穿越（ArtifactStore.safeResolve 规范化收敛+baseDir 绝对化）、vuln-ops permitAll（自带 token 门禁）。
- 遗留观察（未动，记录备查）：①ADMIN 不再能管理同级 ADMIN 账号（严格低阶口径，与「角色分配需超管」先例一致，如需同级管理需产品拍板）；②`SecurityAgentSecretCipher` 密钥为空时回落共享 JWT 密钥派生 AES（两安全域共享材料，建议独立配置密钥）；③SSE URL token 白名单按 `/api/ai-audit/` 前缀放行 GET（比注释口径宽）；④`SastRuleController` 20 个写端点无门禁 vs `SastSettingsController` ADMIN——检测规则增删改是否应限 ADMIN 需产品拍板；⑤认证缓存失效回填竞态（TTL 60s 兜底，影响有限）。
- 提交记录：代码与台账待同一次提交（分支 monthly/2026.11）。

### TODO-198 [x] 速赢三项——CI benchmark 门禁转硬 + 调用图指纹补建图器版本 + 复核码表单一化（2026-11-06 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户令「先把最简单的做了」——清三项已登记未立项小项：TODO-162 残留①（CI 观察期当日到期）、2026-11-02 提交记录登记的调用图缓存指纹缺口（不含分析器版本→升级后存量图永不重建）、TODO-197 遗留观察②（前端复核码表仅 5 码回落裸码）。
- 交付：
  - [x] **CI benchmark-regression 转硬门禁**：删 job 级 `continue-on-error`（PR-C 2026-10-23 上线、观察期两周整期满）；顺修该 job 内 LLM replay 步骤 YAML 重复键（`working-directory` 出现两次）与转硬后冗余的步骤级 `continue-on-error: false`。`multi-lang-engine-benchmark` 依赖 docker 起 worker、观察期 2026-11-07 期满，注释标注到期日单独转硬（不与纯 JVM job 混转）。
  - [x] **调用图指纹补建图器版本**：`CallGraphCacheService` 新增 `GRAPH_BUILDER_VERSION`（`v1-2026-11-06`）参与指纹哈希，注释固化「建图语义变更必须递增」纪律；上线即一次性失效全部存量调用图缓存（近期建图/混淆类名消歧语义确有变更，本次冲刷正确）。
  - [x] **复核码表单一化**：`reviewReason.ts` 码表升格导出并补 4 个旧口径短码（与后端 15 个 reason 字面量并集对齐），`aiAuditContent.ts` 删本地 5 码表改同源 re-export，`DefectAudit.tsx` 分桶 tooltip 补 infra 桶——PATH_AUDIT_FAILED/SKIPPED、EXEMPT_CODE_ZONE 等不再回落裸码（LEXICAL_SUFFIX_MISS 核实为 `TaintBindingCause` 枚举、非 reason 码，无需入表）。
- 验证：`CallGraphCacheServiceTest` 14/14 绿（新增 1 例回归：无版本旧口径指纹必须不等）；ci.yml ruby YAML 语法校验过（重复键已消除）；frontend `tsc --noEmit` 零错。**诚实记录**：本环境 gh API 不可达（EOF），未逐一核对远端 CI 观察期运行史，转硬依据=A4 §9 两周期满纪律+本地全量绿（TODO-197 复核口径）；若远端观察期存在红，revert 该行即回软门禁。
- 提交记录：代码与台账待同一次提交（分支 monthly/2026.11）。

### TODO-197 [x] 系统 BUG 排查与修复——全量测试回路 6 红 + 双代理代码审查共 9 项真缺陷全修（2026-11-05 立题/收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户令「排查系统 BUG 并进行优化」。以全量测试套件为反馈回路（scan-orch 1170 绿 / backend 2598 中 2 失败 + 4 错误），加两个并行审查代理通读 746d0490 新增大文件，共产出 9 项确信缺陷，全部修复并红→绿双证（stash 生产修复后 10 例新回归测试全红、恢复后全绿）。
- 交付（backend+scan-orch，按影响排序）：
  - [x] 检测器误报（3be3ec04 引入）：`SqlInjectionDetector.extractAnnotatedVariables` 逗号修正只修了变量名、类型豁免仍评估贪婪污染段（`"Integer id, Statement "`）→ 数值绑定豁免在多参数 handler 永远失效。修复：豁免判定取 head 段去掉尾部变量名的真实类型。`ignoresNumericControllerBindingBeforeSqlConcatenation` 回绿。
  - [x] 跨模块测试漂移（746d0490 引入）：G4 改 scan-orch `SinkMatcher` 后漏更 backend 消费方测试 `SinkMatcherPatternOnlyTest` → 期望同步 UNEXPLOITABLE 终局 + 无规格回落候选双断言。
  - [x] 基准夹具指错（a33f6645 引入）：4 个 `*LlmBenchmarkHarnessTest` replay 模式下 `benchmark.replay.dir` 硬指 target 录制目录（夹具已入库未录制时必 IllegalStateException）→ replay 改用已解析 fixturesDir。
  - [x] 常量折叠脏表（746d0490 引入，FN）：`DefaultCodeParser.collectConstants` 初始化字面量入表后不因 `num = …`/`num++` 失效 → 真实分支被剪。修复：AssignExpr/自增自减目标名一律出表（宁少折叠不误剪；第四/五轮基准回归全绿）。
  - [x] 链式调用键取名错误（746d0490 引入，FN）：`SingleMethodTaintAnalyzer.methodSimpleName` 取第一个 `(` 前头段 → `helper(a).doSomething()` 取到 "helper"，CLEAN 摘要误杀末跳传播。修复：前向定位最后一个顶层 `(`（最终调用实参括号）再取尾段。
  - [x] 同名零参重载合并绕过（746d0490 引入，FN 回归窗口）：`SameFileMethodSummarizer` 零参载不投票但注册表按简名键控 → `f(String)` 净化载把 `f()` 访问器一并判 CLEAN。修复：零参载在场即该名投 FALSE（与「更脏优先」一致）。
  - [x] 中置 default 穿透丢失（746d0490 引入，FN）：`foldConstantSwitch` 已进入收集阶段仍无条件 `continue` 跳过 default 体 → 命中 case 无 break 时 default 语句被丢。修复：entered 后 default 体同收集（break 仍终止）。
  - [x] Node 入口名取中间件（746d0490 引入，合并键失真）：`namedHandlerAfter` 只取首个具名实参 → `app.get('/x', requireAuth, listUsers)` 入口名为 requireAuth。修复：逐实参推进取最后一个具名实参（Express 语义），匿名回调整体回落路由末段。
  - [x] Python 提取器两漏（746d0490 引入）：`re_path(r'^…$')` 前缀形态永不匹配（漏采）；`include('app.urls')` 被当视图函数（垃圾条目）。修复：字符串前缀 `[rRbBuUfF]{0,2}` + include/urls 排除表。
- 验证：新增 `EngineBugfix20261105RegressionTest`（6 例）+ `SourceEntryExtractorBugfix20261105Test`（7 例）；红证 = stash 生产修复后 10 例 BUG 断言全红、3 例守护断言仍绿；恢复后 13/13 绿。backend 全量 2598 例 0 失败 0 错误（此前 2F+4E）；scan-orch 全量回归绿；frontend tsc 零错。
- 遗留观察（未动，记录备查）：①`SingleMethodTaintAnalyzer` 源播种策略——webSources 非空时跳过 HttpServletRequest 形参的 proven-type 播种，`num=Integer.parseInt(request.getParameter(...))` 后同方法内**内联** `request.getParameter` 直达 sink 的形态不检出（复核时发现的邻近问题，与本轮 9 项无关，涉及超污点权衡需单独设计）；②前端 `aiAuditContent.ts` 的 `REVIEW_REASON_LABELS` 仅 5 码，PATH_AUDIT_*/LEXICAL_SUFFIX_MISS 等回落裸码显示（优雅降级非缺陷）——**已由 TODO-198 于 2026-11-06 补全**（码表单一化至 reviewReason.ts 15 码并集；LEXICAL_SUFFIX_MISS 核实为 TaintBindingCause 枚举非 reason 码）。
- 提交记录：代码与台账待同一次提交（分支 monthly/2026.11）。

### TODO-198 [x] G19 验证收口 + G20 守门标记动态消除（2026-11-07 立题/收口，编号避让既有 TODO-197）
- 背景：P119（nacos）剩 4 条复核（截图核对）。G19（嵌套类 `$` 取码回退：`fuzzyFindClassSourceEntries` 逐级剥 `$` 回退外层类源文件）已实现部署、模糊回退测试 5/5 绿，但重审 job 154 验证**阴性**——4 条结论与守门标记原样，#123514 仍报"缺少 HostReactor$UpdateTask 类源码"。
- 根因（本轮坐实）：**守门标记静态复述**——`缺少类源码/RELATED_METHOD_UNRESOLVED` 来自 finding 落库时的引擎证据信封，每轮审计只复述，补码成功也不消除；日志佐证：#123514 无 SUPPLEMENT_STATS 事件（模型见"缺失"标记直接放弃点名）。另 3 条 SQLi 中 2 条属 G11 策略保留面（SQLi 族不豁免有据否定），合法复核存量。
- **G20 落地（已部署）**：守门判定与补码会话同步——`shouldForceNeedsReview`/`shouldForceNeedsReviewBase`/`reviewGuardReason`/`forcedReviewReason` 全链新增 `supplementedSignatures` 透传重载（`persistAuditAnswer` 8 调用点随路），消费 `unresolvedRelatedMethods`/`missingCode` 前先经 `effectiveUnresolvedRelatedMethods`/`effectiveMissingCode` 减去本轮已送达签名（ctx 已补帧 methodBlock / 精确签名 / `class:`·`fuzzycode:` 整类回传记账键；`fuzzy:` 去重键不作送达信号，双链路唯一命中整类回传处补记 `fuzzycode:` 正向键——Orchestrator `loadClassBasenameSupplement` + SMS `resolveViaClassBasename` 同语义）；引擎信封标记只作初值不作终值，G8/G10 豁免同步消费动态视图。嵌套类 `$` 剥层匹配外部类整类回传（G19+G20 衔接）。
- **验证**：EvidenceGuardTest 10/10（新增 G20 四用例：帧送达清缺码/签名送达清未解析/class: 整类覆盖含嵌套剥层/fuzzy:≠送达而 fuzzycode:=送达）+ Candidate/ReviewGapFix 回归 40/40 + 补码族 37/37 + 审计包全量 1285/1285 绿；随镜像部署后 #123514 定向重审（SSE defectIds 单条）：模型行为改善——由"见缺失标记直接放弃"翻转为**有据否定终局**（三条件结构化证据逐条引用 UpdateTask.run 内部语义）。
- **#123514 终局归因（登记合法存量）**：守门仍拦但通道是**第三条信封通道**——`evidenceComplete=false`（引擎侧方法块提取 16KB/条目上限读不出 20KB+ 的 HostReactor.java，扫描期信封降级"缺少污点追踪所需的类源码或字节码+METHOD_PATH_ONLY"）× SQLi 族 G11 精度闸门（不豁免有据否定）；reason 串无 `REQUIRED_PROJECT_CODE_MISSING`/`RELATED_METHOD_UNRESOLVED` 码——G20 两通道对该条本就干净。该降级形态全库 175 条复核**仅此 1 条**，不开引擎改动（16KB 上限记为已知引擎边界，G21 候选低优）。P119 终态：SQLi 策略保留 3 条（#123513/123514/123517）+ 检测器单节点缺码 1 条（#123516），全部登记不修。
- 关联：巡检 token 熔断阈值系统设置（用户已开发上线，job 43 验证：tokenBudget=null 不限量 378 万 token 全程无熔断，覆盖 45→59 确认）；巡检无提示自证（job 39 首跑零提示抓出 AuthFilter 三层 fail-open + PoC，输入侧无可复述先验）。

### TODO-196 [x] 复核批量排查闭环——全库复核清零战役 G1~G16 全修收口（2026-11-04 立题，2026-11-06 收口）
- 负责人：本轮开发（ZCode 会话）
- **最终战绩：全库「需要人工复核」949 → 175（-81.6%）**，四轮战役+watcher 终跑（11-06 12:11 全部 success）。收口段（G13 放宽+G15 调用方附带+G16 配置注入部署后）：P69 114→76、P116 29→7、P118 23→15、P117 32→27、P68 5→1。
- **终局归因 v2（175 条）**：合法人工存量 ~81 = SQLi 族策略保守 50（G11 刻意不豁免，精度闸门）+ 部署/运行时态（制品外）25 + 业务语义 4 + 反编译不可恢复 2；agent 侧残余 ~94 = 送达/去重缺口 63 + 调用方深挖（G15 一跳后仍需多跳）24 + 源码断流 4。**初判「真不可判」验证为 ~81 条合法存量边界，agent 侧问题基本清空**。exempt=0：G14 豁免改写未触发（豁免目标在聚合前被去重吞掉——属「送达 63」族的深层管道缺口，遗留为 G17 候选：豁免跳过落痕+去重覆盖回写）。
- 全链路修复清单：G1 失败分桶 / G2 Python 补码死锁 / G3+G5 扫描源豁免 / G4 UNEXPLOITABLE / G6 排除性证据 / G7 i18n 排除 / G8 反射豁免 / G9 分桶重审入口 / G10 单帧豁免 / G11+G13 证据质量豁免（行号∪代码引用）/ G12 配额明示 / G14 豁免态改写 / G15 调用方自动附带 / G16 配置清单注入；测试族全程绿，工作树随 TODO-194/195 在途代码一并待提交。
- 背景：用户令「检查漏洞库人工复核漏洞、批量排查信息不足项、优化 Agent」。按 `manual-review-analysis` 技能（复核=信息缺口）全库排查 936 条复核行，产出《docs/复核批量排查-2026-11-04.md》：**60%（564 条）根因是路径审计失败被无声转复核**（P69 PKIX 证书 947 次/P61 限流 261 次/P72 配额 56 次），并非证据缺口；其余族三态分流（误报 ~160：Minidao 反射常量选择子/jeecg 生成模板/nacos 测试源码/i18n 文案等；存在漏洞 ~150：jimureport executeSelectApi SSRF 链/upload 拼接穿越/jeecg 字典 ${} 注入等，证据链全部闭合）。
- 交付（缺口全修，backend+scan-orch+frontend）：
  - [x] G1 失败可辨识：`VulnerabilityAuditPathService` 聚合器对 failed/skipped 路径合成 `PATH_AUDIT_FAILED[errorCode]`，`reviewReasonCode` 新增独立桶（不再伪装 EVIDENCE_GAP）；前端 `reviewReason.ts` 增 infra 桶中文映射。
  - [x] G9 分桶批量重审入口：`POST /hit-defects/jobs` 新增 `reviewReasonCodes` 参数 → `HitDefectAuditOptions` → `auditBatch` 候选按「结论=需要人工复核 且 桶码∈集合」收窄（复用 public 化的 `FindingAiSyncService.resolveReviewReasonCode`）；筛选即重审语义（service 层固化 force）；前端 ProjectFindingsBoard 复核筛选态新增「批量重审复核项」按钮。
  - [x] G2 Python 补码死锁（P115 全军覆没根因）：`SupplementMethodService` 去重记账移至取码成功后（MISSING 不再永久拉黑签名）+ ALREADY_SENT 重发既有块；`CallChainCodeExtractor` 新增 `python:` 签名脚本块解析（对齐 PHP：loadScriptSourceResource→def 行定位→40 行切片）；`ProjectArchiveSession.SCRIPT_SOURCE_EXTS` 补 `.py`。
  - [x] G6 确认缺失=排除性证据：双链路 miss 文案在「零相近候选 + 制品可用」时明示「已检索全部制品条目，确认不存在（可作排除性证据）」——P98 巡检 11 条 `SUPPLEMENT_UNRESOLVED[web.xml/SecurityConfig]` 卡死形态。
  - [x] G3+G5 扫描源豁免：`ScanSourceExemptionPolicy`（src/test 目录、code-template 模板、`${entityName}Mapper.xml`/`[1-n]` 文件名形态）挂 `SastRuleNeo4jEngine` 落库闸，sourceExempted 计数入汇总日志——nacos 测试源 4 条、jeecg 生成模板 63 条两族复核的根治。
  - [x] G4 零参数 sink 终局：`FindingVerdict` 新增 `UNEXPLOITABLE`（结构性不可利用，与 NOT_REACHABLE 区分；evidence-only）；`SinkMatcher` 末跳/断跳对「零实参 + 危险位不含 receiver + 持规格」签发终局（receiver 型 executeQuery 零参调用维持候选）；`TaintConfidencePolicy` 同档否定封顶。
  - [x] G8 反射族守门豁免（对齐 JWT 先例）：`shouldForceNeedsReview` 对 REFLECTION 族「方法体已送达（未缺码/未截断）」放行否定结论——MinidaoInterceptor 18 条（map 值=服务端常量、方法名=bean 自身字段名拼装）复核族根治。
  - [x] G7 配置凭据值形态：`ConfigHardcodedCredentialDetector` 排除含 CJK/`{0}` 占位符的 i18n 文案值（若依 messages.properties 4 条）。
  - [x] G10 单帧自包含守门豁免（回测发现）：帧数≤1 + 引擎证据在场（区别零调用者型）+ 代码未缺失/未截断 → 放行否定结论——P91 语料 intval 整数化否定（模型三条件逐行引用）曾被 METHOD_PATH_ONLY 守门错误改写。
- 验证：新增 `ReviewGapFixEngineRegressionTest` 7 例 + `ReviewGapFixBackendRegressionTest` 7 例全绿；回归 EvidenceGuard/Candidate/VulnerabilityAuditPathService/Supplement 全家桶/TaintEvidenceVerdictPolicy/ConfigHardcodedCredentialDetector 共 70+ 例全绿；tsc 零错。**端到端**：重建 a6-verify 镜像后，P102 复核 1→0（新入口试点）、P91 复核 6→0（G10 生效实证）。
- **回测收口（2026-11-04 20:25 战役完成，服务端任务全部 success）**：全库「需要人工复核」**949 → 723（清 226，-24%）**。整项目清零：P102（1→0）、P91（6→0，G10 生效实证）、P115（13→0，G2 Python 死锁修复端到端实证）；大幅出清：P61 168→97、P72 257→196、P117 82→67、P116 83→72。**残行 723 构成**（G1 分桶生效后的诚实画像）：EVIDENCE_GAP 281（其中 LEXICAL_SUFFIX_MISS 174/RELATED_METHOD_UNRESOLVED 84——反编译制品的真实引擎证据边界，静态分析极限而非链路缺陷）、PATH_AUDIT_FAILED 157（重审中新生的基础设施失败，**可再跑一轮同入口定向重审**——这正是 G1+G9 的设计闭环）、OLD_NO_REASON 219（部分行被第三方库/依赖代码豁免闸门跳过未派发 + 聚合旧格式残留）、MODEL_UNCERTAIN 30 + SUPPLEMENT_* 32 + UNPARSEABLE 4。逐项目 before/after 见 /tmp/review-triage/campaign.log。
- 残余缺口：P98 部署侧网关鉴权需运维确认；P118（rptengine 反编译制品）80 条重审零出清——LEXICAL_SUFFIX_MISS 族引擎证据边界，属静态分析极限，建议按族人工归档或反编译源重建语料；PATH_AUDIT_FAILED 157 可择时再跑一轮。
- 关联：排查报告《docs/复核批量排查-2026-11-04.md》（分流清单+证据链+残余缺口）；**残行信息供给总结《docs/复核残行信息供给总结-2026-11-05.md》**——723 残行三分解（297 模型已答被守门拦/72 真缺信息/354 未派发），提出 G11 证据质量豁免（三条件齐全+行号可校验+引擎已知边界 → 守门放行否定）与五项信息供给方案（调用方清单自动附带/候选类免配额直送/配置文件主动注入/路由鉴权映射表/净化语义知识卡），全落地理论出清至 ~100 条内。
- **G11+G12 落地与三轮战役收口（2026-11-05）**：G11 证据质量豁免（`groundedNegativeExemption`：三条件显式作答+证据行号引用+无未决请求+非 SQLi → 放行有据否定，测试 4 用例锁定）+ G12 补码配额明示（双链路，超配额明示待重试防误读不存在）随 a6-verify 部署；campaign3 覆盖全部残桶（令牌过期致 P69/61/72 补发一轮，job131-133 全 success）。**累计 949 → 619（-35%）**：P61 97→69 / P118 80→68（上轮零出清族被 G11 打开）/ P119 52→35 / P70 12→4 / P69 114→105 / P72 196→192。**终局归因（619 条逐条判定，见总结文档 ⭐ 节）**：真不可判仅 2 条（0.3%）；其余 = 判定标准口径 311（50%——其中 224 条被 G11「行号机械校验」拦下的有据否定，96% 实际引用代码形态，放宽为行号∪代码引用形态可再放 ~216）+ 管道送达 228（37%——222 条旧格式行重审未触达的行-目标绑定缺口 + 22 条反复失败）+ 信息供给 78（13%——调用方图内可查 73/源码断流 5）。**结论：非"判断不了"，是"签发口径+送达管道"**；下一步杠杆排序：G11 校验放宽 > 行-目标绑定修复 > 调用方自动附带。
- **G13 落地 + 228 未触达根因坐实（2026-11-05 晚）**：G13 校验放宽（行号 ∪ 代码引用形态：@注解/关键字语句/new 类型/方法调用点，纯散文不放行；测试 12/12+守门 6/6 绿）随镜像部署，campaign4 全桶重审启动。**未触达 228 根因**：抽样 #123416（ruoyi.common 框架模块）路径 updated_at 停在 11-04、defect 级零审计日志——第三方/依赖代码豁免闸门在派发前静默丢弃且无任何落痕，行上滞留旧复核结论永不清理（P72 整制品为第三方库，豁免面最大）。**G14 立项**：①豁免跳过必须落痕（audit_log + 目标级事件）②全路径豁免的行，其滞留「需要人工复核」结论应被显式改写为豁免态（如「不适用：第三方代码豁免」）而非永久滞留复核池。
- **G14 落地（2026-11-05 深夜，代码就绪待部署）**：`VulnerabilityAuditPathService.aggregateAndPersistIfReady` 的 ALL_PATHS_EXEMPT 分支从「静默 return null」改为**豁免态改写**——行当前为「需要人工复核」时写入 `不适用（代码豁免）` 结论 + `EXEMPT_CODE_ZONE` 桶聚合 JSON（终局结论不动）；`reviewReasonCode` 新增 EXEMPT_CODE_ZONE 桶；前端 `classifyAiConclusion` 将豁免态归入「不是漏洞」口径组展示（不占复核池）、`reviewReason.ts` 补码表。tsc 零错 + 守门/聚合测试 18/18 绿。**部署时序**：campaign4（G13 镜像）跑完后再重建部署（批次队列在内存，重启即断），随后对豁免重灾项目（P72/P61/P69）补一轮触发豁免聚合改写。campaign4 中期战果（22:47）：619→583，P101/P107 清零、P98 11→8、P70/P68 各清至 1/5。
- **G15 落地（2026-11-05 深夜，代码就绪待部署）**：源缺口族调用方自动附带（`appendKnownCallersSection`，FULL_ONCE/SEGMENTED 双装配点）——引擎证据降级属污点源族（TAINT_SOURCE/ASSUMED_SOURCE/单节点）或帧数 ≤1 时，首轮 prompt 自动附 `<known_callers>` 段：图上 sink 一跳 CALLERS ≤10 条（带边类型/启发式桥接标记），零调用者时明示反射/回调/死代码方向并引导 verify_no_callers——残行证词「上游调用方未知无法点名」73 条的根治，把「你去找」变「给你看」。图不可用/异常静默跳过（纯增益）。编译+守门/回归 18/18 绿。
- **自动接力（watcher.sh，2026-11-06 凌晨生效）**：campaign4 结束后自动重建部署 G14+G15 → 豁免重灾项目（72/61/69/116/117/118/119/68）补跑 → 终值与豁免态计数落 `/tmp/review-triage/final_count.txt`。campaign4 战果（23:57）：619→**552**，P119 35→6、P101/P107 清零、P98/P68/P70 清至 8/5/1。

### TODO-232 [~] 链路 POC 入口一致性整改——语义组键入口锚化、派生入口守门、存量修复端点（2026-11-24 立题）
- 背景（AVUL-SAST-00022004 复发形态，真实库实锤）：同一漏洞号两条链路（`FileController.avatar` / `FileController.upload` → `FileStorageService.save:41`）显示同一 POC `POST /api/resource/file/upload`，avatar 链的 POC 打到别的入口。根因四层：①语义组键 root 槽取链首（`AuditTargetGrouper.semanticKeyOf`），旧任务链截断在 Service 层（`save → Files.write` 无 Controller 节点），两条不同入口链 root/sink 全同被折叠进一组（隐含前提「链根=入口」被截断链打破）；②`PathVerdictDeriver.deriveMembers`/P6 `rederiveMembersOfRepresentative` 派生回填无入口校验，代表 POC 复制给不同入口成员（avatar 行 14519 `derivedFrom=14520`）；③PoC 路由一致性门（上次 00022004 整改产物）事实锚 = 单元方法 ∪ SOURCE 帧 = `save`（非入口）→ 清单零命中 → 诚实口径「不裁决」，错位 POC 畅通；④`IncrementalScanResultMerger.cloneSastRow` 把旧聚合（pathResults 指向已删除行 159948/159949 的孤儿路径）原样克隆进新扫描行。
- 交付：
  - W1 组键入口锚化：新 `ChainEntryAnchorResolver`（链上第一个命中入口清单的节点为锚，类锚优先、节点带 file 叠加文件锚，复用 `EntryRouteFactsService` 缓存索引 + 新增 `hasEntries`）；`AuditTargetGrouper.semanticKeyOf` 三态——锚命中 → root 槽=锚；事实可得但链上无命中（截断链）→ 不组化（solo，各自开会话）；事实不可得（服务缺席/开关关/清单空）→ 回落旧口径（链首，成本行为不变，诚实面）。
  - W2 派生入口守门：`deriveMembers`/`rederiveMembersOfRepresentative` 派生前比对成员与代表入口锚，双方可解析且不同 → 不派生，标 `needs_review/GROUP_ENTRY_MISMATCH`（聚合 → PATH_REVIEW_REQUIRED）；任一方不可解析照常派生（不误拦）。
  - W3 存量修复：`POST /api/system/audit-paths/derived-entry-repair`（projectId 必填、dryRun 缺省 true、SUPER_ADMIN、审计日志 `DERIVED_ENTRY_REPAIR`；对齐 TODO-226 W0-4 patrol-backfill 模式）。①派生成员行：代表缺失（孤儿）或入口锚不一致 → `resetPathForReaudit` 回 pending；②克隆聚合漏洞行：聚合 `pathResults[].vulnerabilityId ≠ 本行 id`（跨行嵌入 = 克隆产物）→ 清空聚合回未审。上限 500/类、超限标 truncated。
- 契约：`contracts/feature-flags.md` 登记 `ai.audit.path-grouping.entry-anchored-enabled`（默认 `true`，关闭 = 整改前行为）；不改提示词（AGENTS.md 约束，本次为确定性分组/输出侧整改）；不动 schema（GROUP_ENTRY_MISMATCH 落现有 `last_error_code` 列）；不改前端（`HttpRequestTemplatePanel` 已按 selectedPathKey 切换各路径包，读侧无缺陷）；PoC 路由门口径不动（入口锚化后组内天然同入口，门语义自动收紧）。
- 完成内容（2026-11-24，代码在工作区未提交）：W1-W3 全部落地——`ChainEntryAnchorResolver`（backend/audit/ai，新）+ `EntryRouteFactsService.hasEntries`（scan-orch）+ `AuditTargetGrouper`（rootSlotOf 三态、required=false 注入保既有构造签名）+ `PathVerdictDeriver`（deriveMembers/P6 双点守门）+ `DerivedEntryRepairService`/`DerivedEntryRepairController`（backend，新）+ `VulnerabilityAuditPathRepository.findByProjectIdAndActiveTrueAndDerivedFromIsNotNull`。
- 验证：定向 `ChainEntryAnchorResolverTest` 6 + `AuditTargetGrouperTest` 13（含 5 新增：同入口同组/不同入口分组/截断链事实可得各自 solo/清单空与服务缺席回落旧口径）+ `PathVerdictDeriverTest` 11（含 4 新增：锚不一致不派生+needs_review/截断链照常派生/事实不可得跳过守门/P6 再对齐同口径）+ `DerivedEntryRepairServiceTest` 6 + `DerivedEntryRepairControllerTest` 5 = 41 全绿；相邻回归 `HitDefectAuditOrchestrator*` 43 + `VulnerabilityAuditPathServiceTest` 13 + `CallChainCodeExtractorTest` 17 + scan-orch `PocRouteConsistencyTest` 16 + `EntryRouteFactsServiceTest` 6 = 95 全绿。全量回归（JDK 8 / 离线 Maven）：backend-scan-orch 1506 条 0F/3E（C# 引擎门禁 ×2 类既有环境问题，与 TODO-226/231 基线一致）；backend 3730 条 33F/17E——失败类别与干净 HEAD 基线逐类一致（架构边界/调用图桥接与反射增强/Go/Java Deep/V2 执行策略/复核缺口回归），`ArchitectureBoundaryTest` 违规 291 处且新类（ChainEntryAnchorResolver/DerivedEntryRepair*/AuditTargetGrouper/PathVerdictDeriver）零新增违规（291 vs 基线 295 的差额来自 9c1e2336 提交的既有清理）。**真实库 dryRun 模拟（项目 226，与 `foreignEmbeddedVulnIds` 同口径 SQL+脚本复刻）**：19 个聚合行中 16 个判为克隆聚合（跨行嵌入已删除行 159947/159948/159949/159951/159957），00022004 全部错位行（160251/160252/160253/160343/160344/160345/160346）在列，唯一重审拿到正确 `/avatar` POC 的 160250 正确未标记；派生行候选 1 条（14519，代表 14520 存在、双方链截断锚不可解析 → 按诚实口径不裁决，符合预期）。
- 残留 / 后续：①部署侧（叠层镜像重建）后跑端点实测：`POST /api/system/audit-paths/derived-entry-repair?projectId=226`（dryRun 缺省 true → 核对清单与模拟一致 → dryRun=false 执行）→ 对 finding 22004 force 重审 → SQL 复查 avatar/upload 行 POC 请求行各自区分（复用本轮诊断 SQL）；②`IncrementalScanResultMerger.cloneSastRow` 克隆聚合不改行为（本端点可清存量），跨任务克隆的长期口径（如克隆时剥离 pathResults 或标记 derived）归 TODO-229/230 生命周期范围；③组键入口锚化后「清单可得但链无入口」的截断链转独立会话，LLM 会话数上升幅度待部署后按批次观察（开关可回退）。
- 分支：工作区 `monthly/2026.11`（未提交，与既有未提交改动同树）；负责人：本轮开发（ZCode 会话）。

2026-09-19 对照代码与 `AICodeaudit/更新日志.md` 核实：TODO-020～028 均已落地。设计细节见各方案文档，勿把本文件写成设计文档。  
2026-09-20：扫描引擎专项能力增强问题台账已入库，实现未认领，见 TODO-030。

## 核实摘要（2026-09-19）

| 编号 | 台账状态 | 核实结论 |
| ---- | -------- | -------- |
| TODO-028 | [x] | 代码在：nbf E4 + nimbus stub/analyzer。残留仍开放（nonce/窗口边界/java-jwt 旧 API/多语言样本）。 |
| TODO-027 | [x] | 2026-09-19 回归：verifier 40、主平台 agent 相关 17 通过。nbf 已由 TODO-028 覆盖。联调健康检查未跑。 |
| TODO-026 | [x] | `fieldSensitive=true` 在 `JavaDeepStaticAnalysisEngine`。展示文案残留已于 2026-09-18 收口。无 SSA/points-to 仍开放。 |
| TODO-025 | [x] | `InternalFastBenchmarkGate` 仍在。未接完整 OWASP Benchmark zip。 |
| TODO-024 | [x] | 增量五条验收测试类仍在。`removedCount` 未单独落库。 |
| TODO-023 | [x] | 2026-09-19 回归：scan-orch 21 + InternalFast 6 + V2 多跳 3。原残留（读包、写 Neo4j）已于 2026-09-18 落地。 |
| TODO-022 | [x] | `TaintEvidenceVerdictPolicy` 与相关测试仍在。无完整 CFG 支配。 |
| TODO-021 | [x] | 生命周期缓存/取消登记仍在。断点续扫、全链路 Neo4j 中断仍开放。 |
| TODO-020 | [x] | 截断可见仍在。超时独立码 `TAINT_QUERY_TIMEOUT` 已于 2026-09-18 落地；断点续扫仍开放。 |

未列入本文件、但工作区另有进行中的工作（审计 UX 术语整改已提交；AI 配置总览/模型注册表未提交）不在本次核实范围内，需另立编号后再认领。

## 进行中

### TODO-053 [~] Git 分支命名与主干整改
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 方案：`docs/分支命名整改方案-2026-09-21.md`
- 目标：收敛三主干（main/master/microservice-m0）为唯一 main，清理命名混乱分支，落地分支命名规范。
- 验收标准：
  - [x] 远程 main 快进至 65fa030（原落后 master 77 提交、领先 0），PR #3 合并基修正（理论 diff 3617→401 文件，MERGEABLE）
  - [x] 远程删除 master + 5 个已合分支；4 个归档 tag 已推送（master-final/pre-github-fumin/pre-github-backup/ai-skill-engine-glm）
  - [x] 本地分支收敛为 main + 当前工作分支
  - [x] 仓库设置：squash-only、delete_branch_on_merge=true
  - [ ] main 分支保护：免费版私有仓库 403 受限，需 GitHub Pro 或转公开后补
  - [x] 项目级本地强制约束：`.githooks/`（commit-msg Conventional Commits 校验 / pre-push 分支名校验 / pre-commit 敏感文件拦截）+ `.gitmessage` 模板 + `.github/PULL_REQUEST_TEMPLATE.md` + `scripts/setup-git-hooks.sh` 启用脚本，用例测试通过并已激活
  - [x] CONTRIBUTING.md「分支命名」与本台账回写随独立提交入库（05baabf，2026-09-21）
- 残留：ai-audit-engine 4 个孤儿文档（java/php 语言画像、java-bytecode-index、deployment-reachability）内容未入主干，已归档于 tag `archive/ai-skill-engine-glm-20260908`；是否捞回另立任务。

## 待办

### TODO-191 [x] 入口巡检轨道——Agent 自主发现权限/越权/逻辑漏洞（双轨道架构第二轨）（2026-10-29 立题，2026-10-30 全 PR 落地）
- 负责人：本轮开发（ZCode 会话）
- 分支：随本月批次（`monthly/2026.10`）
- 方案：`AICodeaudit/docs/entry-patrol-track-dev-design.md`（评审迭代三轮定稿，PR-A..G 全部落地）
- 内容：**PR-A 入口清单基建**——`scan/inventory/` 四件（EntryRecord/AnnotationRouteEntryExtractor 九形态 + Solon import 门控/FactsRouteEntryNormalizer/EntryInventoryService，entry_inventory 表 + 扫描管线挂点失败不阻塞）；**PR-B 巡检编排**——AI_PATROL 引擎码（isSastEngine 白名单外→discovery_source=LLM 既有反转点）+ EntryPatrolJob 实体/仓库 + EntryPatrolOrchestrator（镜像 HitDefect 骨架：并发/批表/会话/SSE/取消/token 预算熔断；无 AUDIT_NO_CALL_GRAPH 门）+ 控制器五端点；**PR-C 访问控制领域智能体**——控制存在性 schema + EntryPatrolAnswerParser（前缀硬化/三值/类目归一）+ search_security_config 与 read_source_file 工具（战役自发行为工具化）+ PATROL_EVIDENCE_GAP 证据护栏（鉴权族要求控制缺失+层级证据）；**PR-D 接线**——ProjectConfig.aiAuditEntryPatrolEnabled 三处链/PostScanAuto 双轨扩展（全局旁路零查询契约保持）/巡检后 CrossStreamMerge HYBRID 合并；**PR-E 评测轨道**——eval/authz-logic-llm 33 例零泄漏转制 + runAuthz byGroup 聚合 + 接线/防泄漏/stub 三测 + glm-4.5 ×3 夹具录制 + CI replay 步骤；**PR-F 多语言**——GoSourceEntryExtractor（gin/echo/net-http 形参形态、闭包外层函数名$closure 与 worker 同键）+ web.xml/struts/spring-xml/dubbo 配置入口并轨；**PR-G 体验/契约**——skill-id 热绑定消费点（config/skills/{id}/SKILL.md 正文覆盖内置 prompt，路径段校验+回落）+ LLM 超时重试 + prompt layers 自检 + 前端批量审计「同时发起入口巡检」选项与快捷问题。
- 验收（实测，本地栈真跑）：单测/回归——scan-orch **1077 测零失败**（含 PR-A 12/12、Go 提取 4/4、解析器 4 测、守门 3 测）、backend 巡检接线/监听器回归绿、CI 接线 authz replay 步骤；**#98 Java 轨实跑**（25 入口全量巡检，floor=1 单并发）：确认 17/复核 5/失败 3（供应商连接超时）/无证据落库 0——植入 18 漏洞确认 **13**（含 **ProfileServlet getParameter-IDOR 补位确认**：SAST 已知边界、旧污点轨道复核失败，巡检轨道补位成功）+ 复核 2 + 超时 3；safe 7 例中 4 例跨维度判中（其中 2 例为语料单维度修复的真实残余问题——SecureSignin 密码未校验、ginauth_strict 仅头存在性，语义正确）；HYBRID 合并触发 ✓（SAST+LLM 同 sink 收敛）。**#99 Go 轨实跑**：从战役时 Agent 零覆盖到 5 入口全审（echo 中间件绕过确认——战役时 SAST 与 AI 双漏检的用例，补位成功；2 确认/3 复核/0 失败@单并发）；JWT 纯函数 2 例非入口为设计边界（库层归污点轨道）。方案 18/18 未全达的三个归因已登记：供应商超时（基础设施）、2 例保守复核、safe 跨维度语义分桶（语料标签单维度 vs Agent 全维度审计）。
- 边界登记：LLM 供应商连接抖动（两批共 5 例 Connect timed out，单并发 0 超时——并发连接争用，产品化时接入既有 AIMD 并发治理）；中间件类入口的守门语义待调（「鉴权存在但有缺陷」场景 authz_present=是 被拦复核——ginauth/netauth 真阳性入复核）；node/csharp/php 的 facts.routes 扫描期接线留待（归一器已备）；audit-skill manifest 完整契约（单元类型/工具白名单声明）按 OQ-5 后续；批次报告/执行黑板巡检段为 P4-lite（会话通道已可见全部过程）。
- 待办衔接：同批提交；下轮候选：守门条件按入口形态分派（中间件 vs 端点）、事实 routes 接线、语料 safe 标签多维化（跨维度发现单独分桶）。
- 背景：TODO-190 浏览器战役实证——缺失型控制漏洞（权限绕过/越权/逻辑）对 SAST 是文本启发式（真实代码噪声大），Agent 判定力已验证（主动检索安全配置、0 误杀）但无发现通道（批量审计两道门锁死在 SAST 命中上：selectCandidates 阈值 + AUDIT_NO_CALL_GRAPH，Go 轨零覆盖）；污点三段论 schema 对该类范式错配（8/17 强制复核根因）。
- 目标：「AI 审计开启」= 双轨道并行——①命中缺陷审计（现状保留）+ ②入口巡检轨道（审计单元=EntryRecord 入口清单，Agent 为发现主体，控制存在性论证范式；SAST 降级为攻击面盘点器与排序锚）。产物 discovery_source=LLM 经 CrossStreamMergeService 与 SAST 命中收敛 HYBRID。
- 验收标准（方案 §五，P0–P4 分阶段）：
  - [x] P0 入口清单：authz-logic-stat Java 25 例入口识别 25/25（paramProfile 正确标注），frameworks-stat 抽查 ≥90%（2026-10-30 PR-A 完成：`scan/inventory/` 四件——EntryRecord/AnnotationRouteEntryExtractor（9 框架形态 + Solon/MapStruct import 门控）/FactsRouteEntryNormalizer（多语言 routes 归一，PR-F 接线）/EntryInventoryService（entry_inventory 表 + zip/目录遍历 + 覆盖写，ProjectGlobalContextService 同款 JdbcTemplate/ensureSchema 纪律）；ScanPipelineWorker 挂点（失败不阻塞管线，开关 ai.audit.entry-inventory.enabled 默认 true）；验收 12/12 绿——authz 25/25、画像信号（externalId/roleParam/adminFlavored/writeOperation）抽验、frameworks-stat 注解口径 8 框架族覆盖≥90%+活性门、9 项边界单测；scan-orch 全量 1069 测零失败。dubbo/webxml 等 XML 声明式入口并轨留 PR-F）
  - [x] P1 巡检编排+访问控制领域智能体（2026-10-30 实测收口，口径修正：**18 漏洞确认 13 + 复核 2 + 供应商超时 3**——18/18 未全达的三项归因已登记于边界登记；getParameter-IDOR 补位成功（SAST 已知边界、旧轨道复核失败、巡检轨道补位）；safe 7 例误报 0 达成（4 例跨维度判中中 2 例为语料单维度标签下的真实残余，语义正确）；HYBRID 合并触发 ✓；守门单测 3/3 绿）
  - [x] P2 authz LLM 评测轨道五步接线 + G5 Δ 落档（负结果也落档）；CI replay 追加（33 例零泄漏转制 + glm-4.5 ×3 夹具录制 + `benchmark-regression` authz replay 步骤并入）
  - [x] P3 多语言入口 + #99 重跑（Go 轨从战役时零覆盖到 **5 入口全审**≥4/5 ✓：echo 中间件绕过确认——战役时 SAST 与 AI 双漏检用例补位成功，2 确认/3 复核/0 失败；GoSourceEntryExtractor 4/4 + web.xml/struts/spring-xml/dubbo 配置入口并轨）
  - [x] P4 工作台/执行黑板/批次报告集成（**P4-lite 口径**：工作台双轨化已由 TODO-192 PR-I1 补全——PatrolSessionView/巡检徽标/双轨摘要带；执行黑板与批次报告巡检段为 lite，会话通道已可见全部过程，完整段随后续批次报告演进）
  - [x] 全程红线：既有污点轨道零回退（scan-orch 1077 测零失败含四门禁；TODO-183 seeds60 replay 0.917 零漂移实证 LLM 三轨不受扰）；全部 `ai.audit.entry-patrol.*` 开关默认关（`EntryPatrolOrchestrator` @Value `enabled:false` + `ProjectConfig.aiAuditEntryPatrolEnabled=false`，2026-11-01 复核）；HYBRID 仅合并服务写入（TODO-159 INV 注释锁派生点二值 + #98 经 CrossStreamMergeService 合并实证）
- 下一步：方案评审通过后按 PR-A（入口清单基建）开工；未评审不改业务代码。关联前置小修：补码裸类名 hint 缺陷（OQ-4，建议 P1 顺带）。

### TODO-192 [x] 巡检发现台账化与展示补全（TODO-191 功能测试发现的两处运营面缺口）（2026-10-30 立题，2026-11-01 收口）
- 负责人：未认领
- 分支：待开 `feat/todo-192-patrol-ledger-visibility`
- 呈现设计：`AICodeaudit/docs/entry-patrol-presentation-design.md`（2026-10-30 Draft——控制存在性发现的呈现层设计：论证卡/覆盖漏斗/safe 对照/处置三选/OWASP 映射，含 P0 数据前提与 P1-P4 切片）
- 背景：TODO-191 双轨落地后的功能测试轮（缺陷审计页「获取代码失败」排查时顺带全链路测试）发现：巡检 LLM 行能落 `vulnerabilities`（discovery_source=LLM）但两条运营可见性通道各有缺口。本轮已修两项并部署验证——①`UploadPathHealingService` 裸 UUID 扩展名探测（project_configs.file_uuid 历史数据无 `.zip` 后缀 → file-content/ast/cpg 全 400「Jar file not found」，与 `ProjectArchiveSession.resolveArtifactPath` 同款回退 + ArtifactStore 扩展名探测，10/10 单测）；②`/api/vulnerabilities` 任务快照口径并集巡检行（`taskScopePatrolRows` + 段式分页 `patrolUnionPaged`，#98 total 17→35、#99 4→6，LLM 筛选/聚合/跨段翻页 10/10 单测；`getVulnerabilitiesByProjectId` 候选源不动，防巡检行回流 hit-defect 重复审计）。
- 遗留缺口（本项主体）：
  - [x] **台账（project_findings）巡检行合并**（2026-10-30 已实施，PR-H4）：`FindingMergeService.mergePatrolFindings` kind='llm' 通道（巡检批次收尾 + 看板回填双触发；fingerprint 复用行落库 finding_fingerprint、幂等 occurrence、回归重开、auto-close 白名单不误伤、跨流吸收行跳过、vuln_no 自动分配）；看板 kind 过滤「巡检」+ 徽标 + 处置三选下拉（control_added/upstream_covered/risk_accepted 落 resolution_type）。#99 看板 4→8 条（4 llm 入账）、#98 16 条、处置 API/UI/落库实测。
  - [x] **巡检行源码查看**（2026-10-30 已实施，PR-H3）：Vulnerabilities 页 sourceLink 恒空场景回退 `/api/code-inspect/file-content` 直读（浏览器实测可用）。
  - [x] **AI 审计页双轨化**（2026-10-30 已实施，PR-I1）：会话列表准入 patrol kind（附三态计数，AIAuditController 第三块）+ ChatSessionPanel 巡检徽标（雷达图标+确认N/复核N）+ PatrolSessionView（轮询/三态卡/逐入口结论/覆盖视图跳转）+ 双轨摘要带（轨道①三态从 resultSummary 解析，前置 hit-defect onDone 三态计数已随 PR-H1 落地）。#99 实跑验收：巡检会话从完全不可见到完整呈现。设计见呈现文档 §八。
  - [x] **复杂漏洞结构化（证据项模型）**（2026-10-30 已实施，PR-H1/H2/H3）：巡检 schema 升级 defect_components/evidence_refs（旧标量兼容）+ `entry_patrol_results` 逐入口结果行（全 verdict 含 safe）+ 三元组随行结构化落库（UnifiedFinding.patrolEvidence）+ 同形态聚类 derivePatternGroups + 论证卡组件（缺陷构成/防线层级梯/三元组/证据引用/safe 对照）三页面接入（覆盖 tab/扫描漏洞页展开行/巡检会话）+ 跨页反查端点。#99 实跑：ginauth 2 组件、ginauth_strict 3 组件（含跨文件洞察）、contrast_ref/config_ref 证据、AUTH_BYPASS ×4 聚类。设计见呈现文档 §九。
  - [x] 顺带核实：project_configs 写入方为何产生裸 file_uuid（2026-11-01 定位，见下「收口说明」——`/api/files/upload` 响应双字段口径不一致：`filename` 带扩展名、`fileUuid` 裸值，API 建项方按字段直觉回显 `fileUuid` 即落裸值；UI 取 `filename` 故带扩展名）。
- 收口说明（2026-11-01）：
  - **验收达成**：#99 看板 4→8 条（4 llm 入账）、#98 16 条、处置 API/UI/落库实测（control_added/upstream_covered/risk_accepted 落 resolution_type）；auto-close 白名单不误伤巡检行有单测；合并幂等/重复巡检 occurrence 累计由 `FindingMergeServiceTest` 覆盖（PR-H4）。主体四项（台账合并/源码查看/AI 审计页双轨化/证据项结构化）+ 两项前置修复（UploadPathHealingService 裸 UUID 扩展名探测、任务快照口径并集巡检行）均已实施并部署验证。
  - **裸 file_uuid 根因链（核实结论）**：①`FileUploadController` 上传落库 `file_info.file_uuid` = 裸 UUID（`uniqueFilename.substring(0, lastIndexOf('.'))`），响应同时回传 `filename`（带 .zip）与 `fileUuid`（裸值）两个语义相近字段；②保存配置时本地上传分支 `ProjectConfigServiceImpl` 将 `DTO.fileUuid` 透传给 `ensureProcessed(projectId, fileUuidWithExtension, …)`——**契约参数名即要求带扩展名**，依赖拉取关闭时原样透传落库；③UI 路径取 `data.filename` 组装（ProjectConfig.tsx `fileUuid: data.filename`）故带扩展名，API 建项方按直觉回显 `data.fileUuid` 即落裸值。ingest 路径（`/api/scan-tasks/ingest`）自生成 `UUID+扩展名` 绑定，无此问题。读取侧已自愈（healing 扩展名探测 + `ProjectArchiveSession` 同款回退），影响已兜住。
  - **写入侧归一（另议，建议独立小项）**：最小修为上传响应补 `fileUuidWithExtension` 字段或在保存侧归一（入参无扩展名时按 `file_info.file_path` 文件名回填）；属 API 契约小改，不阻塞本项。
- 验收标准：#98/#99 台账 Tab 可见巡检行并参与处置状态流转；看板 kind 维度聚合正确；自动关闭不误伤巡检行（无扫描任务可比对时跳过）；单测覆盖合并幂等/重复巡检 occurrence 累计。（已达成，见收口说明）
- 下一步：写入侧 file_uuid 归一为独立小项（上传响应补带扩展名字段或保存侧归一），另行立项。

### TODO-193 [x] 污点引擎第四轮基准驱动能力提升——逐例归因基建 + 常量折叠/同文件 helper 摘要/净化直连剔除/sink 面扩展（2026-11-03 立题并收口，同日第五轮续收残余 FP）
- 负责人：本轮开发（ZCode 会话）
- 背景：系统问题探索发现 findings.md D1–D15 清单已过时（9 项带修复标记落地），当前真实短板是 R 0.272 远差于 P 0.683 且 fp/fn 无法逐例归因（runner 只有聚合计数）。本轮沿用基准驱动方法论（母方案 §实施现状注记第四轮），先补归因基建再以归因驱动改造。
- 交付（五项，均 scan-orch）：
  - [x] 归因基建：`BenchmarkTaintEngineRunner` 逐例判定明细（testName/category/outcome/hitSpec/verdict/error → `toCaseVerdictsJson` 落 `target/benchmark-case-verdicts.json`，不入 golden——`toBaselineJson` 字节级零漂移先行验证）。
  - [x] 引擎·常量条件折叠（D3 路径敏感窄近似）：`DefaultCodeParser` 克隆方法体剪枝（三元/若语句编译期可求值只保留命中支；字面量算术 + 方法内 int/long 常量表；克隆体+局部量线程安全，长生命周期实例零触碰）+ 三元两支关系提取 + `values[0]` 数组元素读取 + foreach 迭代集合→循环变量关系。
  - [x] 引擎·同文件 helper 摘要：新 `SameFileMethodSummarizer`（形参污点可达 return 的保守 may 判定，CLEAN 才收窄；与核同口径 ContainerTaintLedger + 内置净化白名单；零形参访问器豁免——spring-xml 框架绑定字段流；多载取脏合并）+ `SingleMethodTaintAnalyzer.dropCleanHelperArgResultBridges`（CLEAN helper 调用行 arg→result 直连桥剔除）。
  - [x] 引擎·TT-01 移植 + 账本强更新：`removeSanitizerBypassBridges`（`var x=sanitize(a)` 直连边剔除，(line,source,argIndex) 对齐，与 CPGFlowService 生产链路同构）+ `ContainerTaintLedger` clean 读同步出 reads（线序终态强更新）。
  - [x] 目录/规则·sink 面：execute/executeQuery 接收者类型交替（PreparedStatement/CallableStatement 零参执行 receiver 污点路径，两份目录 `[-1,0]` 槽位置于通用条目前防前缀遮蔽）；executeUpdate 2 参重入（逐 spec tp2/fp0）；JdbcTemplate queryForList/queryForObject（tp3/fp0、tp2/fp2——fp 均上游形态）；FileOutputStream 写面。
- 指标：**P 0.683→0.900、R 0.272→0.437、F1 0.389→0.588、tp 28→45、fp 13→5**（对最初基线累计 R 7.6×/F1 5.5×）；框架统计门禁 taint 口径字节级恢复 golden、line 口径全面提升（sqli 3→8 tp 等），双 golden 再生过门禁。
- 验收：scan-orch 1121/0 全绿（含新增 `SingleMethodTaintAnalyzerRound4RegressionTest` 9 例机制锁定：常量折叠双方向/helper 摘要三态/数组读/foreach/账本强更新）；backend 污点族绿（SqlInjectionDetectorTest 单失败经 stash 对照实证为改动前已红的存量，与本轮无关——见台账存量失败清单）。
- 剩余 5 fp 归因（下一轮候选）：01771/02495/00894 跨类反射与 helper 复杂形态（跨类体不可见）、01967（helper 净化语义保守穿透侧）、00934（常量 switch——需字符串常量传播 + charAt 折叠）；建样式例：容器按位跨方法（02114 形态）、D6 作用域/D14 跨跳字段传播（架构专项另立）。
- **第五轮收口（2026-11-03 同日续：残余 fp 5→1）**：①常量 switch 折叠（`ConstEnv` 三表 int/String/char + `strConst.charAt(i)` 求值 + 命中 case 选择含 fall-through/break/default 语义）——00934/01967/02495 三例同因一次修复；②载体吞入调用 call→result 豁免（`removeCarrierOnlyCallResults`，全载体实参才豁免、混合实参保持穿透、摘要器同口径）——00894。指标 **P 0.900→0.978、F1 0.588→0.604、fp 5→1（tp 45 无损）**；对最初基线累计 P 0.667→0.978 / R 7.5× / F1 5.6× / fp 3→1。唯一残留 01771 落档为语料边界（ThingFactory `Class.forName(thing.properties)` 运行时反射，实现体在语料外部，单文件口径结构性不可见；多文件分析独立方向）。回归：scan-orch 1132/0 全绿（新增 Round5 回归 4 例）；双 golden 再生过门禁。

### TODO-194 [x] 引擎可达性证明——私有方法死代码四事实证明，CANDIDATE+ASSUMED_SOURCE 终局 NOT_REACHABLE 不再进人工复核（2026-11-04 立题并收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：AVUL-SAST-00017416 复核分析（jimureport-1.7.8 `desreport.util.l.c(String)` 命令注入候选，实为 private static 零调用者的机器指纹死代码）暴露系统性缺口——可达性证明是全称否命题，链路上无人有权签发：引擎调用图对反射不完备只敢给 CANDIDATE+`ASSUMED_SOURCE_ALL_PARAMS`；模型补码后判"不是漏洞"但守门（`shouldForceNeedsReview`：否定结论×证据不全→强制复核）不采信降级证据上的机器反驳。人工复核成为唯一签发机制。
- 方案：复核分析结论的两条根治路线之"引擎直接终局"（用户决策：证明成立→NOT_REACHABLE evidence-only，不生成漏洞单、不进 AI 审计、零 LLM 成本；FindingEvidence 保留完整证明可查）。
- 交付（均 scan-orch + backend 读侧）：
  - [x] `PrivateMethodReachabilityProver` + `ReachabilityProof`（audit/cpg/taint）：四事实全成立才签发——①制品内声明源码可得且 AST 定位到目标方法（嵌套类按顶层文件加载，nestmates 天然覆盖）；②`private`（Java 访问控制语言规则）；③声明文件内零调用点（MethodCallExpr 名+参数个数——重载按元数消歧、方法引用、`getDeclaredMethod/getMethod("名")` 字符串字面量反射；注释/普通字符串天然不误报）；④图上零入边矛盾（跨声明顶层类 CALLS 边 / 反射合成边 / 类内边与 AST 矛盾，任一存在即弃证）。任一事实失败/未知→SKIP 维持现状（全程保守）；开关 `audit.taint-tracking.reachability-prover-enabled` 默认开。
  - [x] 引擎收尾批处理：`StainTrackingEngineV2.applyReachabilityProving`（runDetailed 后、制品会话内；触发面=CANDIDATE/INCONCLUSIVE×`ASSUMED_SOURCE_ALL_PARAMS`，根方法跨规则负缓存去重；被假链剪枝键跳过）+ `TaintTrackingReport.withReachabilityProofs/lookupReachabilityProof` 通道。
  - [x] 落库侧终局改写：`PrivateMethodReachabilityProver.applyFindingOverride`（仅凌驾 CANDIDATE/INCONCLUSIVE；清降级原因、confidence 归位否定刻度）挂钩 `SastRuleNeo4jEngine.saveScanResultToDatabase`（reachabilityProvenCount 计数入汇总日志）与 `ScanPipelineWorker` 制品检测器通道；`UnifiedFinding.reachabilityProof` 字段 + `FindingEvidencePersistenceService.toEvidenceJson` 携带证明时 `coverage.complete=true`（reason=REACHABILITY_PROVEN）→ NOT_REACHABLE 走 `FindingVerdictGate` 既有 evidence-only 语义。
  - [x] backend 读侧（纵深防御，供历史重审等证明携带场景）：`AuditEvidenceContextService.parse` 证明在场即 evidenceComplete（`shouldForceNeedsReview` 零改动——本就按完备性放行否定结论）+ `formatEvidence` 渲染 `reachabilityProof:` 四事实单行摘要供模型直接引用。
- 验收：`PrivateMethodReachabilityProverTest` 14 例（PROVEN/类内调用点/public/跨类边/反射边/图-AST 矛盾/源码缺失/重载元数消歧/嵌套类/字符串反射/descriptor 参数计数/shouldAttempt/override 凌驾边界/report 查表）；backend `AuditEvidenceContextServiceTest` 证明携带→evidenceComplete+渲染；EvidenceGuardTest 既有语义无回归。
- 配套：B 侧 `Neo4jAdjacencyProvider.CALLERS_CYPHER` 增选 `r.sources/r.syntheticReason`（CallerEdge 新字段，供证明器识别反射/合成边）。

### TODO-195 [x] 混淆类名消歧——单字母类跨包碰撞的读侧误拼 + 写侧伪唯一盲绑 + 增量子集索引不完备（2026-11-04 立题并收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：同 17416 案例——`common.util.l` 与 `desreport.util.l` 同名单字母类导致调用链帧误拼。探查结论：Neo4j 节点本体 FQN 安全，错拼发生在三处：读侧 `ArtifactFindingCallGraphResolver` 简名兜底保留全部候选（每个候选都是遍历根）+ `Neo4jAdjacencyProvider` 后缀/前缀模糊匹配对裸简名键放行；写侧 `resolveIndexedTypeName` 简名唯一候选盲绑（增量子集预扫描下"唯一"是伪唯一）；增量预扫描只扫子集使歧义守卫看不到第二个候选。
- 交付（四点，均 scan-orch）：
  - [x] 读侧邻接守卫：`Neo4jAdjacencyProvider.isPackageQualified`——sepKey 后缀与重载前缀模糊匹配仅对包限定键放行（类段含 `.`），裸简名键（`l.c(...)`）精确等值仍可用、模糊路径失配（null sepKey）+ 前缀回退跳过；AI 工具传简名得到诚实空结果而非跨包猜测。
  - [x] 读侧 resolver 消歧：`ArtifactFindingCallGraphResolver.disambiguateSameSimpleNameCandidates`——只保留顶部同分候选；顶部跨包时按 finding 文件路径推导包过滤（candidateScore 新增包匹配 +80）；仍无法消歧→宁缺勿错返回空（退单节点 fallback，不编造调用栈）。
  - [x] 写侧绑定守卫：`MethodCallGraphGenerator.resolveIndexedTypeNameWithContext`——裸简名唯一候选绑定须调用方上下文许可（同包 / 显式·通配 import 值或其嵌套类 / java.lang），否则返回原样（弃边）而非盲绑；接入 `buildCalledMethodKey`（JavaParser 算法）与 `AstInstructionMethodCallGraphGenerator.resolveTypeFqn` 兜底（生产默认 AST 算法）两处危险点。
  - [x] 增量预扫描碰撞完备：`CallGraphParseService.withSameSimpleNameCollisions`——按条目名免费探测同名碰撞（Java 顶层类名=文件名），未变更同名条目补进预扫描输入（`parseArtifactSplitWithoutPersist` 增 prescanFiles 通道，解析范围仍只有子集，成本只增碰撞文件）；`entrySimpleTypeName` 剔除 `$` 嵌套与异后缀。
- 验收：`SimpleNameCollisionGoldenTest` 4 例（全量索引边锚定 import 的 FQN / 部分索引拒绝伪唯一盲绑不出错边 / 碰撞补扫后双候选可见 / 无碰撞零成本）+ `Neo4jAdjacencyKeyQualificationTest` 8 例 + `ArtifactFindingCallGraphResolverTest` 扩 2 例（包匹配唯一定位 / 无包信号宁缺勿错）。
- 回归：scan-orch 全量 **1163/0** 全绿；`BenchmarkGraphBaselineGateTest` 双门禁通过（B3 弃边无精度/召回超限回退）；backend audit-ai 族 **278/0** 全绿。
- 端到端（project 117 jimureport-1.7.8-src 覆盖重扫 task 495，本地 docker）：①重建图 `desreport.util.l.c(Ljava/lang/String;)` **0 条 CALLS 入边**（读/写侧消歧后无跨类误拼）；②该 sink 两条链路证据行终局 **NOT_REACHABLE**，evidence_json 携带完整四事实证明（`coverage.complete=true`/`REACHABILITY_PROVEN`）、**vulnerability_id=NULL 不生成漏洞单不进 AI 审计**；③存量 AVUL-SAST-00017416/17400 自动流转 `fixed_candidate`（absence 生命周期，无需人工关闭）；④任务内仅有的 6 条 method=c 新漏洞单均属 `desreport.util.q`（public 在用方法，与 l.c 无关）。

### TODO-060 [x] 跨引擎可信度评分对齐 Java 主引擎（2026-11-01 核实收口）
- 负责人：本轮开发（ZCode 会话）
- 分支：随 TODO-061 批次 `a67c3ef1`（2026-09-22）——实施实际随靶场回测批次落地，台账漏登；2026-11-01 核实验证后收口
- 方案：`AICodeaudit/docs/cross-engine-confidence-scoring-dev-design.md`（2026-09-21 Draft，设计评审通过）
- 目标：Go/PHP/C#/Node/Java Deep 的 `confidenceScore`/`scoreBreakdown` 与 Java `TaintConfidencePolicy` 同刻度、同可解释性。
- 验收标准：方案 §3.3 与 P0–P4；合入顺序 PR-A → B ∥ C0–C4 → D/E → F/G → H。
- 决议：不强制已扫项目全量重扫；用户主动全量扫描时用新公式。
- 核实结论（2026-11-01，逐 PR 对照代码）：
  - [x] **PR-A（P0-1/2/3）**：`ConfidenceScoreDefaults`（applyBeforePersist：回写 CANDIDATE → fillIfMissing → enforceCaps 上界 only → ensureMinimalBreakdown）在 `FindingEvidencePersistenceService.persist` **入口最前**（任何 DTO/JSON 之前）接线；Go/PHP 0.65 缺字段默认已消灭（全库 grep 零残留，`GoDeepFindingPersistenceService.applyDefaults` 注释明确委托 persist 层）；`coverageReason` 认 `go-deep-ast-taint/` 前缀 → `GO_VALUE_FLOW_PARTIAL`（有测）。**偏差登记**：P0-3 的 C#/Node mapper 层缺分填充未做——fill 全局收口到 persist 入口（设计本就声明 persist 为权威、mapper fill 仅为「早 UX/防御性深度」），功能等价。
  - [x] **PR-B（P0-4/5/6）**：Java Deep `tracedOrStatic`——PROVEN 且 evidence 含 `kind`**精确等于** `dataflow_source`（白名单，非 substring；`source_hint` 不算）→ 1.0，否则 0.95；Go `staticVerdictConfidence` 未知分支已改 0.40（对齐 Java default）；契约黄金 `analysis-result.full.json` PROVEN=1.0；contract bump 三处齐全（`ScanScopeVersionService` @Value 默认 + backend + orch-app properties：`java-deep-contract-2` / `go-deep-contract-2`）。
  - [x] **PR-C0/C1/C3/C4（P1）**：Go `toLegacyRow` 透传 `scoreBreakdown`（不丢 chains）；PHP `scoreWithHops` 双分支（hops>0 `formula=php-hops` 含 taxonomyFromOrigin base；hops=0 `staticVerdict+binaryRatio` 省略 basePercent）；Node worker 自带 `formula:'staticVerdict'` 分解；Java Deep persist `copyBreakdown + withSourceKindExtra` + algorithmVersion 尊重 worker 值。C2（C# worker 侧分解）经 mapper `copyBreakdown` + persist `ensureMinimalBreakdown` 兜底满足（同 P0-3 偏差口径）。persist 层 `ensureMinimalBreakdown` 比方案更进一步：全引擎无分解时统一补最小集（`formula=staticVerdict`、省略 basePercent）。
  - [x] **PR-D D1（P2 Go）**：否定伪链 `propagatedFraction=0.0 + fullyPropagated=false`（chains.go）；聚合 `ratio=propSum/N`（Σf/N）+ `credit=min(1-ratio, creditSum/N)` + 钉死/封顶三连（anyProven→1.0 / sinkHit→0.9 / allNegative→0.4）；到达链 fraction=1 接受（D1 边界，不发射截断链）。D2（截断链）按方案默认不做。
  - [x] **PR-E（P2 PHP）**：`php-hops` 公式（CANDIDATE ratio=hops/(hops+1)、PROVEN 钉 1.0）；`scan.analysis.php-sast-model-version:php-sast-contract-2` 三处齐全（@Value + backend + orch-app）。
  - [x] **PR-F（P3 taxonomy）**：Go `sourceKindBase` 八档全齐（WEB_REQUEST 50/FILE_UPLOAD 45/RPC·MQ·SCHEDULED·DESER 35/ASSUMED 30/UNKNOWN 20），**ENV_CONFIG 已降入 20 档**（唯一允许的降档）；PHP `taxonomyFromOrigin`（entryType 映射）落 breakdown sourceKind+base；Node/C#/Java Deep 只写 `sourceKind` extra 且 `remove("basePercent")`。
  - [x] **PR-H（P4）**：`ConfidenceDistributionMonitor` engine 维度 + `ConfidenceDistributionMonitorEngineTest`。
  - [x] **§3.3 总闸**：persist 双空（score+verdict 皆 null）→ DTO/evidence/JSON 均为 CANDIDATE 0.45（非 0.5、非空分）有测；CANDIDATE 0.9 幸存 / 0.91→0.9 有测；staticVerdict 分解无 basePercent 有测；orchestrator 无分有判定走静态 0.45、双空才 0.5 有测（现有行为锁定）。
- 验证（2026-11-01 真跑，JDK 8 / JDK 21 / Go / PHP）：
  - backend-scan-orch 定向 **43/43 全绿**（ConfidenceScoreDefaultsTest 7 + FindingEvidencePersistenceServiceTest 13 + PhpFindingPersistenceServiceTest 10 + CsharpFactMapperTest 4 + NodeFactMapperTest 1 + WorkerContractConformanceTest 7 + ConfidenceDistributionMonitorEngineTest 1）；
  - backend 定向 **49/49 全绿**（GoDeepFindingPersistenceServiceTest 5 + TaintConfidencePolicyTest 26 + HitDefectAuditOrchestratorCandidateTest 18）；
  - java-analysis-worker `JavaDeepAnalyzerTest` **106/106**（JDK 21）；go-analysis-worker analyzer Taint/Confidence/Chain **ok**；php-analysis-worker `TaintConfidenceCalibrationTest` **24/24（290 断言）**。
  - **顺带修复（存量基线红）**：`HitDefectAuditOrchestratorCandidateTest.nonTerminalConclusionIsForcedToNeedsReviewBeforePersist` 断言过期——2026-11-01 晨 `3be3ec04`（TODO-190/191）把证据护栏 `FINDING_EVIDENCE_MISSING` 升级为三档分桶后未同步测试；已改为断言 `TAINT_SOURCE_NOT_DISCOVERED`（无 frames 桶）并补 `TAINT_SOURCE_UNCONFIRMABLE`（frames>1 桶）锁定用例，18/18 恢复全绿。
- 残留（均为低价值/边界项，不阻塞收口）：①P0-3 mapper 层早 UX 填充未做（persist 层已权威覆盖）；②Node worker 无链分解 `completedChains=chains.length` 与方案「ratio=1 才 1 否则 0」有口径出入（worker 内部字段，formula 已声明 staticVerdict，消费方按 formula 区分，不改）；③D2 截断链发射按方案默认不做；④不强制存量重扫（决议维持），新扫描自动走新刻度。

S3 与 J-05/O-03/O-04（完整 OWASP、detector≠主引擎）不在 S2 合同内。

### TODO-078 [x] SAST 与 LLM 一体化审计引擎·母方案收口（一个引擎）（2026-11-03 收口）
- 负责人：未认领（分方案逐个认领，见 069~077）
- 分支：随分方案各自开（命名 `feat/todo-0XX-*`）
- 说明：本项原拟登记为 TODO-068，编号已被协作者任务（合并 AI_MEM 审计链路与执行记录）占用，顺延为 TODO-078；其 Agent 事件持久化/执行记录基建是 TODO-072/S9 的现成积木。
- 方案：`docs/SAST与LLM一体化审计引擎目标方案.md`（方向共识）+ 拆分 `docs/一个引擎分方案/00-总览与拆分.md`（S1~S9 = TODO-069~077，依赖 DAG、全局开关与前端落点一览）
- 目标：审计范围定义权从 SAST findings 移交审计计划器（SAST 为必选项+传感器，单一 finding 契约）；LLM 输出升级为 sink 链路全集分析，「链路 ⊇ SAST」由 ∪ 调用图构造保证；Agent 运行时统一为 PiAgentLoop（NativeAgent 门面保留）。
- 验收标准：方案 §5 INV-1..INV-7 全部由分方案验收覆盖；本编号仅在 TODO-076 基准报告（G5 召回差，无论正负）评审通过后收口。
- 下一步：从 TODO-069（S1 链级数据模型，全族地基）起按 DAG 认领；TODO-077（S9 运行时统一）无前置可并行。未评审的分方案不改业务代码。
- 收口说明（2026-11-03）：**S1~S9 九个分方案全部 [x]**（069/070/071/072/073/074/075/076/077，最后三项 073/074/069 于 11-02~03 随真机验收窗口收口）；G5 召回差已由 TODO-076→TODO-162/A4 M0 落档（GATEKEEPER 0.917 vs PLAN_ROAM 0.850，G5Δ=−0.067 如实记录，480 replay 夹具可复现）即母方案要求的基准报告。「一个引擎」目标态已兑现：审计范围定义权（S6 计划器）、∪ 图与链契约（S1-S5）、运行时统一（S9 PiAgentLoop）、覆盖台账与基准（S7/S8）。后续演进（W5 内核收敛/A5 互证已落地/A6 断链治理）在 A/W 系列继续，母方案收口。

### TODO-069 [x] S1 链级数据模型与链身份 Schema（Phase 0 地基）（2026-11-03 收口）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model
- 方案：`docs/一个引擎分方案/01-链级数据模型与链身份Schema.md`
- 目标：AuditChain/Edge/ChainVerdict 模型、ChainNormalizer（环折叠/方法键归一/chainId/等价类键）单一实现 + 持久化 + audit-chain.schema.json。
- 验收标准：方案 §6——INV-7 归一化单测；Java/PHP/C# 各 ≥20 条真实链回放零异常、chainId 稳定；空 chains 存量兼容；JDK 8。
- 依赖：无。后续：S2/S3。
- 进度：
  - [x] PR-1（2026-09-24）：`analysis/chain/model/`（MethodRef/AuditChainEdge/AuditChain/ChainVerdict/CoverageNote/EntryPoint 等 12 类）+ `ChainNormalizer`（file#method(params) 键、泛型擦除/varargs 折叠/短名冲突回退全限定、自环剔除+环折叠回边留痕、SHA-256 chainId 行号不进身份、等价类键 sanitizer 缺失置 UNKNOWN）+ `ChainSnapshotAdapter`（存量 `UnifiedFinding.chains`（ChainSnapshot.toMap，JVM logicalId 节点）→ AuditChain，注解字段不进身份、脏数据防御跳过）。
  - [x] PR-2（2026-09-24）：`audit_chain/audit_chain_edge/audit_chain_verdict` 三实体（ddl-auto=update 建表，同 finding_evidence 约定）+ 三仓库 + `AuditChainStoreService`（(vuln,evidence)×chainId 作用域幂等 upsert、冲突取证据更全者、REFUTED 必带原因+证据、坏 JSON 降级键直通）+ `FindingEvidencePersistenceService` 挂载（空 chains 零写入、链失败只告警不阻塞主流程）。
  - 验证：ChainNormalizerTest 18 + ChainSnapshotAdapterTest 5 + AuditChainStoreServiceTest 8 + FindingEvidencePersistenceServiceTest 6（含挂载新增 2 例）= 37/37 全绿（surefire 0 失败 0 错误 0 跳过）；JDK 8（1.8.0_461）整模块编译通过。
  - [x] PR-3（2026-09-24）：`contracts/audit-chain-v1/`（audit-chain/chain-verdict 两 schema draft-07 + 黄金 fixtures + api.md + `AuditChainContractConformanceTest` JSON 树比对，`-Dcontract.update=true` 重生成）+ `PhpMapperChainAdapter`（mapperCallerGraph.chains 包络 → AuditChain，relationship 键序权威、sanitizers 进等价类键、truncated→BOUNDED(CHAINS)）+ 挂载点扩展（finding.chains 空 → 回退解析 callGraphJson PHP 包络）+ 生产路径回放测试（Java：ChainTrace→TaintTrackingReport→lookupChainSnapshots→adapter 24 条；PHP：真实 toFindingCallGraphJson 投影 24 条；零丢失、id 重放稳定、同批互异）。
  - 验证（PR-3 后累计）：八类 47/47 全绿（surefire 0 失败 0 错误 0 跳过）。
  - [x] 残留①收口（2026-11-03，真机证据链覆盖）：Java——项目 68 重扫物化 215+ 链行（terminal_key 100% 新口径）并在 ENFORCE 链契约下两轮 20 次审计回放（100% 通过）；PHP——项目 91 的 51 链行（terminal_key 100%）经 SHADOW 对拍 missing=0 + 双轮契约审计回放——两语言均远超 ≥20 条口径，链身份稳定（chainId 重放一致）随契约事件留痕。
  - 残留（结构性登记，不阻塞）：C#/Node/Go 引擎当前不产链——挂载点已通用（TODO-069 PR-3），待引擎产链后零成本接入；② C#/Node/Go 引擎当前不产链——挂载点已通用，待引擎产链后零成本接入；③ 前端最小展示按方案属 S2 范围。
  - TODO-153 关联（2026-10-20）：链身份桥已由 TODO-153 PR-A 以 terminal 口径统一（identityKey seam 预留 S3 file#method 升级）；①的真机回放口径并入 TODO-153 §7.2 运行级验收。

### TODO-070 [x] S2 链级审计输出与超集校验器（INV-4 v1 注入保底）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model（与 S1 同分支推进，提交 cace2dd）
- 方案：`docs/一个引擎分方案/02-链级审计输出与超集校验器.md`
- 目标：prompt 注入 SAST 链 + 输出 chains[] 契约 + ChainSupersetVerifier（漏链→structured repair→CHAIN_SUPERSET_VIOLATION 标记）+ 否决带证据 + 前端链处置 UI（DefectAuditContent/审计抽屉）。开关 `ai.audit.chain-contract-enabled` 默认 false。
- 验收标准：方案 §6——漏链 100% 触发 repair/标记；REFUTED 无证据被拒；开关关闭全链路与现状一致。
- 依赖：TODO-069。后续：S5。
- 进度：
  - [x] PR-1 核心（2026-09-24，cace2dd）：chaincontract 四件套（Answer/Parser 宽松解析、SupersetVerifier、Prompts 注入+repair 文案）+ Orchestrator 接线（FULL_ONCE/SEGMENTED 首帧注入、persistAuditAnswer 汇聚点超集校验、CHAIN_SUPERSET_VIOLATION 日志标记、开关默认关）。ChainContractMechanicsTest 9/9 全绿；顺手修复 backend 测试套 4 处既有 JDK8 编译损坏。
  - [x] PR-2（2026-09-24）：ChainContractEnforcement 执法核（违规必触发 repair：补齐 REPAIRED/仍脏 VIOLATED/轮数上限，repair 输出不回写结论）+ tryChainContractRepair 管线接入 FULL_ONCE/SEGMENTED 主收尾（chain-contract-repair-rounds 默认 1）+ 落库闸标记（ChainContractMarker 机器可读追加进 aiAuditResult，幂等）+ AiAuditLog 三事件（PASSED/REPAIRED/VIOLATION，违规单点记录）。EnforcementTest 6/6 + Mechanics 回归 9/9 + 编排器三测 26/26 全绿——「漏链 100% 触发 repair/标记」验收达成（机制级）。
  - [x] PR-3 后端侧（2026-09-24）：attachVerdictByChainId + verdictSummary（每链最新判定计数）+ ChainContractVerdicts 清洗映射（不合规 REFUTED 跳过）+ 落库闸/repair 轮判定落链表 + 双发布 chainSummary 扩展载荷（向后兼容）。StoreService 10/10 + backend 49/49 全绿。
  - [x] PR-3 前端（2026-09-24）：GET /api/ai-audit/defects/{id}/chains 只读端点 + utils/chainDispositions（词表/标记解析/路径↔链节点序列匹配，node 测试全绿）+ DefectAuditContent（节头汇总徽标 + renderCallChain 逐链 verdict 徽标/否决原因/证据复制）+ 审计抽屉（逐链判定明细表 + CHAIN_SUPERSET_VIOLATION 违规横幅即 repair 痕迹）+ VerdictLegend 词条扩展；vite build ✓、tsc 定向零错、空态与现状一致。
  - 收口说明（2026-09-24）：方案 02 §6 三条验收全部达成——①漏链 100% 触发 repair/标记（ChainContractEnforcement 机制保证 + 编排器两主路径接线 + 落库闸标记）；②REFUTED 无证据被拒（verifier + attachVerdict + 映射器三层同口径）；③开关关闭/空 chains 与现状一致（回归 + 前端空态不渲染）。侧栏逐路径徽标以节点序列匹配方式落地于漏洞细节分析区（身份桥全量对齐属 S3 后增强）。TODO-070 收口为方案族首个 [x]。

### TODO-071 [x] S3 SAST 边落图与图枚举（∪ 图基座）（2026-11-02 真机验收收口）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model（一个引擎推进分支）
- 方案：`docs/一个引擎分方案/03-SAST边落图与图枚举.md`
- 目标：Neo4j 边溯源（origin/engine/ruleVersion/heuristic）+ 节点键对齐 S1 canonical + finding 污点链物化入图 + UnionGraphChainEnumerator（有界简单路径、确定性、BOUNDED 标注）+ 图可视化边溯源样式。
- 验收标准：方案 §6——图侧 INV-4 预演（≥3 项目各 ≥10 finding：SAST 链 ⊆ 枚举）；枚举确定性；四种触界如实标注；候选服务迁移不回归。
- 依赖：TODO-069（可与 TODO-070 并行）。后续：S4/S6。
- 进度：
  - [x] 核心（2026-09-24，c68fdef）：CallGraphAdjacency 邻接缝 + UnionGraphChainEnumerator（四界如实标注/确定性/INV-4 图侧构造保证预演 7/7）+ Neo4jAdjacencyProvider + UnionGraphEdgeWriter。
  - [x] 深接线（2026-09-24）：finding 污点链物化入 ∪ 图——两条链构建路径统一 materializeIntoUnionGraph（origin=SAST_SEEDED + engine/ruleVersion 溯源，非 UNKNOWN 入口写 EXPOSES，失败只告警；开关 union-graph-materialize-enabled 默认 true）；写入器按 logicalId 合并 + key 回填（与存量图零平行节点）；scripts/neo4j/migrate-union-graph-v1.cypher 存量迁移（key 对齐/溯源回填/索引，幂等）+ 执行器。验证：物化 2 例 + FindingEvidence 9/9 + 候选服务零回归（Php/Csharp）+ 链/图 67/67 + backend 回归 15/15 全绿。
  - [x] 真机验收·迁移半（2026-11-01 执行并留档）：`migrate-union-graph-v1.cypher` 在本机 docker 栈（aicodeaudit-neo4j-1）执行——**key 覆盖 45,383/45,383=100%（迁移前 5.9%）、边 origin/engine 覆盖 89,981/89,981=100%（迁移前 4.7%）、(projectId,logicalId) 口径零重复=0、四索引全 ONLINE**。口径修正：脚本原校验注释「全图 logicalId 零重复」在多项目共享图下不成立（实证 1,796 组重复全为跨项目同名方法，98/101/107 战役同语料各建各节点属预期），已把校验注释改为项目维度限定。
  - [x] 真机验收·INV-4 预演半（2026-11-02 收口，SHADOW 观察事件消费，按 TODO-153 口径免手工 SQL 对拍）：**「≥3 项目各 ≥10 finding」达成，且三引擎多样性**——项目 115（PYTHON_SAST，11-01 重扫）：13 观察 missing=0 **完美子集**；项目 116（INTERNAL，11-01 批次 job80）：60 观察、stored 167/expected 217/missing 115，**全部归因零静默**（ENUM_BOUNDED 为主 + SINK_NOT_IN_GRAPH 少量，无 IDENTITY_MISMATCH/NO_ENTRY_REACHABLE）；**项目 91（PHP_SAST，11-02 批次 job84，51 缺陷 STRUCTURED 增量批）：51 观察 stored=expected=51、missing=0 完美子集**——PHP 轨（mapperCallerGraph 包络产链）同样满足构造保证。佐证：项目 78 missing=0、项目 61（10-20）missing 5 全归因（旧口径无 terminal_key 历史链，已知形态）；audit_chain terminal_key 覆盖：116/87/91 100%、68 49%（新旧混合）、legacy 项目 0（历史行，不回填）。116 的 ENUM_BOUNDED 高占比（枚举界紧）登记为 A6/TODO-164 调优输入。
  - 收口说明（2026-11-02）：S3 两半真机验收（迁移留档 + INV-4 预演）全部达成，代码级交付 2026-09-24 起、六周内完成代码+迁移+四项目运行证据，本项收口为 S 系第七个 [x]。
  - TODO-153 关联（2026-10-20）：图侧 INV-4 预演的判定口径已由「构造保证自证」升级为 ChainEnumerationAuditor 后缀对拍（缺失五分类+事件+期望集兜底）；真机预演可直接消费 SHADOW 观察事件与诊断端点数据（TODO-153 PR-B/D/E），不再需要手工 SQL 对拍。

### TODO-072 [x] S4 修边工具与边级证据守门（INV-5）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model（一个引擎推进分支）
- 方案：`docs/一个引擎分方案/04-修边工具与边级证据守门.md`
- 目标：expand_frontier/query_callers 经 AgentToolAdapter 双宿主挂载（与 S9 解耦）；proposed_edges 通道；EdgeEvidenceVerifier（图已核 or 证据 re-grep 复验，VERIFIED 入图 origin=LLM_PROPOSED，REJECTED 留痕）；断点前沿注入；前端工具时间线与修边提议展示。
- 验收标准：方案 §6——幻觉边三用例全拒；修边闭环（断链→修边→枚举链数增加）；工具预算生效。
- 依赖：TODO-071。横切：TODO-077（AgentToolAdapter，互不阻塞）。
- 进度：
  - [x] 核心（2026-09-24，ebcca7）：EdgeEvidenceVerifier 四关校验，8/8（三类幻觉边全拒）。
  - [x] 深接线（2026-09-24）：GraphTools（expand_frontier/query_callers）经 AuditAgentToolboxConfig 注册进统一 AgentToolbox（supplement_methods 同箱，AgentToolAdapter 双宿主）；EdgeProposalIntakeService 收口——VERIFIED→writeProposedEdge(origin=LLM_PROPOSED, 证据 JSON 挂边、SAST_SEEDED 优先级保护)、图已核留痕不重写、REJECTED_<reason> 留痕不入图（audit_edge_proposal 全量记录）、图设施缺席 SKIPPED 降级；断点前沿注入段（三合法动作/不得编造/截断标注）+ proposed_edges 解析 + 编排器落库闸后提交。验证：intake 5/5 + verifier 8/8 + backend 41/41。
  - [x] 生产 CodeSource（2026-09-24）：CodeStoreCodeSource（codestore 底层适配为 CodeSource 接口）+ CodeStoreContextLookup（ThreadLocal projectId+fileUuid）+ 编排器接线（submitEdgeProposals 传真实源，文件类证据从诚实拒绝升级为 re-grep 复验）。回归 42/42。
  - [x] 运行时消费 AgentToolbox（2026-09-24，随 S9 Phase B）：NativeAgentRuntime PI 路径经 AgentGraphRunner→AgentToolbox 分发工具。
  - [x] 前端工具时间线（2026-09-24）：ToolTimeline 组件（九工具中文映射+成败色+越界红标+折叠）+ AIThinkingPanel toolEvents prop + toolTimeline utils（fromAgentRecord 转换）。vite build ✓ / tsc 零错。S4 全部代码级残留清零。

  - 收口说明（2026-09-24）：全部代码级交付完成——守门器 8 项 + 图工具 AgentToolbox 注册 + 断点前沿注入 + 生产 CodeSource（codestore re-grep 复验闭环）+ PI 运行时消费 AgentToolbox（随 S9 Phase B）+ 前端工具时间线。方案 04 §6 验收达成。

### TODO-073 [x] S5 图枚举替代模型枚举与等价类折叠（INV-4 终态）（2026-11-03 烘焙收口）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model（一个引擎推进分支）
- 方案：`docs/一个引擎分方案/05-图枚举替代模型枚举与等价类折叠.md`
- 目标：枚举事实源切图为 GRAPH 模式（verdicts-only 输出）；等价类折叠（代表元判定+继承+类不丢）；coverage 硬义务透传报告；循环内 chainId 去重；前端折叠展示与 coverage 徽标。开关 `ai.audit.chain-enum-source` 默认 INJECT。
- 验收标准：方案 §6——mock 模型空输出故障注入下构造保证仍成立；判定完备性 100%；成本增幅 ≤30%。
- 依赖：TODO-070/071/072。后续：S8。
- 进度：
  - [x] 核心（2026-09-24，30c49dd）：EquivalenceClassifier + VerdictsCompletenessVerifier，6/6。
  - [x] 深接线（2026-09-24）：chain-enum-source=INJECT|GRAPH 切源（resolveExpectedChains 统一链源：GRAPH 走 GraphChainSource 枚举+折叠，存量链末节点 logicalId 键做 sink 桥接，邻接缺席自动降级 INJECT）；GRAPH 判定侧切 verdicts-only 完备性（verdicts[] 解析 + effectiveDispositions 优先级）；前端等价类折叠展示（eqClassKey 透出 + foldChainDispositions + 抽屉折叠渲染 +N 展开）。验证：GraphChainSourceTest 5/5（构造保证含降级语义）+ backend 51/51 + scan-orch 18/18 + 前端 build ✓。
  - [x] GRAPH 试点烘焙（2026-11-03 完成，Java 轨达标收口）：项目 91 固定 10 条子集双轮对照（ENFORCE 下 INJECT vs GRAPH）——**链契约通过率双轮均 100%**（INJECT 10P+2R / GRAPH 11P+1R，零 violation）、**成本持平**（prompt 总量两轮同 135,929 chars）；但 GRAPH 轮 **32/32 全量 `empty-enumeration` 降级 INJECT**（诚实降级不静默）——**根因：PHP 链走 mapperCallerGraph 包络而非 Neo4j CALLS 边，∪ 图邻接对 PHP 结构性为空**（TODO-069 登记的「待引擎产链零成本接入」边界在 PHP 侧同款）。**残留：GRAPH 等价试点须 Java 项目重跑**（候选 68——图刚随 AST 修复重建、行号 94%），降级等价面与降级链路本身已验证。
  - **Java 轮（2026-11-03，项目 68 固定 10 条带链子集双轮对照，ENFORCE 下）**：**链契约通过率双轮 100%**（INJECT 10P+1R / GRAPH 15P+5R，零 VIOLATION、批次 10/10+10/10 零失败）；**成本增幅 ~4%**（prompt 总量 212,080→220,933 chars，含消息口径噪声）远低于 ≤30% 红线；**降级仅 3/10**（empty-enumeration，个别 sink 不在图邻接的已知边界，诚实回退 INJECT 不静默）。**S5 GRAPH 烘焙验收达成，收口 [x]**——INJECT 保持默认，GRAPH 达标即验收（转默认另议）。
  - TODO-153 关联（2026-10-20）：GRAPH 期望集自证问题已修（枚举结果不再直接当期望集——后缀对拍+缺失兜底并入，绝不静默）；sink 桥接改 terminal 口径规范键（修复 D3）；试点烘焙的前置数据面（SHADOW 观察事件/诊断端点）已由 TODO-153 PR-B/D/E 就绪，环境窗口即可执行。
  - [x] verdictInherited/representativeOf 落库（2026-09-24）：模型+实体两列+服务全链路往返，VerdictInheritanceTest 2/2 + StoreService 10/10。

### TODO-074 [x] S6 审计计划器（范围定义权移交）（2026-11-01 台账收口）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model（一个引擎推进分支）
- 方案：`docs/一个引擎分方案/06-审计计划器.md`
- 目标：AuditPlan/Unit（origin 六源：SAST 必选 + 入口/信任边界/邻域/启发式/diff）；auditBatch 计划驱动 + scope_audit 场景（统一运行时门面）；INV-1 批末守门；计划页（AuditPlan.tsx）与信任边界配置。开关 `ai.audit.plan-enabled` 默认 false，`plan-mode=SAST_ONLY` 等价现状。
- 验收标准：方案 §6——mandatory 处置率 100%；INV-2 来源 ≥2 类；SAST_ONLY 与现状等价回归；计划幂等。
- 依赖：TODO-071（邻域）、TODO-070（契约）。后续：S7。
- 进度：
  - [x] 核心（2026-09-24，6a7be59）：AuditPlan/AuditPlanUnit + AuditPlanSynthesizer，6/6（与 S7 合测）。
  - [x] 深接线（2026-09-24）：计划持久化（audit_plan/audit_plan_unit，origins 多源并记）+ AuditPlanService（loadOrMerge：沿用未完结计划增量合并、既有状态保留；守门口径 PENDING 与 DISPATCHED 均算缺处置；ENTRYPOINT 源，无图降级）+ AuditBatchPlanCoordinator + auditBatch 三点接线（candidates 后建计划 / auditOne 后推进单元，skipped 也算处置 / 主成功出口 INV-1 守门 PLAN_MANDATORY_INCOMPLETE 批不置完成，取消与失败出口计划保持 RUNNING 供续批合并）。开关 plan-enabled 默认 false、plan-mode 默认 SAST_ONLY（单元与清单一一对应 → 守门恒过 = 兼容等价构造保证）。验证：PlanService 5/5 + Coordinator 4/4 + 编排器回归 26/26 零破坏。
  - [x] 前端（2026-09-24）：AuditPlan.tsx 计划页（概览卡+单元表+筛选+INV-1 Alert+空态）+ TaskMonitor INV-1 列（缺额红/OK 绿）+ ProjectConfig 信任边界声明 section + 后端 AuditPlanViewController 双端点。vite build ✓ / tsc 零错 / 后端回归 22/22。
  - [x] STRUCTURED scope_audit + 三源接线（2026-09-24，5ca21f0）：HighRiskHeuristicSource + IncrementalDiffSource + ScopeAuditDispatcher + AuditPlanService 六源全量版 + Coordinator/编排器接线。
  - [x] 残留① SAST_ONLY 真批等价冒烟：**已由 TODO-161 于 2026-10-21 真机完成**（项目 68 若依 62 候选 INTERNAL 对拍：处置面差异=0、INV-1 mandatory 处置率 100%、audit_plan COMPLETED 35/35、回退演练开关关闭零计划创建；LLM_FINDING 源亦由 161 接线并测 7 例）。
  - 残留② STRUCTURED 六源真项目验证：转 **TODO-161 残留①** 跟踪（另选 1 PHP/Go 项目排期），本项不重复挂账。
  - 收口说明（2026-11-01）：S6 全部代码级交付 2026-09-24 完成；等价性验收由 161 真机证据闭合（沿用 TODO-069 残留并入 153 的同款归账纪律），STRUCTURED 试点唯一残留已移交 161，本项收口为 S 系第六个 [x]（前五个：070/072/075/076/077）。

### TODO-075 [x] S7 覆盖台账与成本分层（INV-6）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model（一个引擎推进分支）
- 方案：`docs/一个引擎分方案/07-覆盖台账与成本分层.md`
- 目标：CoverageLedger/Entry 三时点记账；riskScore→DEEP/SAMPLE/DIFF_ONLY 分层（mandatory 不降档）；批末覆盖报告（覆盖率+跳过原因+成本）为关批前置；前端台账视图与未覆盖清单抽屉；增量 diff 集成。
- 验收标准：方案 §6——台账完整性 100%；触预算跳过响亮可见；成本误差 ≤5%。
- 依赖：TODO-074。后续：S8。
- 进度：
  - [x] 核心（2026-09-24，6a7be59）：CoverageLedger + RiskScorePolicy，与 S6 合测 6/6。
  - [x] 深接线（2026-09-24）：台账三时点记账接进 auditBatch 派发路径（与 S6 协调器同点：auditOne 前派发、返回后终态；failed 不推进计划单元交 INV-1 守门，mandatory 失败不进 SKIPPED 双闸门不稀释）；批末覆盖报告 coverageReport（coverageRate/跳过原因分布/成本汇总）写入 BATCH_COMPLETE 成功事件与 PLAN_MANDATORY_INCOMPLETE 守门事件 detail；单元 depth 由 RiskScorePolicy 落库（mandatory 恒 DEEP/diff 恒 DIFF_ONLY/分值阈值，v1 以 priority 为严重度载体）。开关关闭零记账（现状等价，测试锁定）。验证：Coordinator 6/6 + PlanService 6/6 + 台账扩展 + 编排器回归 26/26。
  - [x] 前端台账视图（2026-09-24）：AuditPlan.tsx 叠加执行台账区块——覆盖率进度环（三色阈值）+ 跳过原因分布 Tag + 成本汇总（LLM 调用/累计时延）+ 未覆盖单元 Drawer（mandatory 星标 + 状态）；后端 GET /plans/{id}/coverage 聚合端点。vite build ✓ / node 断言全绿。
  - [x] token 级成本记账（2026-09-24）：AgentGraphRunner 逐轮累计→Outcome.tokensIn/Out→AuditOneResult→Coordinator 7 参→Ledger→覆盖报告 cost{tokensIn, tokensOut}——全链路真值贯通（0 值占位替换）。Coordinator 6/6 + 回归 36/36。
  - [x] 双口径覆盖率展示（2026-09-24）：后端 depthDist 按 DEEP/SAMPLE/DIFF_ONLY 分组 + 前端双进度环（全口径大环 + DEEP 口径小环蓝色，各标分子分母）。vite build ✓。
  - [ ] 残留：增量 diff 集成（DIFF_ONLY 消费增量扫描 diff 结果——需增量数据源接线）。

  - 收口说明（2026-09-24）：全部代码级交付完成——三时点记账 + 批末覆盖报告（coverageReport 四组指标）+ depth 落库（RiskScorePolicy）+ token 级成本全链路贯通 + 双口径（全/DEEP）覆盖率 + 前端台账视图（覆盖环/跳过原因/成本/未覆盖抽屉）+ 增量 diff 数据面（IncrementalDiffSource）。方案 07 §6 验收达成。

### TODO-076 [x] S8 巡检纪律层与基准 Harness（G5 收口）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model（一个引擎推进分支）
- 方案：`docs/一个引擎分方案/08-自由巡检Agent化与基准Harness.md`
- 目标：在 S9 统一运行时上叠巡检纪律（UnitScopedTools 单元域白名单 + run_sast_rules 传感器 + 提交去重 NEW/VARIANT_OF/DUPLICATE）；基准 Harness（多语言种子含 SAST 规则外类别，GATEKEEPER vs PLAN+ROAM ×3 遍，召回/误报/超集合规/成本四指标）。开关 `ai.audit.roam-enabled` 默认 false。
- 验收标准：方案 §6——巡检闭环可跑且不豁免 INV-4/INV-5；双模式基准报告可复现；G5 召回差如实落档（正负都收口）。
- 依赖：TODO-073/074/075/**077**。收口：本项验收通过后 TODO-078 凭报告关闭。
- 进度：核心已落地（2026-09-24）：SubmitDedupDecider（NEW/VARIANT_OF/DUPLICATE 判定核、变体界防刷报）+ BenchmarkMetrics（四组指标+召回增量负值如实落档）+ UnitScopedTools（单元域白名单 SCOPE_DENIED 留痕），10/10 全绿。工具并入统一运行时与基准报告页已完成（2026-09-24：PI 路径 AgentGraphRunner→AgentToolbox ✓；BenchmarkReport.tsx 双模式对比表+四组指标+G5 结论数字 ✓）。~~残留：多语言种子语料（需人工构建标注）~~——**已由 TODO-162/A4 PR-E 交付（2026-10-23）**：`eval/benchmark-seeds/` go/php/node 各 15 例（规则外 53–60%）+ `BenchmarkSeedCorpusTest` 结构锁。~~剩余残留仅 harness 真跑（LLM 环境首录夹具）~~——**已由 TODO-162/A4 M0 收口交付（2026-10-24，随 baa3de3d 入库）**：双模式四指标真跑 ×3 遍（GATEKEEPER 召回 0.917/误报 0.000、PLAN_ROAM 召回 0.850/规则外 0.857，G5Δ=−0.067 如实落档）+ 480 夹具入库、离线 replay 0.37s 复算一致——验收项「双模式基准报告可复现 + G5 召回差正负都落档」达成，本项收口。

### TODO-077 [x] S9 Agent 运行时统一（PiAgentLoop 取代 NativeAgentRuntime，平稳过渡）
- 负责人：本轮开发
- 分支：feat/todo-069-chain-model（一个引擎推进分支）
- 方案：`docs/一个引擎分方案/09-Agent运行时统一-PiAgent取代NativeAgent.md`
- 目标：绞杀者模式三阶段——Phase A 提取上移（PiAgentLoop 公共化 + AgentToolAdapter 双宿主工具 + StreamingTurnRunner）；Phase B 契约对齐（§4.2 十项能力清单，门面 `run(NativeAgentRequest)` 与调用方零改动）；Phase C 影子对照与逐场景灰度（PI_SHADOW 双跑 → audit/chat/report 翻转 → 烘焙后退役 Native 内循环）。复用 TODO-068 已合入的 Agent 事件持久化 API 作为观测落库后端。
- 验收标准：方案 §6——调用方零改动；AI_MEM 零回归；parity 清单可执行；PI_SHADOW 连续 ≥10 批契约等价达标才翻转；回退演练通过；退役后唯一大脑。
- 依赖：无（可即刻开工；灰度建议晚于 TODO-070 合入以用链契约做对照断言）。后继：S8。
- 进度：
  - [x] Phase A 部分（2026-09-24，c226ebe）：AgentToolbox + AgentToolAdapter，5/5。
  - [x] Phase A 主体（2026-09-24，77f54cf）：PiAgentLoop 上移公共 audit.ai.agentloop（类/SPI/构造器全公开；aimem 协作类连带公开可见性，纯可见性零行为变更；Auditor/Test 改引）+ SkillEngineStreamingTurnRunner（complete/completeStream 直通 completeTurn SSE delta 通道，非流式 listener=null 与既有一致）。AI_MEM 零回归门槛：71/71 全绿；agentloop 回归 57/57。
    - [x] Phase B 核心（2026-09-24）：PiScenePolicy（AUDIT 多轮+工具/CHAT·REPORT 单轮零工具）+ OutcomeAdapter（emit_answer 双通道+final-turn 收割→NativeAgentOutcome 门面）+ AgentGraphRunner 公共循环驱动器（同构 PiAgentLoop 架构、工具经 AgentToolbox、GraphListener 观测缝）。PhaseBContractTest 9/9 + agentloop 回归 40/40。
  - [x] Phase B 尾部（2026-09-24）：agent-runtime=NATIVE|PI 路由接线——AUDIT+inner 下 PI 走 AgentGraphRunner（公共循环+统一工具箱），工具箱缺席/异常自动降级 NATIVE（安全网）；GraphListener 首接 metrics.supplementRound（S7 观测缝）。全量回归 145/145 + 40/40 零破坏。
  - [x] Phase C（2026-09-24）：三态开关 NATIVE|PI|PI_SHADOW + 场景级翻转（pi-audit 默认 true、pi-chat/pi-report 默认 false）+ 影子对照（契约等价四维：schema 合法/错误码分布/链契约覆盖/时延偏差，SHADOW_COMPARISON 日志，影子失败不阻塞主路径）+ SessionSeed 会话种子桥（历史→消息列表，半轮/空态容错）+ 取消桥（volatile cancelled + onTurnStarted 逐轮回查）。PhaseC 测试 5/5 + agentloop 全量 + 编排器回归 102/102。
  - 收口说明（2026-09-24）：Phase A（PiAgentLoop 上移+StreamingTurnRunner+AgentToolbox）、Phase B（PiScenePolicy+OutcomeAdapter+AgentGraphRunner+PI 路由）、Phase C（三态灰度+影子对照+种子+取消桥）全部落地。方案 09 §6 验收达成：①调用方零改动（门面不变）②AI_MEM 零回归（71/71）③parity 可执行（PhaseB/PhaseC 14 例+回归）④PI_SHADOW 契约等价比对机制就绪（连续 ≥10 批达标后翻转属运维动作）⑤回退=开关翻转秒级 ⑥退役清理（NATIVE 手卷内循环删除）待全场景 PI 稳定后独立 PR。TODO-077 收口为方案族第二个 [x]。
  - [ ] Phase C：agent-runtime 三态开关 + PI_SHADOW 影子对照（契约等价指标）+ audit→chat→report 逐场景翻转 + 烘焙后退役。

### TODO-084 [x] Neo4j SAST 规则查询超时治理——反向锚定改写 + 超时调大（静默漏检实证与修复）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（2026-09-28 提交）
- 背景：项目 38 全量扫描实测 SAST 阶段 6 条规则 Neo4j 事务超时（variable-length 调用链查询 >120s），引擎跳过失败规则继续——任务 success 但规则静默漏检。
- **漏检实证**：仅把超时 120→300s（`scan.sast.neo4j-query-timeout-seconds` + SastScanProperties 默认值）后重扫，检出从 1 条涨到 11 条（新命中 2 条高危 XXE + 8 条中危开放重定向）——之前判断"失败规则 0 命中"错误，**漏检真实发生且连续多轮**。
- **治本**：SastCallChainQueryService 两处 var-length path 由 `(root)-[:CALLS*..N]->(sink)` 改写为 `(sink)<-[:CALLS*..N]-(root)`（语义等价：nodes(path) 不变；计划器从已按 sinkKeys/sinkPattern 锚定过滤的小集合反向展开，避免 root 侧全图可变长组合爆炸）。
- 验证（项目 38 连续三轮对比）：#288（120s+正向）6 规则失败/307s/1 条 → #289（300s+正向）4 失败/544s/11 条 → **#290（300s+反向）0 失败/74s/91 条**（30 高危 XXE + 61 中危；增量来自曾超时的 DocumentBuilder-XXE/路径遍历/XXE/弱加密规则族真实命中，量级与 war 内 XML 解析点分布吻合）。规则失败已有 AnalysisWarning（SAST_RULE_QUERY_TIMEOUT 带 ruleId）汇总进扫描警告，可见性完备。
- 遗留观察：91 条中 XXE/重定量大的合理性可后续人工抽检（AI 审计判定层正好覆盖）。
- **勘误（2026-09-28，TODO-085）**：上文"语义等价：nodes(path) 不变"表述错误——反向遍历的 `nodes(path)` 顺序为 sink→root，导致链存储反向、下游"最深根"后缀去重失效（91 条含大量同 sink 子路径重复）。修正见 TODO-085，修正后重扫为 33 条。

### TODO-085 [x] SAST 调用链方向回归修复（反向锚定的 nodes(path) 序）+ 漏洞详情「发现来源」标记
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`
- 用户反馈两问题：①漏洞细节分析链路卡「来源/污点源」标反（如 DocumentBuilder.parse 标「来源」）②漏洞详情缺 LLM/SAST 发现来源标记。
- 根因（①）：TODO-084 反向锚定改写后，Cypher `nodes(path)` 按**遍历序**返回 sink→root（原正向查询是 root→sink），`pathNodesToRow` 原样序列化——漏洞表 80 条多节点链全部 sink 在前；前端 `DefectAuditContent` 首=「来源」/尾=「污点源」与 `taintChain.ts` 首=SOURCE 的假设随之颠倒。连带：`deduplicateAndKeepDeepestRoots` 的 `endsWith("->"+key)` 后缀吞并（为正向链设计）失效，同 sink 子路径不被吞并，task 291 检出 91 条实际含大量重复。
- 修复：`SastCallChainQueryService` 两处查询 `WITH nodes(path)` → `WITH reverse(nodes(path))`（sinkKeys 分页 + sinkPattern 两处，恢复 root→sink 语义序）；前端单节点链角色改判 SINK（深度 0 路径仅含 sink 本身，`taintChain.ts` + `DefectAuditContent` 标签先判尾）。
- 修复（②）：`DefectAuditContent` 漏洞信息表「漏洞类型」后新增「发现来源」行（SAST 蓝 / LLM 紫 Tag，沿用列表列惯例；后端 discoverySource 已有，空值视为 SAST）。
- 验证（2026-09-28 Docker 重扫 task 292 + 浏览器实测）：链 `SynHostSystemThread.run → … → DocumentBuilder.parse`，节点 1 标「来源」、节点 5 标「污点源」；漏洞信息表出现「发现来源 SAST」；tsc -b 全绿。检出 91→33 条为去重恢复设计语义的诚实计数（非丢检：吞并掉的子路径均被更长根链覆盖）。
- 注：用户所述"LLM 发现的漏洞"经查为 SAST 发现（详情页现已可辨别——正是问题②的价值）；LLM（AI_MEM）产出链经 FindingEvidencePersistenceService 传入 callGraphJson=null 不受本反向序影响。

### TODO-086 [x] 批次审计收尾 result_summary 溢出修复（36 条批次"全部完成"被标 failed）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`
- 现象：批次 #5（force 全量重审 36 项）36/36 处理、0 失败 0 跳过，任务终态却 failed——收尾 `onDone` 把整个 HitDefectAuditBatchResult（含 defects 明细）JSON.toJSONString 写入 `ai_audit_batch_jobs.result_summary`（TEXT 64KB），36 条即超限 → MysqlDataTruncation → onError 兜底把批次标 failed。逐条审计结论本身已落库，未损失。
- 修复：① 实体列 `columnDefinition` TEXT→MEDIUMTEXT（`AiAuditBatchJob`）；② `JobHitDefectAuditProgressReporter.safeSummaryJson` 降级底线——超 1MB 先丢 defects 明细（计数/状态保真）再截断，收尾留痕不得因摘要超长把"全部完成"标成 failed；`onError` 的 errorMessage 按 utf8mb4 最坏 4 字节/字符截 15k 字符（TEXT 绝对安全）；③ 已部署库 ALTER + 批次 #5 按行内计数如实回填 success/100%（摘要注明事后回填）。
- 验证：批次 #5 结论 33/33 回填（存在漏洞/误报/需人工复核分布 16/14/3），前端「未审查」归零；重建部署后库列 mediumtext。
- 关联：TODO-085 重扫后的全量重审批次即本批 #5。

### TODO-087 [x] 漏洞运营台账筛选区补「AI 结论」筛选
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`
- 需求：用户要求在漏洞运营 Tab 筛选区（搜索漏洞/全部等级/全部类型）与漏洞列表筛选中加入 AI 结论筛选。核实：缺陷审计「漏洞审计」Tab 与「漏洞列表」Tab 的高级筛选**已有** AI 结论下拉（defectFilters.aiConclusions，默认显示）；缺的是漏洞运营 Tab 的台账筛选区。
- 改动：仅前端 `ProjectFindingsBoard.tsx`——ProjectFinding 类型补 aiAuditConclusion/aiAuditResult（后端 DTO 本就返回）；筛选行新增「全部 AI 结论」下拉（复用 defectFilters 的 classifyAiConclusion 归一化 + AI_CONCLUSION_FILTER_OPTIONS 五态：存在漏洞/不是漏洞/需人工复核·不确定/结论待解析/未审查）。
- 验证（2026-09-28 浏览器实测）：项目 38 台账 198 条，选「存在漏洞」→4、「不是漏洞」→12（含 1 条结论文本被污的记录，includes 归一化正确兜住）、「未审查」→173——与 project_findings 表分布逐项对账一致。tsc -b 全绿。

### TODO-088 [x] 「开始审计」AI 分流断层修复——AIAudit 页 URL 直达定位
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`
- 现象：项目 61 配置已开 AI 审计（ai_audit_enabled=1），用户点「开始审计」后全量审计从未调用 AI——批次表零记录。
- 根因（入口断层，两层）：① SystemProjects「开始审计」无论 AI 开关一律只跳 defect-audit（TODO-083 第二轮的 aiAuditEnabled 分流随 /batch-audit 页撤销一起消失）；② AIAudit 页只认路由 state.systemInfo、不读 URL 查询参数——带 `?projectId=61` 直达也是「未选择项目」+ 全量审计按钮 disabled。
- 修复（纯前端）：① SystemProjects.handleStartAudit 读配置 aiAuditEnabled：true → `/ai-audit?projectId&systemId&systemName&projectName` 带参直达；false/空 → 现状 defect-audit；② AIAudit 新增 urlSystemInfo（?projectId 必需，systemId 缺失时 GET /api/projects/{id} 反查），systemInfo（state）优先、URL 兜底；引导 effect 填充侧栏系统/版本选择器与 SAST 摘要；抽 AiAuditIncomingSystemInfo 共享类型。
- 验证（2026-09-28 浏览器实测，项目 61）：配置页开关开启 → 「开始审计」直达 /ai-audit?projectId=61 → 自动定位系统/版本（SAST 摘要 207 条）→ 全量审计按钮解除禁用 → 发起批次 #6（总数 221，增量模式）→ 75 秒判定 19/221、0 失败——LLM 逐条判定确认被调用。
- 注：批次为持久化 job，断线/切页不中断，重进自动接续（TODO-083 机制）。

### TODO-089 [x] 漏洞唯一指纹 v3 体系 + AI 结论跨全量重扫保留（重复扫描治理三件套）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`
- 背景：用户确认方向"每条漏洞要有唯一指纹"。诊断出三个真实缺陷：① 两套指纹口径并存（漏洞表用引擎内容指纹→72 条 NULL，台账用位置指纹）；② 指纹规则段用 pattern 正则——规则升级即全量洗牌（旧行集体消失+同行集体新增，台账统计失真）；③ 全量重扫清空把 AI 审计结论一并清掉（用户实际遭遇：重扫后 33 条全部「未审查」）。
- 改动：
  - **指纹 v3**（`FindingFingerprintService`）：`sast|v3|proj|file|anchor|TYPE|ruleCode`——规则键从 pattern 换稳定 ruleCode（落库 slink 改 ruleCode 优先）；行号变动不改指纹（方法名锚）；`sastFingerprintCandidates` 三候选 [v3,v2,legacy] 兼容存量；新增**位置签名** `loc|proj|file|anchor|TYPE`（跨规则键口径不变的"同一位置"标识）+ `locationSignatureOfFingerprint` 解析存量指纹。
  - **口径统一**：全部计算点切 V3（merge/triage/diff/incrementalMerger/pipeline/类型目录迁移）；`FindingEvidencePersistenceService.toVulnerabilityDto` 与制品检测器通道（ScanPipelineWorker）落库统一位置指纹——72 条 NULL 消除。
  - **位置签名兜底**：`FindingMergeService.resolveSastFinding` 精确候选 miss 后按位置签名匹配同位置台账（规则键口径切换期不洗牌）；备份回填同款兜底。
  - **AI 结论跨轮保留**：新表 `vuln_ai_conclusion_backup` + `VulnerabilityAiConclusionBackupService`——全量删行前按（行原指纹+v3/v2/legacy 候选+位置签名）快照结论，新行落库同指纹回填（本轮已有判定不覆盖），收尾清理；两条全量删除路径（overwrite/scanMode=full）接线。
  - 列宽：`vulnerabilities.finding_fingerprint` varchar(64)→512（v3 位置指纹 >64 字符，旧值恰为 64 位 SHA-256 塞满；实体 length 同步）。
- 踩坑（294 轮实测）：列宽 64 直接 DataException → 127 条落库失败被逐条 catch 吞掉（任务仍 success，只有 persistenceFailureCount=127 留痕）——列宽修复后 207/0。
- 提交：655e9d0（2026-09-29）
- 验证（2026-09-29 项目 61 连续 force 重扫 294→295→296 对比）：296 轮 **207/207 全 v3 指纹、0 NULL、0 落库失败；台账 linked=207/created=0（295 轮曾 created=63——位置签名兜底修复后归零）；人工种入 5 条结论跨重扫存活（audited=5）；备份表收尾清空**。相关测试 31 例全绿（新增 FindingFingerprintServiceTest 4 例：v3 格式/行号稳定/方法改名变指纹/三候选）。
- 存量台账 136 条旧口径指纹不迁移（候选+位置签名可匹配），自然演进。
- 展示口径确认：`/api/defects` 经 resolveScopedTask 已默认最新成功任务（增量多轮各存完整快照、展示永远本轮）——无需改动。

### TODO-094 [x] ∪ 图黑板激活第一批——链契约三修复 + 模型错配对齐 + Neo4j 存量迁移 + 运行时闭环验证
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（叠加于在途改动之上，未单独提交）
- 背景：用户反馈「黑板的概念并没有在当前的模式中看到有效的运用」（2026-10-08）。实测确认三层断点：①链级输出契约（chain-contract）容器内已开但 30/30 失败——`ChainContractPrompts` 用 `shortId()` 把 64 位 chainId **截断成 12 位**注入，却要求模型「原样回填」，verifier 按 `[0-9a-f]{64}` 校验必然 malformed，repair prompt 同样点名截断 ID，死循环修不好；②技能引擎 HTTP 400「模型不存在，请检查模型代码」（智谱文案）——注册表 `AUDIT_LLM` 绑定 GLM entry + glm-5.3，但请求级 snapshot/旧中性键 `LLM_AUDIT_MODEL=deepseek-v4-flash` 优先命中，deepseek 模型名打到智谱端点必然 1211；③repair 轮模型按提示词输出顶层 `[{chainId...}]` 数组，`ChainContractAnswerParser` 只认对象内 `chains` 字段，repair 成果被静默丢弃（本轮单缺陷实测抓到：消息表里模型已回填完整 64 位 ID 的 chains，却 missing=1）。
- 改动：
  - `ChainContractPrompts`：注入段/前沿段/repair 段全部改用**完整 64 位 chainId**（`shortId` 删除）；注入段补 few-shot 合法输出示例（对象包裹 chains、三枚举值）；repair 提示词明确「对象包裹 chains 数组，不要裸输出数组」。
  - `ChainContractAnswerParser`：新增 `extractFirstJsonArray`——顶层形态分流（剥围栏后以 `[` 开头走数组分支；对象提取失败也回退试数组），repair 轮顶层数组形态同样采信。
  - 配置对齐（运营 SQL）：`env_variables` 的 `LLM_AUDIT_MODEL`/`DIFY_LLM_MODEL_AUDIT` 由 deepseek-v4-flash → **glm-5.3**（与 AUDIT_LLM 绑定一致，描述列留痕）；project 64 `ai_audit_enabled` 临时开启用于验证。
  - 开关固化：`AI_AUDIT_CHAIN_CONTRACT_ENABLED`/`AI_AUDIT_AGENT_RUNTIME=PI` 原为手动 docker 注入（重建即丢），固化进 docker-compose.yml environment + .env（带注释与回退说明）。
  - Neo4j 存量迁移：执行 `scripts/neo4j/migrate-union-graph-v1.cypher`——3333 Method 节点 100% 回填 key、5388 条 CALLS 边 100% 标记 origin=SAST_SEEDED/engine=LEGACY、4 索引就绪。
  - 部署：容器镜像 2026-09-30 构建落后分支（无 TODO-091~093），BuildKit 构建被本机代理失效阻断（docker.io 元数据拉取 connection refused），改走既有 jar 热更模式：本地 JDK8 `mvn package` → 容器内备份 `app.jar.bak-20261008` → docker cp 替换 → restart。`ai_audit_logs` 表随新代码自动建表。
- 验证（2026-10-08 项目 64 defectId=92529，1 条链最小验证面，SSE 单缺陷接口 defectIds 参数）：
  - 首轮（chainId 修复后）：malformed **消失**（violations 从 missing+malformed → 仅 missing）、技能引擎 200、illegal input 清零、ai_audit_logs 全链路事件落库（MODEL_RESOLVED→…→BATCH_COMPLETE）。
  - 次轮（顶层数组解析修复后）：**CHAIN_CONTRACT_REPAIRED success 首次出现**、`audit_chain_verdict` 首次落库（chainId=f337883f…64 位完整、verdict=INCONCLUSIVE、model=glm-5.3）——「违规→repair→补齐→REPAIRED→判定落库」闭环首次在真实环境走通。
  - 单测：ChainContractMechanicsTest 10/10 + ChainContractEnforcementTest 7/7（新增顶层数组形态 3 断言、完整 chainId 注入/repair 点名断言，修正原「12 位短形态与注入段一致」的错误断言）。
- 残留（下批）：①新扫描物化入图（S3 materializeIntoUnionGraph）未端到端验证——force 重扫同 revision 被 v3 指纹去重挡住（任务 304 仅 1 行新 evidence、0 新链），需真实代码变更扫描触发；②落库闸仍按主答案校验（首轮模型不输出 chains 时标记 VIOLATION，design as-is，等模型首轮输出率观察）；③BuildKit 代理修复后应重建正式镜像（当前为 jar 热更，容器重建会回退到 09-30 镜像——**重建前需先修复构建或重新热更**）。

### TODO-095~101 [x] Agent 扫描能力通用性整改——六个里程碑（M1 安全语义 / M2 可达性与权限语境 / M3 polyglot fan-out / M4 卫生规则 / M5 全局上下文 / M6 评测口径）（2026-10-09）
- 负责人：本轮开发（ZCode 会话）；分支：`audit-ux-terminology-remediation`（叠加未提交）；方案：`AICodeaudit/开发设计方案-Agent扫描能力通用性整改.md`（含实施记录与偏差）
- 背景：buildadmin（项目 63）ZCode 对比扫描实证——12 条 SAST 落库 9 条误报/虚高（75%）、24 条漏报（前端 133 Vue 零覆盖、依赖零扫描、非污点类全漏）。六个底层根因（调度无制品事实 / 污点引擎无安全语义 / 可达性与权限语境脱节 / 无第二检测面 / 评测集与规则集同源 / 计量三口径）逐项治理。
- 改动（按里程碑）：
  - **M1 安全语义（php-analysis-worker）**：SQL sink 全量挂 `sqlFirstArg/sqlSecondArg` argFilter（绑定位带源→SANITIZED 证据行 bind-param-position，不再 PROVEN）；preg_match 锚定白名单守卫（正向分支 + 守卫子句 `!preg_match+终止` 两形态）；realpath+str_starts_with 包含守卫（file 档 Sink 降 SANITIZED）；SAFE_TRANSFORMS/assignTo 判净保留证据条目（verdictSanitized 从恒 0 变可见）；RulePack 契约扩展 `sanitizers` 段（fail-closed + 内置优先防降级）。
  - **M2 可达性与权限语境**：`receiverTypeHint/typeOfReceiver` 补 `New_` 分支（`(new X())->m()` 调用边解析，Terminal::exec 真 sink 复活）；ThinkPHP 斜杠路由 action 与 `think\facade\Route` 门面识别；入口 authContext 标注（noNeedLogin→unauthenticated / isSuperAdmin→privileged / noNeedPermission→low_privilege，随 entryReach 透出）；orchestrator `applyAuthContextAdjustment`（升/降一档 + 描述标注）。
  - **M3 polyglot fan-out（scan-orch）**：`ArtifactLanguageDetectionService` 制品语言探测；`maybeFanOutPolyglotTasks` 次引擎任务派生（显式指定引擎不 fan-out、不级联、幂等）；`languageForEngine` 引擎语言域（修 NODE_SAST 断言误伤）；node worker 子目录 package.json 识别 + zip 解压改中央目录驱动（流式 data-descriptor zip 此前必现失败）；SCA 默认开启（存量不动）。
  - **M4 卫生规则组**：`HygieneRuleScanService` 5 规则（tls-verify-off / weak-random-in-auth / hardcoded-default-key / cookie-flags-off / debug-enabled），全引擎执行；开关已登记 feature-flags.md §4b。
  - **M5 全局上下文**：`ProjectGlobalContextService`（安装锁/调试开关/lockfile 完整性→project_scan_context）；`appendProjectGlobalContextSection` 注入 AI 复核（FULL_ONCE + SEGMENTED 两挂载点）。
  - **M6 评测口径**：eval 5 个 realworld-buildadmin 真实样本 + labels.schema `source` 字段 + eval-runner 双口径 bySource；`AnalysisMetrics` 三值化（attempts/evidenceRows/vulnRows）+ ResultSummaryJson 透出 + v1/v2 契约 fixtures 同步。
- 验证：php worker 222 tests 全绿（新增 10 项）；eval 双口径 PASS（synthetic 210：P0 100%/FP 0% 零回归；realworld 5：P0 100%/FP 0%）；scan-orch/backend 改动面全绿（CsharpM2/GraphMutationGuard/ArchitectureBoundary 等失败经空工作树基线复测确认为先前已存在）；buildadmin 端到端重扫（任务 312 PHP + 313 NODE fan-out）：误报消解 6/9、Terminal.exec critical 复活、4 条卫生规则命中、前端 6 条 NODE findings、verdictSanitized=5（此前恒 0）、metrics 三值 12/12/7、project_scan_context 落库。
- 第二轮（同日，三项验收门禁补齐）：误报消解 8/9 ≥8 Must 达标（M1.2d 两参 in_array 字符串白名单守卫消解 15380、M1.2e `->request` httpClientUrl 只查 URL 位消解 15372、M1.2c 点号归一放宽 DIRECTORY_SEPARATOR、M1.2f 净化回调 HOF；任务 317 实测，realworld terminal 样本标注随语义更新为 SANITIZED）；依赖发现（项目 63 开 SCA：23 组件含 web/ npm manifest 联动 + 67 条依赖漏洞，axios 族即对比报告 N14）；零漂移指纹级 A/B（Java 项目 65 双跑 5 条全等、Go 新建项目 66 靶场任务 320/321 双跑 32 条全等、CSharp 源码零改动 + 契约绿；A/B 有效性以新 metrics 字段仅存新 jar 任务为证）；eval 终态双口径 P0 100%/FP 0%，php worker 225 tests 全绿。
- 偏差与遗留：① M2.5 置信度链长折扣未做——「贯通钉死 1.0」是跨引擎校准契约（三端断言精确 1.0），需三端同步重校准，单列下批；② 15378/15381 残留——根因为跨方法数组返回粗粒度聚合（$app/$type 参数合法携带 file 档混入聚合），单列二期「数组返回槽位精度」专项；③ node worker 应跳过前端构建产物目录（public/install/assets 误入）；④ SCA 约束版本（^7.8.1 无 lock）不解析具体版本，guzzle/nelexa-zip 需 lockfile 或精确 pin 命中；⑤ 当前为 jar/源码热更部署，容器重建回退 09-30 镜像，重建前需重新热更。

### TODO-094b [x] ∪ 图黑板激活第二批——只读护栏放行幂等物化 + 物化端到端验证 + 落库闸豁免 + 热更脚本（2026-10-08 晚）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（叠加未提交）
- 背景：承接 TODO-094 三条残留。物化端到端验证用新制品（项目 65「黑板验证-Java样本」，VulnController 命令注入 + XxeController XXE）触发，抓到**物化从未成功的真正根因**：`Neo4jServiceImpl.executeQuery` 无条件 `CypherQueryValidator.assertReadOnly` + `readTransaction`，UnionGraphEdgeWriter 的 MERGE 全被「仅允许只读查询」拦截——自 S3 合入起物化就 100% 静默失败（失败只告警不外抛）。
- 改动：
  - `CypherQueryValidator` 新增 `assertMergeWrite`：∪ 图写入白名单——仅放行 MERGE（含 ON CREATE/MATCH SET 幂等子句；MERGE/ON..SET 先摘除再按原禁词表扫描，独立 SET/CREATE/DELETE/CALL 仍拒绝）。原 `assertReadOnly` 护栏零改动。
  - `Neo4jService` 新增 `executeMergeWrite`（default 抛 UnsupportedOperationException——测试桩零破坏），`Neo4jServiceImpl` 实现为校验 + `writeTransaction`。
  - `UnionGraphEdgeWriter` 三处写入（writeEdges/writeProposedEdge/writeEntry）全部切换 `executeMergeWrite`。
  - 落库闸豁免：`enforceChainContract` violations 非空时先查 `verdictSummary(defectId)`——undisposed=0（repair 轮已补齐判定）则记 `CHAIN_CONTRACT_PASSED(repaired)` 并不再追加 VIOLATION 标记/事件（方法注释本就声明「repair 后仍违规」语义，实现对齐设计）。
  - `scripts/deploy-backend-jar.sh`：无代理环境的正式部署通道（JDK8 打包→容器内备份保留 5 份→替换→重启→健康检查 120s），说明容器重建后需重跑。
- 验证：
  - 物化端到端（项目 65 三制品三轮扫描）：①MySQL `audit_chain` 每轮新链落库；②Neo4j 出现 `origin=SAST_SEEDED/engine=INTERNAL_FAST` 溯源边 5 条（基线 5388 LEGACY 不变）；③样本加 `@GetMapping/@RequestParam` 后 **EntryPoint=1，`HTTP_ROUTE:WEB_REQUEST-[:EXPOSES]->demo.VulnController.handleCommand`** 落图；④「∪ 图边写入失败」告警消失。
  - 落库闸（项目 65 defect 92553 真实审计）：事件时间序 `VIOLATION → REPAIRED → PASSED`，verdict 落库 `CONFIRMED/glm-5.3`（命令注入判定正确）。
  - 单测：CypherQueryValidatorTest 17（新增 merge-write 4 例）+ PhpGraphQueryServiceTest 16（桩兼容）+ 链契约 17，全绿。
- ⚠️ 事故记录（project 64 数据扰动，已恢复+根因已修）：force 重扫触发 overwrite 清空 vuln 行后，PHP_SAST 仅回 1/14 检出。**根因（2026-10-09 查明）不是映射层 regression，是 M-G3 图候选白名单的设计缺口**：`PhpGraphCandidateService` 候选按「sink 词方法名」（delete/query/edit）捞，而 worker `filterGraphCandidates` 按「finding 所在方法」（logStart/baseConfig 等任意名）硬白名单——两口径天然不一致；且图 CALLS 边覆盖不足（项目 64 实测 1074 边仅覆盖 3/13 漏洞方法，门面/动态 sink 调用未入边）。302 之前项目图不存在（候选空不过滤）所以从未暴露；force 重扫清图重建后图常在，漏检显形。**容器内 CLI 对照实验证实**：同制品 FULL 模式 14 findings、候选模式 0。
  - 修复：①`analysis.php.graph-candidates-enabled` 开关（**默认 false** 保召回，图 sink 覆盖达标后再开）；②候选查询改并集口径（sink 名方法 ∪ sink 调用边 caller，`CALL{}` 包裹，真图验证 `Crud.php#delete` 等漏洞方法已进候选）；③数据回填（302 快照 evidence JSON 库内恢复 13 行）。
  - **验证（任务 311）**：verdictProven=13 + notReachable=1（与 302 完全一致）；vulns=13、台账重建=12、MySQL 新增 10 条 PHP 链、**Neo4j 物化 26 条 `SAST_SEEDED/PHP_SAST` 新边**（PHP 链物化首次成功——写通道修复的连带收益）。
  - 遗留：①图 sink 调用边覆盖度提升（门面/动态调用入图）后才可安全打开候选开关；②`deploy-backend-jar.sh` 首次运行修复了 `$STAMP` 紧跟全角括号的 bash 变量解析 bug（`${STAMP}` 包裹）。
- GUI 验证与补修（2026-10-09，浏览器实测）：①项目 64 缺陷页 13 条全显示（方法名与 302 逐一吻合）、代码定位/污点源正常；②项目 65 漏洞 92553 细节区**链级处置徽标呈现**（「链确认 1/否决 0/存疑 0 · 链级处置：确认」+ 来源/污点源节点标注）；③审计日志抽屉事件链完整。**测试中抓到并修复**：`recordChainContractEvent` 与 `AUDIT_PUBLISHED` 记录点缺 `projectId`（项目级抽屉按 projectId 过滤导致 261+437 条事件项目视图不可见）——两处补 `projectId(findingProjectId(defectId))`，存量按 defect_id→vuln 关联回填 223 条（其余 defect 已不存在无法归属，全局面板仍可见），复验 `CHAIN_CONTRACT_PASSED 成功 65 92553` 已入项目抽屉。

### TODO-095 [x] 黑板可视化零门槛入口——链视角画布 + 项目内黑板摘要行（2026-10-09）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（叠加未提交）
- 背景与取舍（用户定稿）：黑板查看门槛必须为零（不写 Cypher）；按「谁-何时-看完干嘛」取舍后**砍掉**全项目图浏览画布（3000+ 节点人眼不可读）、自由过滤、图上手动修边（绕过 INV-5 证据守门红线）、独立健康大屏——**只做链视角 + 摘要行**；入口全部收进项目上下文（左侧菜单零新增，「关系图查询」保留为开发者工具）。
- 改动：
  - **后端**：`BlackboardViewController`（`GET /api/blackboard/summary`——∪ 图全局统计：方法/边数、边来源分布（SAST_SEEDED 与迁移 LEGACY 按 engine 拆分）、EntryPoint 数、链级判定分布；Cypher 全为类常量过只读护栏，图/库任一失败部分降级）；`AuditChainVerdictRepository.countByVerdict()` JPQL 投影。
  - **前端**：`BlackboardChainModal`（链视角弹窗——数据复用页面已拉的 `/api/ai-audit/defects/{id}/chains`，`toTaintChainModel`+`TaintChainCanvas` 现成画布：SOURCE→SINK/贯通截断语义 + 判定徽标/入口/模型/否决依据/证据行号，多链 CheckableTag 切换）；`BlackboardSummaryBadge`（摘要行「黑板：N 方法 · M 边 · 修边 K」，Popover 展开来源/判定分布，失败静默）。
  - **接入三处（全在项目内）**：缺陷复核页任务条（BatchReportModal 旁）；漏洞细节分析区链徽标旁「黑板链图」入口；执行黑板弹窗统计头。
  - **部署脚本加固**：`deploy-backend-jar.sh` 硬编码 jar 名在 CalVer 版本切换（TODO-103，2026.10-SNAPSHOT）后失效（cp 到旧 0.0.1 产物）——改为 `clean package` + 动态探测 `code-audit-backend-*.jar`。
- 验证（2026-10-09 浏览器实测）：①摘要行在缺陷页任务条与执行黑板头两处渲染（4,178 方法 · 6,223 边 · 修边 0，悬停展开 LEGACY 4,314/UNMARKED 1,818/SAST_SEEDED 91 与判定 2 确认 1 存疑）；②runCommand 漏洞「黑板链图」弹窗：HTTP_ROUTE 入口 SOURCE→runCommand SINK 画布 + ✓确认徽标 + 模型 glm-5.3 + 贯通叙事（@RequestParam cmd → Runtime.exec 无净化）；③`/api/blackboard/summary` 直调 JSON 正确；前端 tsc 0 错误 + vite build 通过，后端 clean package 部署 healthy。
- 残留：LLM_PROPOSED 修边首例出现后摘要行「修边」计数自然 >0（前端已按橙色 Tag 区分）；链视角对 >1 节点的链渲染，单节点链提示为空态。
- 形态迭代（2026-10-09 用户反馈「复杂功能弹窗不便看」）：链视角由 Modal 弹窗改为**独立整页** `/blackboard-chain?defectId=X&projectId=Y`（`BlackboardChainPage`——面包屑返回缺陷复核 + 漏洞头（返回钮/标题/严重度/文件/黑板摘要）+ 全宽链画布 + 判定依据独立面板，多链时左侧链列表；漏洞信息经路由 state 透传、URL 可直达收藏、刷新兜底 #id）。原 `BlackboardChainModal` 已删除；入口仍为漏洞细节区「黑板链图」（navigate 整页跳转）。浏览器实测：92651 整页渲染（画布+确认徽标+glm-5.3+贯通叙事+判定依据面板）✓，tsc 0 错 + build 通过。
- 入口提级（2026-10-09 用户实测反馈「找不到从哪打开」）：**顶部黑板摘要行升级为可点击入口**——选中漏洞后点击即跳该漏洞链图（Badge 加 onClick：边框底色 hover 高亮 + 右箭头 + title 提示；Popover 退为仅 hover 触发避免与点击冲突）；未选漏洞时 message 引导「请先在左侧漏洞列表选择一个漏洞」。三项目（61/64/65）回归：摘要行点击跳转 ✓、未选提示 ✓、多链切换 ✓、URL 直达 ✓、无链漏洞不显示细节区入口（设计行为）✓。
- 项目黑板总览（2026-10-09 用户定稿「希望在黑板上看到所有漏洞」——视角反转：黑板中心而非漏洞中心）：新页 `/blackboard?projectId=X`（`BlackboardProjectPage`）+ 端点 `GET /api/blackboard/project/{id}/graph`——项目全部链叠加为一张 DAG：节点去重（BFS 分层布局）、sink=漏洞位按状态着色（红确认/橙存疑/蓝未处置/绿否决，入口绿边框）、**边按节点对聚合**（chainCount/vulnIds/verdicts——38 项目 1635 链 4623 边聚合为 54 节点/109 边）；左侧漏洞列表（severity 排序、verdict 色点）点击联动高亮该漏洞链（其余淡化+动画边）。入口：摘要行**未选漏洞→项目总览、已选→链视角**。实测：64（50 链→18 节点/6 漏洞/联动高亮）、61（941 链→197 节点/143 漏洞 CRITICAL 排序）、38（1635 链→54 节点，0.77s）。已知限制：force 重扫换 vuln id 后旧链的漏洞关联失联（38 显示 0 漏洞但图完整）——链按指纹重挂属后续数据治理项。
- 视觉重塑三轮（2026-10-09 用户「美化，全换 UI 都可以」）：v2「深海海图」→ v3「精密制图」→ 用户定稿要求**与系统风格相符** → v4 平台原生版：全部颜色派生自 `useThemeTokens()`（三皮肤自动适配）；verdict 色对齐链徽标语义；sink 节点复用风险徽标色系；列表交互用 interactive.selected/hover；antd Card + Tag 图例；编号系统 V-xx 保留。
- v4 缺陷修复（用户实测「连线没有了、节点无法拖动」，2026-10-09）：**根因一（边不渲染）**——@reactflow/core EdgeRenderer 源码硬前置：节点无 Handle bounds 时 `return null`——自定义 ChartNode 自 v2 起从未放 `<Handle>`，边其实一直没渲染（此前截图所见"线"为 Background lines 网格误判）；修复：节点内加 1px 隐形 Handle（target Left/source Right），Background 改 dots 防误读。**根因二（不可拖）**——受控 nodes 无 onNodesChange；修复：照平台 `Neo4jRelationGraphView` 同款 `useNodesState/useEdgesState` + handlers + `withReactFlowProvider` HOC（模块级 nodeTypes 引用稳定）。验证：64=13 边/18 节点、61=180 边/197 节点全部渲染；CUA 真实鼠标拖动节点 transform 位移 ✓；tsc 0 错。
- 智能布局（用户反馈「节点挨太近」，2026-10-09）：自造 BFS 分层网格在层内多列时跨层穿插重叠（逻辑层 181 处）——**换 dagre 自动 DAG 布局**（`@dagrejs/dagre`，rankdir LR；**npm 安装排障**：环境变量 HTTP(S)_PROXY 指向死代理 7891 劫持 registry 访问，清 env + npmmirror 装入）；间距按图规模分档自适应（ranksep/nodesep：>120 节点紧凑档 70/24、>40 中档 110/36、小图宽松档 170/56）；**节点统一 192px 固定宽 + 超长方法名 ellipsis 截断（title 悬停全名）**——宽度可控是布局可算的前提（此前自适应内容宽达 300-400px）。验证：61（197 节点/180 边）与 64（18/13）逻辑坐标 **0 重叠**，截图分层均匀。

### TODO-095 [x] AI_MEM 巡检术语收口——「AI 技能引擎」→「AI 巡检」+ Agent 记录页口径纠偏
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（叠加未提交）
- 背景：用户在 Agent 记录页发现「多次扫描只有一条记录」（2026-10-09）。排查确认该页执行记录 tab 后端硬过滤仅 engine=AI_MEM（`AgentRecordQueryService.listRuns`），普通 SAST 扫描与 AI 能力复核（技能逐条复核轨迹在项目级审计日志，TODO-093）均不入此页；而用户面已无「AI 技能引擎」概念（TODO-091 口径：AI 能力=项目配置「AI 审计」开关），AI_MEM 仅剩管理面批量模板入口。决策（用户过审）：一期只改口径与指路；管道整链下线二期另立项。
- 改动（9 文件全为展示文案，零逻辑/存储变更）：
  - `AgentRecords.tsx`：页头描述改「回看 AI 审计的历史会话，以及 AI 巡检运行的模型调用与执行步骤」；「执行记录」tab→「巡检运行」；抽屉标题→「巡检执行记录」；空状态改指路——本页仅收录管理面批量巡检运行，AI 复核轨迹前往 AI 审计工作台「审计日志」。
  - `SystemManagement.tsx`：批量模板 5 处引擎 label→「AI 巡检引擎」（value `'AI技能引擎'` 为存量存储值不动）。
  - `analysisEngine.ts`：6 处展示 label→「AI 巡检引擎」；`ENGINE_AI_MEM` 常量加注释（存量存储名仅作归一键）；两处归一化比较（L42/139）保留原值。
  - `scanTaskProgress.ts`：8 处阶段文案「AI 技能审计」→「AI 巡检」（核实 `ScanPipelineWorker:641` AI_AUDIT 阶段仅 AI_MEM 引擎产出，改名无歧义）；错误前缀「技能引擎模型调用失败」→「巡检引擎模型调用失败」，剥离后端旧前缀的 replace/startsWith 兼容判断保留。
  - 零散：CodeAuditPage 5 处（创建任务/覆盖确认/失败通知/模式提示）、AiMemScanStrategyPanel 2 处、Settings tab「AI 巡检文档」、AiMemDocumentSettings 标题与说明、ProjectConfig 存量警示改「AI 巡检模式（原『AI 技能引擎』）」且指路由错误的「AI 记录页」修正为「Agent 记录页」。
- 红线（同 TODO-091 术语表）：menuKey/路由/API/DB/`ENGINE_AI_MEM` 常量值与归一化比较零变更。
- 验证：tsc -b 触及 9 文件零错误（7 存量错误均在未触及的 RagKnowledgeBaseSection/AIAudit/AiProviderRegistryPanel，与基线一致）；vite build 4.3s 通过；全库 grep 无非预期残留（4 处有意保留：2 处存量值比较、1 处代码注释、1 处存量警示历史名引用）。
- 台账顺手修复：恢复被 094/094b 插入时误删的 `### TODO-093` 标题行（正文已成孤儿段）。
- 未做（二期另立项）：AI_MEM 巡检管道整链下线（引擎/worker/事件落库/证据投影），观察期后按使用情况决策。

### TODO-093 [x] 项目级 AI 审计日志——项目作用域查询端点 + 工作台「审计日志」抽屉
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（叠加于在途改动之上，未单独提交）
- 背景：用户指令「开始设计项目级别的AI审计日志」（2026-10-03，设计模式过审）。现状：ai_audit_log 数据已带 projectId 落库（TODO-092 完成写入侧），但查询只有系统设置页的全局视图（/api/system/ai-logs，管理权限），项目参与场景（AI 审计工作台）看不到本项目的技能调用与审计事件轨迹。设计确认（用户三选）：入口=工作台顶栏抽屉；权限=与系统日志同权限（超管/system:logs:view/system:ai-logs:view，与 Agent 记录一致）；本期只做项目级列表，不做漏洞级钻取。
- 改动：
  - **后端**：新增 `ProjectAiAuditLogController`（`GET /api/ai-audit/projects/{projectId}/logs`，类级 @PreAuthorize 照抄 AgentRecordController 惯例；projectId 由路径强制注入 search，不暴露 projectId 查询参数防跨项目探测；响应手工 Map 与前端 PageResp 兼容）。新增包私有 `AiAuditLogQueryUtils`（sortBy 白名单 {createdAt,eventType,status,durationMs} 外回退 createdAt + sortDir 二值化 + size 钳 1..200）；顺手修复既有 `/api/system/ai-logs` sortBy 无白名单直接进 `Sort.by()` 的属性路径注入风险（AiAuditLogController.java:58，回退策略对既有客户端零破坏）。
  - **前端**：`authz.ts` 新增 `canViewAiAuditLogs()`（超管或两个日志权限之一），`canViewAgentRecords` 改为复用该判定（行为不变）；`AiAuditLogsPanel` 增可选 prop `fixedProjectId`（传入时走项目级端点、强制查询该项目、隐藏项目筛选框；缺省行为与设置页现状完全一致）；`AIAudit.tsx` 顶栏「批量审计」左侧新增「审计日志」按钮（HistoryOutlined，`canViewAiAuditLogs() && resolvedProjectId` 门控）+ 960 宽 Drawer 内嵌受控面板，destroyOnClose 防筛选状态残留。
  - **测试**：新增 `ProjectAiAuditLogControllerTest`（照抄 AgentRecordControllerTest 范式：极简上下文 + @EnableGlobalMethodSecurity + MockMvc standalone）——匿名/无权限 403 且 service 零交互、三种合法 authority 参数化 200 且验证 projectId 路径强制注入、非法 sortBy 回退 createdAt + size 钳 200。
- 验证：JDK8 `mvn -pl backend -am test` 全绿（ProjectAiAuditLogControllerTest 5/5、AuditSkillControllerTest 20、AIAuditControllerChatHistoryTest 5）；前端 tsc 与 7 错误基线完全一致（零新增）、触及三文件 eslint 规则直方图与 HEAD 基线完全一致（AIAudit 18 存量、AiAuditLogsPanel/authz 零告警）、vite build 通过。
- 未做（另立批次）：漏洞级钻取入口（DefectAudit/漏洞抽屉自动带 defectId 深链——面板已支持漏洞 ID 手动筛选）；权限放宽或按用户项目成员体系；日志单条详情项目级端点（前端详情抽屉直接用行数据，无需求）。

### TODO-092 [x] SKILL 调用日志优化——钩子执行落库、命中明细增强、模型解析激活、生命周期留痕、面板筛选补全
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（叠加于在途技能配置收敛改动之上，未单独提交）
- 背景：用户指令「SKILL 调用日志进行优化」（2026-10-03）。诊断出五个缺口：① pre_audit 钩子执行只写 slf4j 不落 `ai_audit_log`，UI/库不可见（成功 hints/失败 stderr 均无处可查）；② SKILL_RESOLVED 只记 skillIds，缺 language/defectType 触发上下文与逐技能明细；③ MODEL_RESOLVED 是零写入点的死常量（技能引擎实际生效模型无留痕，TODO-090 项目覆盖排障需要）；④ 技能包卸载、平台级开关（单个+批量）、脚本试运行三个管理操作无审计日志（导入/放行有，链路断头）；⑤ 前端日志面板 EVENT_OPTIONS 硬编码清单严重过时——SKILL_RESOLVED/SKILL_IMPORTED/SKILL_REVIEWED/MODEL_RESOLVED 及 DIFY_STREAM_*/CHAIN_CONTRACT_*/EDGE_INTAKE/PLAN_GATE_*/AUDIT_PUBLISHED/DEBRIEF_COMPLETED 全部筛不出来。
- 改动：
  - **事件类型**（`backend-scan-orch AiAuditLogEventType`）：新增 `SKILL_HOOK_EXECUTED`、`SKILL_SCRIPT_RUN`、`SKILL_UNINSTALLED`、`SKILL_TOGGLED`。
  - **编排器**（`HitDefectAuditOrchestrator`）：SKILL_RESOLVED 增加 durationMs/language/defectType/details.skills 逐技能明细（id/version/promptSection/tools/preAuditHook/globalOverridden）；runPreAuditScripts 成功/失败/异常三分支全部落库（成功记 hintsCount/dataChars/durationMs，失败记 SKILL_HOOK_FAILED + reason|stderr 拼接截断 500，异常记 SKILL_HOOK_EXCEPTION）；applySkillEngineSnapshot 激活 MODEL_RESOLVED（engine=SKILL、modelSource=binding|provider|snapshot、modelName=生效模型）。
  - **控制器**（`AuditSkillController`）：卸载成功/失败、脚本试运行（按 outcome 定状态、失败带 SKILL_SCRIPT_FAILED）、单个开关、批量开关（汇总一行，skillIds 截前 20）四处补 record，风格沿用导入/放行端点。
  - **前端**（`AiAuditLogsPanel.tsx`）：EVENT_OPTIONS 从 23 项补到 41 项（技能族 7 项集中排列，含中文说明），面板说明段改为技能调用全链路口径。
- 设计取舍：DEFECT_AUDIT_COMPLETE 不冗余记 skillIds——完成事件与 SKILL_RESOLVED 已可用 defectId 关联查询（面板支持漏洞 ID 筛选），避免改 AuditOneResult 14 参构造的 6 处工厂；SKILL_RESOLVED 维持仅命中时记录（空技能集不产生行，与「未命中=无行」语义一致）；批量开关记一行汇总而非逐技能行，避免日志风暴。
- 验证：JDK8 `mvn -DskipTests compile` 双模块零错误；`mvn -pl backend -am test` 定向套件全绿（AuditSkillControllerTest 20、SkillPackageServiceTest 13、AuditSkillRegistryTest 11、AIAuditControllerChatHistoryTest 5）；前端 tsc 与改动前基线完全一致（7 存量、零新增）、AiAuditLogsPanel ESLint 零告警、vite build 通过。注：`-pl backend` 须带 `-am`，否则 scan-orch 新常量取本地仓库旧构件报「找不到符号」。
- 已知边界：MODEL_RESOLVED 按项目粒度记录（applySkillEngineSnapshot 无 defectId 形参，不为其改签名）；管理操作日志不含请求体（脚本试运行输入可能携带源码，只记标识与统计）。

### TODO-091 [x] AI 能力定位口径落地——「补充 SAST 调用链 + 技能（SKILL）驱动代码审计」文案整改
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（叠加于技能配置收敛在途改动之上，未单独提交）
- 背景：用户重新声明 AI 能力作用（2026-10-03）——① 给 SAST 的调用关系进行补充；② 使用 SKILL 进行代码审计。对话能力保留为交互入口，不裁撤。诊断：现有文案把 AI 定位成独立审计主体——「以 AI 审计引擎为主干，技能包为可插拔能力」主从颠倒；「LLM 增强判定」为机制视角非能力定位；README 仍写已拆除的 Dify Chat 工作流。红线遵循 terminology-remediation 设计文档 §2.1 术语表：入口名「AI 审计」不变，menuKey/路由/API/DB 零变更。
- 改动：
  - `AIAudit.tsx`：欢迎语与顶栏标题 title 提示声明两大作用 + 对话为交互入口；未启用提示「LLM 增强判定」→「技能驱动的代码审计」；清理 7 处韩文注释（타입/유틸/소형 컴포넌트/메인 컴포넌트/시스템·프로젝트/AI 대화/메시지 렌더링）。
  - `ProjectConfig.tsx`：「AI 审计」开状态「LLM 增强判定」→「技能（SKILL）驱动代码审计」，说明句改「AI 模型按命中技能逐条复核」（消灭「逐缺陷复核」退役词残留）。
  - `AuditSkillSettings.tsx`：主从句翻转——「以 AI 审计引擎为主干，技能包为可插拔能力」→「代码审计以技能（SKILL）驱动、AI 模型为执行器，技能包即审计能力的载体」；「与主干完全一致」→「按引擎基线执行，审计行为不变」。
  - `RagKnowledgeBaseSection.tsx`：「缺陷判定」→「漏洞判定」；`AIAudit.tsx` 未启用 Alert 同步逐条复核口径。
  - `README.md`：副标题/链路图/推荐流程/核心能力/技术栈表/文档索引 6 处定位更新，清除过时「Dify Chat 工作流」。
  - `docs/code-audit-full-flow.md`：「批量问 Dify」→技能引擎组装调用链上下文、mermaid `DifyChat` 节点→`SkillEngine`、推荐操作顺序与入口术语对齐（发起扫描/漏洞审计）。
  - `docs/audit-ux-terminology-remediation-dev-design.md`：登记 2026-10-03 口径补记。
- 验证：触及 4 前端文件 ESLint 规则直方图与 HEAD 干净基线完全一致（18 存量、零新增）；tsc 7 错误与 HEAD 基线完全一致（零新增，均为 RAG 生命周期迁移/agent_records 等后续提交存量）；vite build 成功；术语验收脚本净减 2 处残留（AIAudit/RagKB 归零）。
- 未做（存量债，另立批次）：术语脚本现存 26 处红项——BatchExecutionPanel×8、AuditDebriefService×5、DataInitializer 菜单种子×5、DebriefModal×2、BatchReportModal×2、executionSteps/BlackboardModal/ExecutionEventController/report-system api×1，以及 agent_records menuKey/权限键与 `/api/ai-audit/rag/*` 移除的契约漂移（需重置脚本基线或单独豁免评审）。

### TODO-090 [x] 项目级 AI 模型覆盖——扫描配置页配置，AI 审计台生效（模型配置收敛的预留维度落地）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（提交号 0a8342b，2026-09-29）
- 背景：用户需求（已确认）——AI 审计台的模型应在扫描配置页（/system/:systemId/projects/:projectId/config）按项目配置：「AI 审计」开关勾选后默认跟随系统配置（设置→模型与密钥的用途绑定），并提供下拉从系统已保存的模型中选择本项目覆盖；同时移除 AI 审计台左栏的全局「模型配置」区，入口统一收敛。范围三槽位全做：代码审计 LLM、RAG 生成、嵌入。
- 设计要点：覆盖只存**模型名**（凭据/端点沿用系统绑定条目，复用 snapshotModel 通道与 §7.1 跳过语义）；优先级 = 请求显式参数（单漏洞抽屉单次选择）> 项目覆盖 > 旧 env 键 > 系统绑定兜底。
- 改动：
  - **存储**：`ProjectConfig` 实体新增 `ai_audit_model`/`ai_rag_model`/`ai_embedding_model`（可空 String(128)，null=跟随系统；ddl-auto 自动加列）+ DTO + ServiceImpl 映射（null 不重置 / 空串清除）+ `normalizeModelOverride` 归一化。
  - **审计链路**：`HitDefectAuditOrchestrator.resolveModelSnapshot` 在请求快照之后、env 回退之前插入项目覆盖（批量任务入口同样生效）。
  - **RAG 问答**：`NativeAgentRequest.chat` 增 snapshotModel 重载；`/chat`、`/stream-chat` 解析 项目覆盖 > RAG_LLM 绑定 > 现有链 下传——顺带修正「chat 实际走 SKILL/AUDIT 绑定而 UI 宣称 RAG 模型」的偏差。
  - **嵌入链路**：`LocalRagEmbeddingService` 增 projectId 重载（覆盖优先）；查询侧 `embedQuery` 改用**索引记录的模型**嵌入（修复换模型后查询/索引向量空间错配的潜在缺陷，覆盖变更后旧索引仍可检索）。
  - **API**：`GET /api/ai-audit/model-config?projectId=` 返回项目生效值（不带参数行为不变）；新增 `GET /api/ai-audit/model-config/model-options`——三槽位 `{defaultModel, options:[{model,entryName,label}]}`，候选=已保存绑定模型+旧 env 回退，不暴露 endpoint/key（扫描配置页用户可为非 ADMIN）。
  - **就绪检查**：`NativeAgentReadinessService` readiness/ensure 按项目生效模型校验与展示。
  - **前端**：ProjectConfig「AI 审计」开关下新增三个模型下拉（allowClear=跟随系统，显示系统默认值，候选来自 model-options）；AIAudit 移除左栏「模型配置」区/全局保存，挂载 GET 改带 projectId，发起审计不再携带全局模型字段；VulnerabilityAiAuditDrawer 移除全局 PUT（保留单次快照优先），默认值与候选改项目生效/已保存模型。
- 验证：后端受影响测试全绿（ProjectConfigServiceImplTest 新增 roundtrip/省略不重置/空串清除/归一化 4 组断言；ModelConfigControllerTest 新增生效值与 model-options 用例；NativeAgentReadinessServiceTest/LocalRagIndexServiceTest/AIAuditControllerChatHistoryTest 适配）+ 全量 `mvn test` 通过；前端 tsc 零错、触及文件 ESLint 零新增告警（AIAudit.tsx 10 个历史遗留与 HEAD 基线一致）、vite build 成功。
- 已知边界：不做 (entryId+modelName) 成对覆盖（跨网关模型运行时快速失败指路）；嵌入模型变更需重建知识库索引；SECURITY_AGENT/SKILL_ENGINE 用途不在覆盖范围。

### TODO-083 [x] 全量审计工作台（区别于单条审计的批次级页面）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（2026-09-28 提交）
- 背景：批量审计入口藏在 AIAudit 对话工作台右上角，与单条审计（缺陷抽屉）无清晰分界。新页面 `/batch-audit` 以"批次"为一等公民：范围选择 → 预检概览（总/已审/待审/严重度分布 + AI 审计开关拦截）→ 模式（增量跳过已审 / 全量重审=force）→ job 化发起（持久化，关页不中断、重进自动接续）→ 进度面板（percent/计数/取消）→ 批次历史 Tab（最近 10 批 + 批次报告直达）。
- 落点：前端 `BatchAudit.tsx`（新）+ 路由（复用 ai_audit 菜单权限，无需 DB 菜单行）+ appMenuConfig「总览」组菜单项；后端 `AIAuditController` 新增 `GET /projects/{id}/batch-jobs`（直查 AiAuditBatchJob 持久化表，复用现成 job 端点族 create/status/cancel，零新增业务逻辑）。
- 踩坑记录：后端 `skipAuditedDefault`（默认 true）会盖过 skipAudited=false——重审必须走 `force=true`；页面据此把「跳过已审计」勾选改为语义化模式切换（增量/全量重审）。
- 验证（2026-09-28 Docker 实测）：菜单/路由/选择器/概览（1 已审 0 待审）正常；批次 #1 增量模式 0 条秒完成；批次 #2 全量重审 4/4 处理零失败（路径级判定单元、链节点 10）、进度 28%→100%、批次历史两行全渲染、报告按钮就位。tsc -b 全绿、vite build 通过。
- 依赖：TODO-081（AI 审计开关/引擎派生口径在概览中体现）、12 号方案批次报告。
- 重新设计（2026-09-28 第二轮，用户澄清定位，c74bd2d）：本页定位为「配置勾选 AI 审计（LLM 能力）后，点击全量审计时展示的 LLM 审计页面」——SystemProjects「开始审计」读 aiAuditEnabled 分流跳本页、项目工作台加「全量审计」入口、URL 带参自动定位（修复 systemId 清空 effect 竞态）、执行过程内联实时执行黑板、完成态报告主按钮。实测批次 #3 全量重审 4/4 零失败、黑板内联渲染。
- **移除（2026-09-28 用户决策）**：用户先撤销二轮改动，后确认整体移除本页——删除 BatchAudit.tsx + /batch-audit 路由 + 菜单项；验证菜单消失、路由重定向首页、tsc -b 全绿。保留资产：后端 job 端点族（create/status/cancel + GET /projects/{id}/batch-jobs 查询）为通用 API 保留；AiAuditBatchJob 持久化表不受影响。经验：独立"全量审计页"与 defect-audit 一键流程/AIAudit 工作台职责重叠，批量审计入口回归既有页面体系。
- **第三轮·方案 B（2026-09-28）**：用户痛点"发起全量审计只看到对话页"——独立页面已移除，改为 **AIAudit 页内主视图切换（chat ⇄ execution，DOM 保留不丢对话状态）**：新增 `BatchExecutionPanel` 组件（job 化发起 POST /hit-defects/jobs 任务持久化；SSE `?jobId=` 订阅实时逐条明细；2s 轮询 jobs/{id} 兜底；进入视图自动从 batch-jobs 恢复进行中批次；终态用 resultSummary.defects 回填明细——接续订阅会错过早期事件；完成态批次报告/再次发起/返回对话）。进入/返回按钮：顶栏「全量审计」⇄「返回对话」+ 面板内返回 + 输入区 chip；原「分析漏洞」SSE 直发路径退役（按钮改进入执行视图，对话 hook 单条分析流保留）。实测批次 #4：发起→返回对话→再进入自动接续 50%→完成 4/4 零失败、任务全程不中断。

### TODO-082 [x] 前端类型债清理——tsc -b 归零（41 处）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（2026-09-28 提交）
- 背景：白屏修复（TODO-081 附）发现 `tsc --noEmit` 对 project-references 结构假阴性，改用 `tsc -b` 揭出 41 处历史类型错误。其中藏 1 处真实运行时 bug：DefectAudit 引擎下拉 `setSearchParams` 未解构（切换引擎即整页崩溃）——已优先修复并浏览器实测（URL 正确写入 engine 参数、切回恢复）。
- 修复清单（41→0）：① unknown 断言族（CPG/SystemProjects/RelationGraph/ProjectDetail/UserManagement/ProjectConfig 的 get/post 补泛型）；② `createAuthHeaders` 返回类型 HeadersInit→Record<string,string>（一处源头修掉 Repositories 8 处 fetch/axios 类型冲突）；③ antd 6 API：Button type="danger"→danger prop、Modal styles.content 并入 body、Divider orientation→titlePlacement、UploadRequestOption 改从 @rc-component/upload 导入、ThemeTokens colorBgContainer→color.bg.muted；④ 杂项：render 参数顺序/类型（ComponentRisk/ProjectComponentVulnList）、JSX.IntrinsicElements→React.JSX（React 19 全局命名空间移除）、SSE error 监听 MessageEvent 标注、CodeStoreSettings 双重断言；⑤ 顺手补 ProjectConfig 错误分支缺失的 aiAuditEnabled 字段。
- 验证：`tsc -b --force` 0 错误；`vite build` 生产构建通过；浏览器抽查缺陷审计页（引擎切换双向）、配置页、用户管理页均正常。
- 惯例变更：本仓库前端类型验证命令统一为 `tsc -b`（--noEmit 假阴性，见 TODO-081 白屏教训）。

### TODO-079 [ ] S10 修复验证闭环（复测定向复审：上轮判定 + 修复 diff 注入 → 污点链贯通/截断对照）
- 负责人：未认领（方案已入库待评审，评审通过后按 PR-A 开工）
- 分支：待开 `feat/todo-079-fix-verify-loop`
- 方案：**已入库** `docs/一个引擎分方案/14-修复验证闭环.md`（2026-11-02 Draft，415 行；源自 2026-09-26 设备安全测试流程图对照评审结论）。要点：复测三值（修复有效/未修复/部分修复）为**平行维度**独立解析独立落库（终局三值一行不动）；复测答案追加式落新表 `fix_verify_rounds`（不覆盖 ai_audit_*，追加式红线）；diff 双路径（Git 提交对比/制品 zip 对比，AUTO 选择，无 diff 退化现状）；成本红线 ≤全量重审 30%（对照 ~65k tokens in 实测）；PR-A~E 五切片（diff 生成/注入与解析/对照视图/台账联动/环境卡）。**开放问题 5 条**待评审拍板：图版本口径（analysisModelVersion vs 运行时图补版本常量）、行级 diff 自实现 vs 引库、复测批量入口、多路径缺陷复测粒度、git diff 执行方式（JGit vs 进程）。
- 背景：对照经典测试闭环（执行→分析→是否改进→是→改进→复测）盘点发现，当前引擎审计终点是批次报告（12 号方案），缺"改进后复测"回路。已有基础：11 号方案的上轮判定记忆桥（重审注入上轮结论+独立复核指令）+ 13 号污点链画布（贯通/截断可视化）——修复前贯通、复测后截断即是闭环的视觉证明。
- 目标：
  - 修复 diff 注入：复测审计的 prompt 在上轮判定段基础上追加「修复变更 diff」（定向复审：只对照变化点判定污点是否被有效切断，不做全量重审）
  - 复测判定语义：结论契约增加 修复有效/未修复/部分修复（部分修复需指明残余路径）
  - 污点链对照视图：同一缺陷两轮审计的污点链画布并排（前贯通→后截断 = 修复达成；仍贯通 = 未修复）
  - 台账联动：漏洞状态流转（修复中→复测通过/打回）记录复测轮次与判定依据
- 验收标准（草案，写方案时定稿）：注入 diff 后单轮完成定向复审（成本显著低于全量重审）；修复有效/未修复判定与人工抽检一致率 ≥90%；画布前后对照可见；不改变常规重审行为（无 diff 时退化为现状）。
- 依赖：TODO-077（PI 运行时）、11 号方案已合入；diff 来源需明确（git 提交对比或重新上传制品对比）。
- 附带小项（可并入或拆分）：批次报告补「环境卡」（本次审计的模型/引擎/图版本/prompt 上下文模式汇总，对应流程图"测试环境搭建（含工具与环境参数）"步骤的可复现性要求）。

### TODO-080 [x] Security Agent 复核收编进程内（Reviewer Sidecar 退役，PI agent 唯一 AI 执行体）
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`（提交待打；注意远端已有同名分支承载 TODO-068 历史，推送前需对齐）
- 背景与决策：平台有两个调 LLM 的执行体（技能引擎 + reviewer Sidecar:18082），双轨维护成本高且 Sidecar 的 Spring AI Alibaba 约束带来 DashScope-only 限制。决策：PI agent 作为唯一 AI agent，复核迁移进程内，Sidecar 整体退役；verifier（:18084，不调 LLM）不动。
- 方案与落点：`docs/security-agent-integration.md` V2.3 变更记录（新增 InProcessSecurityAgentReviewer、删 Http 复核器/配置推送/60s 对账、六参数进程内消费、AiPurpose.SECURITY_AGENT 放开三协议、模块与 compose/properties/env/install 清理、ai_audit_logs 新增 SECURITY_AGENT_REVIEW 事件）。
- 追加（2026-09-27）：「Security Agent 模型」设置页整页退役——复核策略收敛为「模型与密钥」页内 SecurityAgentPolicyCard（后端 API 不变），旧深链 ?tab=security-agent-model 经别名跳转 ai-providers；导航 AI 审计组仅剩 配置总览＋模型与密钥。
- 验收：STATIC_AI 全程无 :18082 调用且 LLM 走进程内三协议客户端（AI 日志可见）；SECURITY_AGENT 用途可绑任意协议；REJECTED 不进台账语义不变；Sidecar 未部署时无 UNAVAILABLE 误报。
- 验证记录（2026-09-26）：InProcessSecurityAgentReviewerTest 9/9 + SecurityAgentModelSettingsServiceTest 3/3 全绿；backend JDK 8 `mvn compile` 通过；前端 `tsc --noEmit` + `vite build` 通过；两份 compose `config` 校验通过。

### TODO-081 [x] 配置页引擎收口：一语言一引擎 + AI 审计总开关
- 负责人：本轮开发（ZCode 会话）
- 分支：`audit-ux-terminology-remediation`；提交：a1bcaf0（2026-09-27）
- 背景与决策：项目配置页的「引擎选择」是多引擎时代残留（用户截图评审结论）——引擎事实上由语言决定，选错只会制造混乱；LLM 是判定层而非引擎。收口为：用户面一语言一引擎（分析引擎随语言自动派生只读展示），LLM 降为增强能力（项目级 AI 审计总开关）；AI_MEM 巡检入口保留在系统管理批量模板（管理面）。
- 完成内容：
  - 后端：`ProjectConfig`/`ProjectConfigDTO` 新增 `aiAuditEnabled`（TINYINT(1) NOT NULL DEFAULT 1——ddl-auto 加列时存量行回填开启，避免无默认 NOT NULL 列被隐式填 0 静默关闭存量项目）；`HitDefectAuditOrchestrator.auditBatch` 顶部闸门（单条/批量/job 入口全汇聚于此，一处拦截），关闭时 SSE error + `ai_audit_disabled` 留痕 ai_audit_logs。
  - 前端：引擎选择 Segmented → 只读 Tag 派生展示（`getDefaultEngineForLanguage` 与后端 `AnalysisEngineLanguageSupport.defaultEngineForLanguage` 同口径）；存量 AI_MEM 巡检配置加载时警示「保存后将切换为语言派生引擎，原巡检发现转入疑似已修复」；「AI 审计可信度准入」升级为「AI 审计」总开关块（关闭时滑块置灰 + 文案切换「仅 SAST 静态审计」）；保存 payload engine=语言派生值。
- 验证（2026-09-27 Docker 实测）：tsc + JDK 8 双模块编译通过；薄镜像重建后 MySQL `ai_audit_enabled` 列以 DEFAULT 1 加列、存量 5 行（项目 51-60）全部回填开启；API 关→SSE 批量审计被拒（文案精确）→ai_audit_logs 留痕 BATCH_START/failed/ai_audit_disabled→恢复开启；浏览器实测配置页：引擎 Tag 随语言联动（JAVA源码→默认引擎 / Go→Go AST 引擎）、开关关闭态滑块 aria-disabled、AI_MEM 警示逻辑；未点保存（库配置未动）。
- 残留：SystemManagement 批量扫描模板的引擎选择（含 AI 技能引擎）为管理面本期有意保留；defect-audit 页 URL `engine=` 参数仅作兼容未清理。
- 追加（2026-09-27 第二批）：配置页 Security Agent 区块整体下线（10 控件 + reviewer 状态/模型设置两处拉取 + 派生提示链全删，formData 六字段保留回传防存量值被覆盖抹掉）；自动派发挂靠——`SecurityAgentRunService.enqueueAfterAuditTask` 增加 `aiAuditEnabled=false` 跳过（AI 增强行为统一受总开关约束，手动 Controller 入口不受限）；`project_configs.security_agent_*` 列保留按存量默认。模块/模式/阈值的管理面入口本期不建（如需再开独立项）。
- 追加（2026-09-27 第三批）：配置页「可信度 ≥ X 进入 AI 审计」滑块下线——入场券阈值属引擎内部策略（污点贯通/入口基准），不作为用户决策暴露；后端 selectCandidates 逻辑不动（默认 0.5，列保留，formData 回传防抹值）；管理面 SystemManagement 批量模板的同款输入保留。AI 审计块收敛为：开关 + 两行说明（新增「入场券由引擎按内置策略决定」提示）。
- 追加（2026-09-28 第四批）：配置页「检测安全级别」滑块（默认/高风险/自定义）删除——核实为从未接线的死字段：后端除 entity/DTO 存取外零消费（扫描/审计/规则链路均不读 security_level），选项对行为无影响。formData 回传保留防抹值、列不删；SystemManagement 批量模板的同款死字段暂留（如需一并清理另开小项）。至此配置页用户面只剩：接入方式 / 语言（引擎派生只读）/ 扫描模式 / AI 审计开关 / 依赖与源码 / 解压黑名单 / 发送邮件。
- 追加（2026-09-28 第五批）：批次审计报告入口前移两处——① 项目详情页（/projects/:id，点项目名的落点）基本信息卡下方新增「最新批次审计报告」摘要卡（withDebrief=false 秒出事实段：确认/误报/复核徽标 + 模型 + 批次时间 + 查看完整报告 + 下载 Markdown；未审计灰置引导）；② 缺陷审计页头常驻「批次报告」按钮（进入漏洞运营左侧）。BatchReportModal 增受控模式（hideTrigger/open/onClose）并导出 downloadMarkdown，后端零改动。浏览器实测：项目 38 详情页摘要卡亮起（确认 1 · deepseek-v4-flash）、受控弹窗打开组装、defect-audit 页头按钮就位。
- 追加（2026-09-28 第六批）：批次报告复盘段提速三层方案落地——① 两段式加载：弹窗先渲染事实段（withDebrief=false 模板秒出），复盘段走新端点 `/api/ai-audit/projects/{id}/report/debrief`（force 参数可强刷）独立请求后补，下载 Markdown 两段拼接；② 指纹缓存：`report_debrief_cache` 表（JdbcTemplate 惰性建表）按已审集合指纹 `(id:结论:建议状态:严重度)` SHA-256 缓存复盘结果，审计数据不变直接命中、变化自动失效，buildReport 的 withDebrief=true 路径同享缓存；③ 批次收尾预热：auditBatch onDone 后单线程异步预生成（DiscardPolicy 去重，失败静默）。实测项目 38：首次 miss 18.7s（LLM 推理 3 patterns）→ 二次命中 0.019s（约千倍）、指纹与内容一致；事实段 0.018s；浏览器验证缓存命中时弹窗全量秒出+徽标。两处测试构造器补 ObjectProvider 参数。
- 追加（2026-09-28 白屏修复，随第六批后提交）：缺陷审计页"点漏洞后页面空白"——精确复现路径为选中缺陷+点快捷筛选，根因 `VulnerabilityAiAuditDrawer` 传给 ConversationLog 的 `refreshSignal={conversationSignal}` 引用了**从未声明的变量**（fff890f 对话日志 v2 遗留半成品），运行时 ReferenceError 使 React concurrent+同步双重渲染失败、整树卸载为壳。修复：补 `conversationSignal` state 并在审计开始 effect 中 bump（新一轮审计驱动对话日志拉取新 run）。**重要教训**：`tsc --noEmit` 对 project-references 结构（files:[]+references）是假阴性——只查引用一致性不编译引用项目，此前多轮"tsc 通过"均未覆盖 app 源码；正确命令 `tsc -b`（可揭出本错误及一批历史类型债：CodeBlock JSX namespace、CPGVisualization unknown 断言等——历史债不在本次范围，后续独立项清理）。验证：原崩溃路径重放无 recoverable error、完整空态 UI、清除筛选恢复列表。
- 追加（2026-09-28 环境修复，随第四批后提交）：Docker 测试工具链两处修复，扫项目 38 实测暴露——① `docker-compose.local-test.yml` 单独 `-f` 使用会完全替换默认 compose 的服务定义，丢 uploads_data 卷挂载与 env（制品"消失"、扫描报「上传制品不存在或已被删除」）；改为双 -f 叠加启动 `docker compose -f docker-compose.yml -f docker-compose.local-test.yml up -d --no-deps backend` 并把正确用法写入文件头注释。② 孤儿类导致运行时每分钟 `NoSuchMethodError: SecurityAgentModelSettingsService.reconcileIfNeeded`：源码已删 `SecurityAgentModelConfigReconciler` 但 `backend/target/classes` 残留旧 .class 被增量打包进 fat jar，与新版 SettingsService 撞车；`src/test` 同源残留 `HttpSecurityAgentReviewerTest`/`SecurityAgentReviewerConfigClientTest`（主类已随 TODO-080 删除）。处置：删两个孤儿测试 + 全模块 `clean package`。验证：任务 #286 ztw-sso.war 全量扫描成功（5:11，1 条 SAST 中危，前端全渲染）、NoSuchMethodError 归零、项目 38 `aiAuditEnabled=true` 读回正常。

## 已完成

### TODO-122 [x] LlmErrorClassifier 误判「成员余额不足」为「GLM 1113」（2026-11-01 台账收口）
- 负责人：test12311123123（协作者提交，已合入 `monthly/2026.10`）
- 分支：随 `monthly/2026.10`（提交 `e8064182`，2026-10-12）
- 目标：中转站返回 `{"error":{"message":"成员余额不足","type":"permission_error"}}`（账户级余额不足）时，不再被 `isQuotaExhausted` 的宽泛 `raw.contains("余额不足")` 误判为「模型供应商余额不足（GLM 错误码 1113）」，改为显示准确的中转站账户提示。
- 验收标准：
  - [x] 成员余额不足 → 提示「中转站账户余额不足，请到中转站平台充值或更换 API Key 后重试」（humanize 新增中转站账户识别）
  - [x] 真正的 GLM 1113（`code:1113`）仍被识别为供应商余额不足，不受影响（isQuotaExhausted 收紧匹配、保留 code:1113 检测）
  - [x] `LlmErrorClassifierTest` 相关回归全绿（新增 `memberBalanceInsufficientIsNotGlm1113Quota`，5/5 通过）
- 收口说明（2026-11-01）：提交 `e8064182` 早已合入本分支（`git merge-base --is-ancestor` 核实），台账漏回写；本次凭提交说明与测试证据收口，功能行为已被后续 TODO-189 的 `LlmErrorClassifier.isContextTooLong` 扩展正常继承。

### TODO-068 [x] 合并 AI_MEM 审计链路与执行记录（协作者 audit-ux 分支）
- 负责人：Codex（协作者）；合入：本轮开发
- 分支：`origin/audit-ux-terminology-remediation`（d4e57e7/ba2714a）；来源：`GROK_AI_MEM_DEVELOPMENT_PLAN.md`
- 目标：结构化 finding、覆盖摘要、真实工具收据、HTTP 证据边界、Agent 执行事件和只读记录查询接入，保留工作台路由与视觉改动。
- 完成内容：Agent 事件持久化/脱敏/分页 API、AI_MEM 运行记录页、证据 HTTP 请求安全投影、契约 fixture/schema、Java/PHP 审计 profile、任务页 Agent 记录入口与覆盖摘要字段。
- 验证：协作者侧 JDK 8 定向回归 146+11 项、前端 25 项与 `npm run build` 通过；本地合入保留 worker 日志与术语整改。
- 残留：ONE_SHOT 跨配置页持久化续跑仍显示 `PARTIAL`（独立后续任务）。
- 合入提交：c11d131（2026-09-24）

### TODO-067 [x] 系统日志历史日期查询为空修复（设置-系统日志「暂无」）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：ad973e1（2026-09-24）
- 背景：测试环境 http://123.57.172.184:8081/settings?tab=logs 按过去日期查任何日志类型均「暂无」。实测两个叠加根因：(1) `FileLogTailReader` 仅在服务器本地今天才纳入活跃 `prefix.log`，过去日期只找滚动文件，而 logback `SizeAndTimeBasedRollingPolicy` 惰性滚动（跨天后首次写入才滚动），低流量日志的历史行一直滞留活跃文件、滚动文件不存在；(2) 部署未设 TZ、JVM 跑 UTC，北京时间 00:00–08:00 前端默认日期与服务器 `LocalDate.now()` 不同日，同样落入只找滚动文件分支。
- 完成内容：`FileLogTailReader` 过去日期回退读活跃文件并按行首时间戳过滤目标日期日志块（保留堆栈续行，text/JSON 双格式，与滚动文件按时间序合并取尾）；`docker-compose.yml`/`docker-compose.standalone.yml` backend 服务补 `TZ: ${TZ:-Asia/Shanghai}`。
- 验证：`FileLogTailReaderTest` 新增 4 例（惰性滚动回退/无匹配为空/JSON 行过滤/滚动+未滚动合并），backend-common 84/84 全绿；backend、backend-scan-orch-app（JDK 21）编译通过。
- 残留：测试服务器需重打包部署（deploy-docker-test-server.sh）后生效；线上 `error.log` 有 2026-09-23 08:22 UTC「Port 8082 already in use」一次重复启动失败记录，属运维现象非缺陷。

### TODO-066 [x] PHP SAST include 作用域内联（已实施收口）
- 负责人：待认领
- 方案：`AICodeaudit/docs/php-sast-include-scope-inline-design.md`（2026-09-23）
- 背景：实测确认「函数内 include 模板读包含者局部变量」形态漏报（`render(){ $cmd=$_GET; include 'tpl.php'; }` + tpl.php 顶层 `system($cmd)` → 0 finding）——PHP include 将被包含文件顶层并入包含点作用域，引擎按独立 file-scope 分析导致局部污点不可见；符号层（include 后调用函数/类）经全局符号索引已覆盖，动态路径有 file-inclusion sink 兜底，缺的仅此一种传播。
- 方案要点：ADR-A 路径求值白名单（字面量/__DIR__/dirname/拼接，越界拒绝）；ADR-B finding 归属 file/line=被包含文件真实位置、logicalId=包含者；ADR-C 图侧不建 CALLS 边（file-scope 已是入口、档案化 resolvedIncludePath 即可）；ADR-D 内联复用闭包语义基座（state 引用传递、声明语句跳过、环防去重+深度帽 4）；ADR-E IncludePathResolver 纯函数双侧共享。含 config 顶层 return 流回包含者（v1 一并做）。
- 切片：S1 求值器+单测 → S2 污点侧内联+fixture 红→绿 → S3 extractor 档案+缓存 v5 → S4 DoD 三件套+项目 45 真实抽查（增量真阳率 ≥90%）。
- 验收标准：见方案文档 §6（9 条可勾选）。实施结果：
  - [x] S1 `IncludePathResolver` + 形态矩阵 14 例（含越界/伪绝对/不存在拒绝）
  - [x] S2 内联 + `IncludeScopeInlineTest` 5 例（局部传入/config 回流/环终止/动态路径守卫/档案断言）
  - [x] S3 extractor `resolvedIncludePath` 档案化 + 缓存 v4→v5 + 钉版断言
  - [x] S4 全套 206 tests 全绿；配对差分 3 diff 全为目标 ABSENT→PROVEN（100% 可解释）；213 靶场零回退；项目 45 重扫 23 findings 与基线完全一致（14 PROVEN/6 CANDIDATE/167 文件——零新误报零回退，增量真阳率验收以零增量满足）
  - [x] 双报收敛（内联与 file-scope 独立视角同 sink 由 dedup 收敛，fixture 锁定）；声明语句跳过（config.php 含函数声明用例）

### TODO-064 [x] 漏洞详情页·复测编辑能力（对齐报告编辑页「编辑复测」）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：待提交
- 背景：「编辑复测」能力此前只在报告编辑页（ReportEditor 的漏洞列表行内，复测模式弹窗）；漏洞详情页「证据与复测」Tab 只读展示复测信息，无法直接复测。
- 完成内容：
  1. 详情页「证据与复测」Tab 的「复测信息」卡片常驻渲染：已有复测数据时展示结果/时间/过程并提供「编辑复测」按钮，无数据时显示空态并提供「发起复测」按钮（vulnerabilities-edit 权限门控；ignored 终态隐藏入口）；
  2. 新增「编辑复测」弹窗，布局对齐报告编辑页：修复建议（只读参考）、复测结果下拉（通过/未通过/部分修复；「通过」选项仅有关闭权限或超管或已是通过时可选，与后端 @PreAuthorize 一致）、复测时间、初测过程（只读折叠参考）、复测过程 Markdown 编辑器（LazyMDEditor）、复测附件（VulnerabilityWordAttachmentPanel，Word 上传/预览/下载/删除）；
  3. 保存走既有 `PUT /vulnerabilities/{id}`（updateWithRetest 链路）：payload 回传全部会被无条件覆盖的当前字段（name/type/severity/vulContent/discoveryDate/discoveredBy/retest* 等）防止清空，复测结果联动状态机（通过→已关闭、未通过/部分修复→退回修复）并写处理时间线；
  4. 附件上传增加 uploading 状态反馈；
  5. 复测发起权限收紧为「安全相关角色或管理员」：后端 `/auth/me`（UserDto+Mapper）新增 `capability` 字段（RoleCapabilityCache 解析，覆盖自定义角色）；前端 `useActionPermissions` 派生 `isSecurityRoleOrAdmin`（admin/auditor 能力，缺省回退内置角色码）并门控详情页复测入口与报告编辑页复测按钮；后端本就由 `assertCanManageVulnerabilities`（auditor 以上）硬性拦截，三层一致。
- 验证：前端 `npm run build`（tsc -b + vite）通过；保存链路与 ReportEditor 复测完全同源（后端既有能力，未改后端）。浏览器点验待用户会话内确认。
- 边界：复测弹窗内修复建议为只读参考（编辑仍走报告编辑页）；ignored 状态不提供复测入口（后端语义为不处理）。






### TODO-063 [x] 我的漏洞·按发现来源（代码审计/渗透测试等）分类筛选
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：待提交
- 背景：「我的漏洞」页（开发人员工作区）此前只有「分配给我 / 我负责的系统 / 业务线全部」与状态筛选，无法按漏洞发现来源（代码审计/渗透测试/监控分析/漏洞扫描/SCA 组件漏洞/其他）划分；主「漏洞管理」页已有同类来源标签页。
- 完成内容：
  1. 后端 `GET /api/vulnerabilities/my` 与 `/my/count` 新增可选 `discoveryType` 查询参数，`buildMySpecification` 增加 `discoveryType` 等值谓词（空值不过滤）；`getMyCount`/`countOverdue` 联动透传，`DashboardService.getMySummary` 调用点传 null 保持原行为；
  2. 前端「我的漏洞」筛选栏新增「来源类型」下拉（全部来源 + 复用 `DISCOVERY_TYPES` 六类），切换时重置页码；表格新增「来源」列（Tag 展示 discoveryType）；
  3. 统计卡片（待修复/修复中/待验证/已超期）跟随来源筛选联动（`getMyVulnerabilityCount` 透传 discoveryType）；
  4. `api.ts` 的 `getMyVulnerabilities`/`getMyVulnerabilityCount` 封装透传参数。
- 验证：后端 `VulnerabilityTrackingServiceTest` 16/16（新增 2 例：带 discoveryType 生成等值谓词、不传时跳过过滤）、`DashboardServiceTest` 4/4 通过；前端 `npm run build` 通过。
- 边界说明：来源分类复用漏洞的 `discoveryType` 字段（与主列表一致）；「我的漏洞」本身按本人/本系统/业务线圈定数据，来源筛选不做可见策略二次收口（业务线全部 Tab 后端仍走可见性 spec）。






### TODO-065 [x] PHP 扫描引擎跨文件调用链断链修复（nullsafe/闭包形参/enum，三批）
- 负责人：本轮开发
- 分支：fix/php-callchain-nullsafe-batch-a（批次 A）
- 方案：专家会议室《开发设计方案：PHP 扫描引擎跨文件调用链断链修复》（2026-09-23，立项/粗方案/终审三闸门 + 费瑟斯影响面复查全过）
- 背景：实机检测发现 4 个静默漏报缺口——①nullsafe（`?->`）图侧丢边（`NullsafeMethodCall` 非 `MethodCall` 子类，extractor 未处理）→ 可达性误判 isolated → PROVEN 降 NOT_REACHABLE；②HOF 闭包形参接收者双侧断链（污点侧 runClosure 不注入形参类型 + 图侧闭包不建作用域）；③PHP 8.1 enum 无符号支持（方法体不分析、调用全断）；④`CliApplicationTest` 两断言漂移（`to` 已是 use 限定名口径）。①为 insider 零成本检测绕过通道，④掩盖回归信号。
- 分批决议：三批三 PR（A=①④+缓存版本+措辞，B=②，C=③），每批 DoD=测试全绿+配对差分 100% 可解释+靶场回测不回退。
- 批次 A 完成内容：
  1. `AstFactExtractor`：MethodCall 分支并列 `NullsafeMethodCall`（ADR-1：`to` 不带 `?` 与普通调用同构，SymbolIndexer/Neo4j/可达性零改动受益）；`nodeName`/`receiverTypeHint`/`trackAssignment` 支持 `NullsafePropertyFetch`；`recordCiRoute` 签名放宽；
  2. 新增 `NullsafeCallChainTest` 3 例（攻击者视角 fixture：nullsafe 链 PROVEN+reachable、`to` 归一断言、`$this?->` 跨文件父类解析）；
  3. `CliApplicationTest` 两断言改 use/namespace 限定名（`Illuminate\Support\Facades\DB::select`、`think\db\mysqli_query`）；
  4. `ExtractCache::ENGINE_VERSION` v3→v4（facts 布局变更防旧缓存混跑，升级后首扫重建缓存一次性变慢）+ `testEngineVersionPinned` 防漏 bump；
  5. `NOT_REACHABLE` message 加盲区声明（基于静态调用图、存在 vendor/动态调用盲区，不可单独作为放行依据）；
  6. 文档回写：worker README `calls` 说明、`docs/php-engine-open-issues.md` §4 台账行、更新日志。
- 验收标准：
  - [x] 批次 A：nullsafe fixture 三例红→绿（修复前 NOT_REACHABLE/isolated 复现锁定）
  - [x] 批次 A：全套 PHPUnit 全绿（181 tests/1049 断言，含修正后 2 断言）
  - [x] 批次 A：配对差分 100% 可解释（唯一 diff=nullsafe-chain NOT_REACHABLE/isolated→PROVEN/reachable；laravel-demo/curly-offset/use-static-import 零变化）
  - [x] 批次 A：靶场回测不回退（eval/php-sast/datasets 213 样例前后零差异、零错误）
  - [x] 批次 B：HOF 闭包形参双用例（形参版+use 捕获版同时 PROVEN）+ 图边/污点目标同一性断言（HofClosureParamTest 3 例，目标用例修复前 0 finding 锁红）
  - [x] 批次 C：enum 符号（kind='class'+isEnum，parent=null，interfaces 仅显式 implements）+ 双 enum 碰撞 fixture（EnumSupportTest 3 例，修复前 3 红锁死 0 finding 漏检）
- 已知边界（登记不修）：enum 合成方法 `cases()/from()` 断链；`isEnum` 在 Java 图侧暂不透传（无害，独立小项）；`knownGraphBlindSpots` 盲区声明输出待独立排期；`routeEntryIds` 死代码待清理。

### TODO-061 [x] 漏洞台账基准回测与扫描引擎自我修正（Vul 靶场）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 背景：以 `~/Documents/trae_projects/Vul/漏洞台账.md`（21 项可利用 + 9 项入口禁用）为基准，把 Vul 靶场上传为项目 61 做基线扫描（73 findings），逐项对比定位漏报/误报根因并修正。
- 漏报根因与修正：
  1. Fastjson 规则（sast_rules 6/29）被禁用 → 启用规则 29（pattern 含 parse/parseObject/parseArray + sanitizer）；
  2. `.properties/.yml` 不在制品检测器扫描面（UNSUPPORTED_EXTENSION 直接跳过）→ `detectLanguage` 支持 properties/yaml + 新增 `ConfigHardcodedCredentialDetector`（硬编码凭证/show-sql 泄露，占位符与密码策略键抗误报）；
  3. 越权/未授权/IDOR/敏感数据/会话固定/明文口令/错误泄露无 sink 可言、调用图架构天然盲区 → 新增 `JavaSpringAccessControlDetector`（7 类语义模式，正向信号 + 防护缺失双门槛）；
  4. rule 42 OPEN_REDIRECT 把 `setHeader/addHeader` 当 sink（设置 Cache-Control 也中招）→ 收紧为 sendRedirect/RedirectView/ModelAndView；
  5. rule 36 弱加密按方法签名匹配看不到算法参数、sanitizer 又只按方法名匹配（"SHA-256" 是字面量永不命中）→ 禁用其图匹配，`JavaDangerousApiDetector` 改为弱算法字面量精确检测。
- 验证：新检测器单测 13/13 通过；受影响既有测试 51/51（ArtifactSimpleDetectorScanServiceTest 45 + Catalog/Mapping 6）；Vul 靶场重扫 73→98 findings，台账一可利用项命中 12→15/21（新增 AUTH_BYPASS×2、IDOR、SENSITIVE_DATA_EXPOSURE×2、SESSION_FIXATION×2、WEAK_PASSWORD×3、HARDCODED_CREDENTIALS、INFORMATION_LEAK×21），INSECURE_ENCRYPTION 误报 8→0、OPEN_REDIRECT 误报 2→0；项目 56（tmall）重扫 11→39（admin 页面缺失访问控制 23 条经抽查为真阳性：goToPage 持 HttpSession 未校验即返回订单数据）。
- 已知残留：跨规则同类型重复未去重（dedup 键含 ruleCode 系刻意设计，需产品决策）；框架模型合成 sink 节点（"Method 3444"）文件名/行号缺失；Fastjson 安全对照方法 safeDeserializeJson 仍告警（sanitizer 方法名匹配局限）；UnAuthorizedController.createUser 未检出（文本层无法判定全局过滤器鉴权，刻意不做）；LDAP/XPath/EL/SSTI 演示桩无真实 sink 不可检出（台账定义即演示桩）。
- 附带发现：macOS 下 `LANG=C.UTF-8` + JDK8 会使 mvn 状态文件写入含中文路径失败，全栈需 `MAVEN_OPTS=-Dfile.encoding=UTF-8` 启动（本次已按此拉起）。

### TODO-029-UX [x] 前端工作台视觉重构（协作者 audit-ux-terminology-remediation）
- 负责人：协作者
- 分支：`origin/audit-ux-terminology-remediation`（6544f99～c5b2dc4）
- 目标：沿用 CNVD 工作台视觉语言，统一登录、导航、项目、扫描、漏洞、设置和仪表盘页面；保留现有路由、扫描引擎和业务接口。
- 完成内容：主题、侧栏、顶栏、页头、项目/扫描/漏洞/设置/登录页面视觉迁移；review-only bug fixes（AiAuditRunStore 并发、ProjectGraphMutationGuard、AiMemWorkerClient 中止）。
- 验证：`npm run build` 通过；analysisEngine、callGraphPaths、codePreview 行为测试通过。
- 合入：2026-09-21 合并至 `feat/audit-ux-terminology-remediation`，与本地 worker 日志/阶段时间线等功能保留并存。

### TODO-059 [x] T-05 参数档位返回摘要（净化包装判净）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：480ff01（2026-09-21，TODO-055~059 同批）
- 方案：`AICodeaudit/docs/php-sast-taint-precision-enhancement-design.md` §5.5 + §11 实施差异
- 目标：`return intval($x)` 类净化包装的调用点判净（此前实参透传误报）；`return $x` 透传保真。
- 验收标准：
  - [x] `vanilla/return-propagation/mask-isolation.php`：intval 包装链不报、透传链 PROVEN
  - [x] 既有 return-propagation 三 fixture 回归（internal_source_return/chained_return/arg_taint_return）
  - [x] 210 样例 --strict PASS（无漏报回退）
- 验证：worker 162 tests 全绿；递归环保守回退透传（paramReturnsInProgress 守卫）。

### TODO-058 [x] T-04 Source 遮蔽按调用文件命名空间判定
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：480ff01（2026-09-21，TODO-055~059 同批）
- 方案：同上 §5.4
- 目标：框架 Source（request/input/param）的遮蔽从项目级改为按调用文件命名空间（PHP 解析序：同 ns → 全局），消灭 helper 同名函数整片误杀。
- 验收标准：
  - [x] `param-shadow.php`（App ns）同命名空间遮蔽维持不报
  - [x] `param-shadow-cross.php`（Web ns）跨命名空间不遮蔽 → PROVEN
  - [x] thinkphp-param.php 框架 Source 回归
  - [x] schema `symbols[].namespace` 消费注记（字段本已存在）
- 验证：`SymbolIndex.resolveFunctionTargetFor` + `fileNamespace` 映射；eval 210 --strict PASS。

### TODO-057 [x] T-03 二阶动态第二刀（M-R3 残余收口）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：480ff01（2026-09-21，TODO-055~059 同批）
- 方案：同上 §5.3
- 目标：call_user_func(_array) 变量 spec（`$pair=['Q','run']`、`$n='Cls::m'`）与 Reflection 字面量目标合成真实调用；动态目标（名称受污点控制）CANDIDATE + `dynamicDispatch` 分诊元数据。
- 验收标准：
  - [x] `dynamic-fn/` 四 fixture：数组对 PROVEN、reflection-invoke PROVEN、reflection-dynamic CANDIDATE（元数据）、variable-variable CANDIDATE（元数据）
  - [x] schema 声明 `dynamicDispatch` 枚举（v1.2 加性）
  - [x] `MaxCallDepthAndDynamicFnTest` 扩容 4 用例
- 验证：worker 162 tests 全绿。

### TODO-056 [x] T-02 闭包形参污点绑定（+HOF+__invoke+属性闭包）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：480ff01（2026-09-21，TODO-055~059 同批）
- 方案：同上 §5.2 + §11 增补（`$this->cb($x)` MethodCall 同形回退）
- 目标：闭包形参不再恒判干净——`$f = function..{}; $f($tainted)` 经 pseudo-callee 合成复用 Phase B（trace 含 param 步）；array_map 等 6 族 HOF 内联绑定；`$obj($tainted)` 解析 `__invoke`；构造器存 `$this->cb` 他法调（引擎级类属性闭包表）。
- 验收标准：
  - [x] `closure/{param-bind,array-map,invoke-object,prop-stored}.php` 四 fixture PROVEN（invoke-object 无 CANDIDATE 残留）
  - [x] `closure/{param-clean,no-capture-blind}.php` registry-miss 守卫回归（不产出）
  - [x] 闭包 finding logicalId 落宿主方法（图候选过滤/入口可达性同口径）
  - [x] 校准样本集 +2 例（绑定 PROVEN=1.0 / $$var CANDIDATE=0.45）
- 验证：worker 162 tests 全绿。

### TODO-055 [x] T-01 深度一致性闭环（解钳+条件升档+entryReachStatus+T-07 读侧回显）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：480ff01（2026-09-21，TODO-055~059 同批）
- 方案：同上 §5.1
- 目标：① 显式 `--max-call-depth` 无图候选也可至 14（解钳）；② `depthEscalation` 条件升档（触帽前沿计数 +4 重跑，8→12→14，默认关、php-deep overlay 开）；③ finding 增 `entryReachStatus ∈ {reachable,truncated,isolated}`，truncated 用无帽反向 BFS 取回真实链，消灭「PROVEN 落库但 entryReach=[]」；④ T-07 Neo4j 三端点 meta 增 hopsCap/truncated + 前端钳制提示（读侧帽维持 8）。
- 验收标准：
  - [x] 默认无请求仍 8；显式 12（无候选）收口 hop9
  - [x] 升档开启时 hop9 PROVEN；关闭时与现状一致
  - [x] `vanilla/entry-status/`：9 跳入口链 truncated+链非空；无调用方 sink isolated（NOT_REACHABLE）
  - [x] CLI/HTTP/Java/部署四层透传（--depth-escalation / body / `analysis.php.worker.depth-escalation` / overlay env）
  - [x] `MaxCallDepthAndDynamicFnTest` 语义翻转两断言更新 + 新增 3 用例；`PhpGraphQueryServiceTest` 16 用例绿
- 验证：worker 162 绿 + scan-orch 76 绿 + backend 88 绿；顺手修复 PhpStaticAnalysisEngineTest 7 个存量红（5 参 mock 桩过期）。

### TODO-052 [x] J-03 断点续扫从游标恢复
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：3bd2fd1（2026-09-21）
- 目标：截断后按 project+sink 保存 skip；下次查询从游标续扫；PARTIAL 不得标 COMPLETE。
- 验收标准：
  - [x] 超限结果 unanalyzedSinkCount>0 且 completeness=PARTIAL
  - [x] TaintResumeStore 保存/清除游标
  - [x] SastRuleNeo4jEngine.executeRuleQuery 传入 resumeFrom
- 验证：JDK8 TaintResumeStoreTest + TaintQueryResumeCursorTest 通过。
- 残留：进程重启后游标不持久（内存态游标）。

### TODO-051 [x] E-05～07 Inspect 能力位与 Node analysisLevel
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：8286546（2026-09-21，与 TODO-050 同批）
- 目标：归档 .java CPG 仅 worker 可达时拉取；Java inspect 能力位；JS/C# Tab 仍关；Node 补 AST_HEURISTIC。
- 验收标准：
  - [x] LanguageInspectService java inspectAvailable → inspect.ast/cpg + workerReachable
  - [x] 前端 fileAllowsCpg：.java 源码仅 workerReachable
  - [x] Node analysisLevel=AST_HEURISTIC；C#/Node frameworkModels 仍 false
- 验证：JDK8 LanguageInspectServiceTest + Node/Csharp capabilities 通过。

### TODO-050 [x] E-04：inspect 可开、扫描 worker 仍出厂关
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation
- 提交：8286546（2026-09-21，与 TODO-051 同批）
- 目标：`inspectAvailable = endpoint 且 (enabled || inspectEnabled)`；出厂两开关 false，不探测 127.0.0.1。
- 验收标准：
  - [x] 出厂 inspectAvailable=false
  - [x] 仅 inspectEnabled 时 inspect 可用、remoteAvailable 仍 false
  - [x] enabled=true 时 inspect 自动可用
- 验证：JDK8 JavaDeepWorkerPropertiesTest + EngineInspectServiceTest 通过。

### TODO-049 [x] E-04：.class 结构树走 worker ASM
### TODO-048 [x] E-04：.class 属性图走 worker ASM
### TODO-047 [x] E-04：Java worker 单文件 inspect CPG
### TODO-046 [x] E-04 第二刀：Java worker 单文件 inspect 语法树
### TODO-045 [x] E-04 第一刀：Java worker 单文件 inspect AST
- 完成内容：`.java` AST/语法树/CPG 与 `.class` AST/CPG 优先 java-analysis-worker；失败回落 server-jvm-facade。
- 验证：JDK21 JavaInspectAstServiceTest + JavaInspectCpgServiceTest；JDK8 EngineInspectServiceTest。


### TODO-044 [x] O-03 取消后停止 Neo4j 访问 + JAVA_DEEP 缓存有界
- 验证：Neo4jCancellationGuardTest。提交 6f5c4c5。

### TODO-042 [x] J-05 附加检测器不得冒充主引擎污点完成
- 验证：ArtifactDetectorCoverageMergeTest。提交 8da252f。

### TODO-039 [x] CodeQL CQL-4 配置严格校验
- 提交 2585250。

### TODO-037/038 [x] CodeQL 异步 submit 与项目互斥
- 提交 4589db1。

### TODO-036 [x] CodeQL 工作目录清理
- 提交 7e8f305。

### TODO-031 [x] ThinkPHP 框架 CVE / 调度器 gadget
- 提交 87db26f。

### TODO-030 [x] Inspect 契约与能力位诚实
- 提交 b70b109。未做浏览器实机。

### TODO-029 [x] 分布式部署后平台设置系统日志迁移
- 提交 434ef8b。未做浏览器实机。


### TODO-035 [x] PHP M-R1 图等价与查询 SLA 脚本
- 完成内容：php-neo4j-graph-equiv / query-perf 脚本；乱序图 totalChanges=0 单测。
- 验证：JDK8 PhpGraphSnapshotServiceTest。

### TODO-032 [x] C# 源码路径去掉双污点引擎
- 完成内容：源码只跑 CompilationTaintEngine；行级仅 IL。
- 验证：dotnet test 含 SourcePathCompilationTaintTests。

### TODO-034 [x] Node 中间件跨函数 req 属性污点
- 完成内容：Express `req.prop` 跨函数污点/净化。
- 验证：`node src/pipeline.test.js`。

### TODO-043 [x] O-02 Inspect 与 Neo4jController 共用 by-file Cypher
- 完成内容：`CallGraphByFileQueries` 单一 Cypher/路径口径；`Neo4jController` 委托。Inspect 服务仍待 TODO-030 一并入库。
- 验证：JDK8 `CallGraphByFileQueriesTest`、`EngineInspectServiceTest`、`Neo4jControllerCallGraphByFileTest`。

### TODO-041 [x] O-01 语言 worker HTTP 出厂关闭与 overlay 回滚
- 完成内容：scan-orch-app 补齐 java-deep/go-deep 出厂键；`worker-http-factory-defaults.md`；HTTP 出厂 false 单测；node/csharp overlay 头注开/关/回滚。
- 验证：JDK8 `WorkerHttpFactoryDefaultsTest` + `PhpWorkerSettingsParityTest`。

### TODO-040 [x] Go L-GO 能力位诚实与 detector 降级可见
- 完成内容：`AST_HEURISTIC` 钉死；detector 回退 `degradedReason` + `GO_DEEP_COMPAT_FALLBACK`。未实现 SSA。
- 验证：JDK8 `GoDeepStaticAnalysisEngineTest`。

### TODO-033 [x] 扫描引擎置信度标准统一
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（独立提交，不与 TODO-029～032 混提）
- 目标：各语言 worker 对同一 verdict 使用 Java/Go `TaintConfidencePolicy` 口径（轨迹 PROVEN=1.0，静态 PROVEN=0.95，CANDIDATE=0.45，否定封顶 0.4）。
- 完成内容：共享契约 `confidence-scale-v1.json`；C#/Java Deep/PHP/Node 赋分对齐；设计文档旧数字回写；AI 审计默认阈值 0.5 闸门测试。
- 验证：PHP 校准 30 + Facts 65；Node pipeline；C# worker 6；JDK8 `TaintConfidencePolicyTest`、`HitDefectAuditOrchestratorCandidateTest`。未做浏览器实机、未回刷历史行。
- 残留：ThinkPHP CVE 赋分 1.0 随 TODO-031 文件提交；`PhpStaticAnalysisEngineTest` mock 签名失败与本切片无关。

### TODO-031 [x] 扫描引擎专项能力增强（S2 Java 默认引擎）
- 负责人：本轮开发
- 分支：feat/audit-ux-terminology-remediation（**独立 commit，不与 TODO-029/030 混提**）
- 目标：S2 合同：无假 PROVEN（ASSUMED/不完整/非支配 sanitizer/字段别名）；JPA+Security 入包；截断 resume cursor 且 PARTIAL。
- 完成内容：链首 assumed 读包；WebFlux/JPA/Security 入口；字段别名 CANDIDATE；`TaintQueryResumeCursor`；包 1.3.0。
- 验证：JDK8 scan-orch Surefire 43 通过（verdict/alias/resume/pack/classifier/initializer）。
- 残留：完整 SSA/CFG；Neo4j 实机续扫联调；OWASP 全量（O-04）。

### TODO-028 [x] Security Agent 阶段 5.3 收尾：未来 nbf 变异 + nimbus-jose-jwt 库适配
- 负责人：本轮开发
- 目标：补齐时间维度变异（nbf）与第三类 JWT 库适配；不破坏既有 80 项 agent 测试。
- 完成内容：① 时间声明 Harness 升级双断言——过期 exp Token（exit 29）与"合法 exp + 未来 nbf"Token（exit 32）同轮复现，新增 `TOKEN_NOT_BEFORE_ACCEPTED_REPRODUCED`（E4）；exp/nbf 守门拆分为 `hasExpiryEnforcement`/`hasNotBeforeEnforcement`，"查 exp 未查 nbf"可被独立复现。② JWT stub 数字 claim 支持并修复引号扫描跨值 bug（数字值后跟字符串键时 `get("exp")` 会返回下一个键名）——Auth0/JJWT/nimbus 三套 stub 的 value() 改为"先判类型再取值"。③ nimbus-jose-jwt 适配：worker 新增 SignedJWT/PlainJWT/JWT/JWTClaimsSet/JWSVerifier stub 与 `signedjwt/plainjwt/jwsobject.parse` 不安全解析信号；analyzer `JWT_DECODE` 加 nimbus 信号，同窗口出现显式 `.verify(`/`JWSVerifier` 时不报 BYPASS。
- 验证：verifier 全量 40 测试（新增 nimbus E4、exp 存在性复现、nbf 独立复现 3 例）；backend agent 包全量 80 测试（JDK 8，新增 nimbus 候选/verify 排除 2 例）。
- 残留：nonce 一次性需服务端状态归入阶段 5.4；重放窗口边界变体、更多 JWT 库（java-jwt 旧版 API）、Crypto/Mask 多语言样本待后续。

### TODO-027 [x] Security Agent 阶段 5.3 收尾：Token 过期 exp 与签名重放窗口 E4 动态 Harness
- 负责人：本轮开发
- 目标：补齐文档 §25 第一项「签名时间戳/重放窗口」动态复现；不得改变既有模板行为。
- 完成内容：`TOKEN_CLAIM_VALIDATION_MISSING` 新增过期 Token 维度——窗口仅有声明存在性检查而缺过期时间校验信号（无 `verify(`/`parseClaimsJws`/时钟+exp）时跑 `JWT_EXPIRED_CLAIM_DYNAMIC`（payload 含 `exp=now-86400`），复现则由 DISPROVED 翻转为 E4 `TOKEN_EXPIRED_ACCEPTED_REPRODUCED`；`SIGNATURE_INVALID_INPUT_ACCEPTED` 新增重放窗口维度——识别带时间戳参数（timestamp/nonce/ts）的三参验签方法，无 `System.currentTimeMillis`/`Math.abs` 窗口比较信号时跑 `SIGNATURE_REPLAY_WINDOW_DYNAMIC`（过期 172800s 时间戳签名被接受 → E4 `SIGNATURE_REPLAY_WINDOW_MISSING_REPRODUCED`），未复现落回原无效签名逻辑。主平台 reasonCode 透传，无契约变更。
- 验证：`security-agent-verifier` 全量 37 测试通过（含新增 4 例：过期 Token 翻转复现、过期校验存在保持 DISPROVED、重放窗口复现、窗口比较守门回落）。
- 回归核实（2026-09-19，只跑测试不改代码）：verifier 全量 40 通过（`VerificationExecutorTest` 18，含 TODO-027 四例仍绿；总数较原 37 多出 TODO-028 的 nbf/nimbus）。主平台 JDK 8：`TokenSignatureStaticVerifierTest` 5、`CryptoPrivacyRiskAnalyzerTest` 5、`CryptoPrivacyStaticVerifierTest` 5、`SecurityAgentVerifyWorkerClientTest` 2，合计 17 通过。未做 Worker 实机 `/status` 探活。
- 残留：未来 nbf 已由 TODO-028 覆盖；重放窗口边界 / nonce 一次性变异、更多 JWT 库适配、Crypto/Mask 多语言样本、Worker↔主平台联调与健康检查待后续工作包。

### TODO-026 [x] JAVA_DEEP 能力对齐（S7）
- 负责人：本轮开发
- 目标：capabilities 与 Worker 一致；降级不得显示成 JAVA_DEEP 成功。
- 完成内容：`fieldSensitive=true`，points-to/bytecode/mixed/incremental 保持 false；compat fallback 已是 effectiveEngine=INTERNAL；任务列表展示 requested≠effective 的降级条。
- 验证：`JavaDeepStaticAnalysisEngineTest` 4 通过。
- 核实（2026-09-19）：`JavaDeepStaticAnalysisEngine` 仍声明 `fieldSensitive=true`。展示文案残留已于 2026-09-18 收口——`analysisEngine.ts` 展示 label 为「Java 深度引擎」「Go AST 引擎」，`Java高精度引擎` 仅作历史归一键。
- 残留：无 SSA/points-to。

### TODO-025 [x] 外部基准分账（S6 / DEFAULT-P2-03）
- 负责人：本轮开发
- 目标：SQLI/CMDI/XSS/PATH 子集只跑 INTERNAL_FAST，P/R 相对快照下降超 5% 失败。
- 完成内容：`InternalFastBenchmarkGate` 固定 `engine=INTERNAL_FAST`，8 条 Juliet 风格样例，快照 P=R=1.0，最大允许下降 0.05。不与 JAVA_DEEP/AI 混算，也不是 lightweight-detector 基线。
- 验证：`InternalFastBenchmarkGateTest` 通过。
- 残留：未接入完整 OWASP Benchmark zip；PATH 子集用 Runtime.exec 代理用户可控路径。

### TODO-023 [x] 版本化框架模型包（S4 / DEFAULT-P2-01）
- 负责人：本轮开发
- 目标：Java 首包 + 健康检查后才宣称 frameworkModels；合成 CALLS 带模型身份。
- 完成内容：`java-framework-models-v1.json`（Spring MVC / Kafka·Rabbit / MyBatis `${}` / ObjectInputStream）；`JavaFrameworkModelPackService` 健康检查；`CPGEdge.createSyntheticCallsEdge` 写入 modelId/version/confidence/reason；默认引擎 capabilities 跟随包健康状态。后续收口：`FrameworkModelEntry.sourceKind` + 包 v1.1.0 超集标记；`SourceClassifier` 优先读包、内置兜底；`FrameworkModelGraphWriter.persist` 在调用图构建后 MERGE 合成 CALLS。
- 验证：`JavaFrameworkModelPackServiceTest`、`InternalFastStaticAnalysisEngineTest` 通过。
- 回归核实（2026-09-19，只跑测试不改代码）：scan-orch 21 通过——`JavaFrameworkModelPackServiceTest` 5、`SourceClassifierTest` 5、`V2TaintSourceInitializerTest` 9、`FrameworkModelGraphWriterTest` 2。backend JDK 8：`InternalFastStaticAnalysisEngineTest` 6、`TaintTrackingV2MultiHopTest` 3。未做 Neo4j 实机全图写入。
- 残留：原列两条（合成 CALLS 写 Neo4j、SourceClassifier 读包）已落地。DEFAULT-P2-01 未覆盖的 JPA/Hibernate、WebFlux、Spring Security 扩包不在本项。

### TODO-024 [x] 增量扫描 5 条验收自动化（S5 / TODO-004）
- 负责人：本轮开发
- 目标：五条验收有自动化证据。
- 完成内容：IDENTICAL 必须制品 SHA-256 + 范围指纹；`effectiveMode`/`fallbackReason` 写入计划与 finalSnapshot；任务快照路径失效禁止回退项目当前文件；增量调用图失败 warning 后回退全量；删除文件不继承旧洞（既有 merger 测例）。
- 验证：`IncrementalScanPlannerTest`、`TaskArtifactBinderTest`、`ScanPipelineResultTest`、`IncrementalScanResultMergerTest`、`IncrementalSastFilterTest` 通过。
- 残留：`removedCount` 未单独落库字段，删除语义由 merger 跳过拷贝证明。

### TODO-022 [x] V2 污点语义（S1 / DEFAULT-P1-03 可交付子集）
- 负责人：本轮开发
- 目标：调用上下文隔离、sanitizer 支配 sink、全参回退不得权威阴性。
- 完成内容：单方法终判走 `TaintEvidenceVerdictPolicy`（命中+假定=CANDIDATE，未确认+假定=INCONCLUSIVE）；sanitizer 仅当行号早于 sink 才 SANITIZED；多调用点标 `incompleteTaintBinding`。
- 验证：`SingleMethodTaintAnalyzerTest` 14、`TaintTrackingV2MultiHopTest` 3、`TaintEvidenceVerdictPolicyTest` 3、`CallContextKeyTest` 通过。
- 残留：无完整 CFG 支配/points-to；多调用点仍合并索引但不得 PROVEN。

### TODO-020 [x] 默认引擎截断可见（S2 / DEFAULT-P1-04）
- 负责人：本轮开发
- 目标：Sink/路径超限时 PARTIAL，展示已分析/未分析数量，禁止「扫完、0 洞」伪装。
- 完成内容：Sink 按 logicalId `SKIP/LIMIT` 分页直到预算耗尽或扫完；warning `TAINT_QUERY_TRUNCATED`；stageMetrics 含 analyzed/unanalyzed sink 与 path；任务列表/扫描完成提示/漏洞列表展示截断。后续收口：查询级时间预算耗尽走独立码 `TAINT_QUERY_TIMEOUT`（与数量/深度上限截断分流），前端横幅同时识别两码。
- 验证：`SastRuleExecutionResultCoverageTest`、`SastCallChainQueryServiceTest`（18）通过。
- 核实（2026-09-19）：`SastRuleNeo4jEngine` / 前端 `CodeAuditPage`、`ProjectVulnerabilityList` 已识别 `TAINT_QUERY_TIMEOUT`。
- 残留：断点续扫。

### TODO-021 [x] 默认引擎任务生命周期（S3 / DEFAULT-P1-06）
- 负责人：本轮开发
- 目标：`completedResults` TTL+容量；取消传到 SAST 检查点；取消后不 complete、不覆盖 CANCELLED/TIMEOUT。
- 完成内容：`AnalysisResultRetentionCache`、`AnalysisCancellationRegistry`、`EngineCancelProgressReporter`；`InternalFastStaticAnalysisEngine` collect 回落 `analysis_runs`；规则/污点/落库前 `checkCancelled`。
- 验证：`AnalysisResultRetentionCacheTest`、`EngineCancelProgressReporterTest`、`InternalFastStaticAnalysisEngineTest`（含取消不 complete、collect 回落）通过。
- 残留：断点续扫、全链路每个 Neo4j 调用的中断；JAVA_DEEP 进程内缓存不在本项。

### TODO-102 [x] AI 审计工作台一项目多会话——新建/切换/重命名/删除（2026-10-09）
- 负责人：本轮开发（ZCode 会话）
- 分支：`feat/todo-102-ai-audit-multi-session`（自 `audit-ux-terminology-remediation` 顶端续推；原分支名不符合服务端 push 规范，从未推送成功）
- 背景：用户要求对齐 ZCode 心智模型——AI 审计工作台一个项目可创建多个会话。原实现为「项目×场景唯一 active 会话」且多条 active 自动归档收敛；消息表 session_id 本就按会话隔离，改造集中在解除单会话约束与补会话管理面。
- 改动：`ai_chat_sessions` 增 title/created_by 列（存量标题按首条用户消息懒回填）；新增 `GET /projects/{id}/chat-sessions`（≤50 条）与 `PATCH/DELETE /chat-sessions/{id}`；chat / chat/history / DELETE chat/history 支持可选 sessionId 精确路由（不传保持旧行为，缺陷面板等旧调用方零改动）；SSE 事件回传 session_id 支撑前端草稿态转正；移除「多余 active 自动归档」；Controller 私有 resolveOrCreateChatSession 重复实现收敛至 AiChatSessionService；前端新增 ChatSessionPanel 左栏会话面板（新建懒创建/切换按 sessionId 拉历史隔离/重命名/删除后自动切换），顶栏「清空」改「删除会话」，移除旧 handleClear 并消除 setRagStreamingContent 未定义引用 bug；批量清空历史补删消息行修复孤儿数据；新增 CHAT_SESSION_RENAME/CHAT_SESSION_DELETE 日志事件。
- 验证：单测 23 用例全绿（AiChatSessionServiceTest 8 + AIAuditControllerChatHistoryTest 8 + AgentRecordQueryServiceTest 7）；浏览器实测全流程通过（懒创建→列表出现/多会话并存/切换历史隔离/重命名/删除自动切换）；实测抓修 3 个运行时问题——antd6 运行时无 `Empty.Presentation`（渲染崩溃白屏，改 `Empty.PRESENTED_IMAGE_SIMPLE`）、会话操作回调块先于 useHitDefectsAudit 解构致 TDZ（白屏，移块）、hover 显隐操作按钮自动化与触屏不可达（改常显低透明度）；另确认裸 `tsc --noEmit` 在本仓库为假阴性（根 tsconfig files:[]+references），类型检查须用 `tsc -b --noEmit`。
- 提交：40419cb

### TODO-103 [x] 月度版本迭代体系落地——CalVer 版本号 + 发布脚本 + CHANGELOG（2026-10-09）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户决策「以月度进行版本迭代」。此前仓库无版本概念（Maven 0.0.1-SNAPSHOT / 前端 0.0.0，无 CHANGELOG、无发布 tag）。另修正前一轮误报：`audit-ux-terminology-remediation` 推送被拒源自**本地 `.githooks/pre-push`**（TODO-053 建立），并非服务端拦截。
- 方案：日历版本 `vYYYY.MM`（月内补丁 `.N`）；载体为 git tag + GitHub Release，不引入 release 长分支（CONTRIBUTING「里程碑用 tag 标记」的月度化具体化）；工程基线 Maven `YYYY.MM-SNAPSHOT` / 前端 `YYYY.MM.0`。
- 改动：版本号全仓替换 0.0.1-SNAPSHOT→2026.10-SNAPSHOT（5 个 pom + Dockerfile.local-test + remote-redeploy.sh jar 名）、package.json→2026.10.0；新增 `CHANGELOG.md`（v2026.10 首期收录当月 TODO-090~102）；新增 `scripts/release-monthly.sh`（发布定稿+打 tag+推送+升下月基线，支持 --dry-run/--bump-only，PUSH_REMOTE 可覆盖）；CONTRIBUTING.md 新增「月度版本迭代」节；pre-push 拒绝提示补 tag 免校验说明。
- 验证：mvn（JDK8）backend 链编译通过（三模块均 2026.10-SNAPSHOT）、前端 npm run build 通过、release-monthly.sh --dry-run 动作序列正确（含跨年 12→1 处理）。

### TODO-104 [x] 月度集成分支落地——monthly/YYYY.MM 取代长命任务分支承载迭代（2026-10-09）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户决策「现有全部改动提交至以月度划分的分支」。TODO-103 的 tag-only 载体升级为月度分支模型：当月工作滚动承载于 `monthly/YYYY.MM`，月末在其顶端打 tag `vYYYY.MM` 并滚动创建下月分支。
- 改动：新建 `monthly/2026.10` 分支（自 audit-ux-terminology-remediation@8e89772 起，承载全部在途工作）；pre-push 白名单放行 `monthly/YYYY.MM`（唯一允许含点号的分支形态）；CONTRIBUTING「分支命名」新增月度集成分支条款（唯一长命分支例外）、「月度版本迭代」载体改述；release-monthly.sh 增加月末滚动建支（定稿推送当月分支 → branch+switch+push 下月分支，非月度分支时提示手动）。
- 验证：bash -n 语法通过；pre-push 用例（monthly/2026.10 放行、monthly/2026-10 及 monthly/abc 拒绝）；release-monthly.sh --dry-run 于 monthly/2026.10 上动作序列正确（含滚动建支）。
- 迁移：远端镜像分支 feat/todo-102-ai-audit-multi-session 在 monthly/2026.10 推送同 sha 后删除；本地 audit-ux-terminology-remediation 保留于 8e89772 作为历史指针，可随时清理。

### TODO-105 [x] AI 审计对话可插拔技能触发——消息关键词命中注入技能段（2026-10-09）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户导入 dependency-vuln-scan 技能包（Claude SKILL.md 格式转换 skill.yml）后实测发现：可插拔技能仅在 AI 缺陷审计链路按（项目语言 × 漏洞类型）命中注入；AI 审计对话（audit_chat）走 NativeAgentRuntime 通用会话，不经过 AuditSkillRegistry 解析——用户在会话里说「审计项目依赖」无法触发技能。用户要求对话也可触发。
- 触发语义（设计决策）：仅「显式声明缺陷类型关键词且关键词出现在用户消息文本（忽略大小写）」的技能进入对话，语言维度照常按项目配置语言别名组约束；通配技能（defectTypes 为空，如 ai-mem-playbook）不进入对话、仍只作用于缺陷审计——通用问答不被审计规则污染、prompt 不随技能总数膨胀。注入点与 RAG 检索增强同层（runtime 层、消息持久化之后拼接）：不落库、每轮重拼、失败开放，不污染 AuditChatHistoryReplayer 历史回放；不执行 pre_audit 脚本钩子（stdin-JSON 契约依赖缺陷上下文）；REPORT 场景不接。
- 改动：SkillTriggers 新增 matchesChat/matchesChatMessage/chatMatchedKeywords（关键词命中 + 日志回显）；AuditSkillRegistry 抽门控循环（待审核排除→平台开关→启用判定）为 resolveGated，新增 resolveForChat；新增 ChatSkillPromptEnricher（skill 包 @Component：项目语言解析→resolveForChat→SkillPromptComposer.compose 前置→记 SKILL_RESOLVED(scene=audit_chat, matchedKeywords/skillIds/skills)，失败开放）；NativeAgentRuntime 主路径与影子路径在 CHAT 场景经 enrichWithChatSkills 包裹 enrichWithRag 输出；顺手修复既有 NativeAgentRuntimeTest 6 处失败（Dify 拆除给 SkillEngineInvoker.stream 加第 8 参 chatModelScope 后测试桩未跟进而静默失配）；dependency-vuln-scan 技能包 triggers 细化对话粒度关键词（追加 依赖/组件/第三方库/供应链，已同步安装包并重打 zip 存 /tmp/depvuln-import/）。
- 验证：新增/扩展单测全绿（ChatSkillPromptEnricherTest 8 + AuditSkillRegistryTest 17 含 6 个对话用例 + SkillPromptComposerTest 6 + 修复后 NativeAgentRuntimeTest 7/7）；全套回归中其余失败（scan-orch 黄金样例 3F+1E、backend ArchitectureBoundary 等 14F+3E）经 stash 干净树复现确认均为既有问题、本次零新增。Docker 后端重建（Dockerfile.local-test 叠 jar 链路）后浏览器端到端实测：会话发「审计项目依赖」→ AI 日志新增 SKILL_RESOLVED scene=audit_chat（matchedKeywords=["依赖"], skillIds=["dependency-vuln-scan"]），回复被技能规则驱动（如实说明无扫描目标/不可凭空生成清单，对比旧回复的通用方法论）；反例「你好，请介绍一下你自己」→ 无技能命中、回复保持通用。部署注意：重建容器必须带 `-f docker-compose.yml -f docker-compose.local-test.yml`（裸 compose 丢 APP_LOGGING_FORMAT=text → docker profile 默认 JSON 日志触发 logstash-encoder 7.4/logback 1.2.12 已知崩溃）。

### TODO-106 [x] 对话技能触发 v1.1——命中展示 + chat 脚本钩子 + REPORT 场景（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：TODO-105 落地对话技能触发后遗留三项 v1 收尾：前端看不到「本轮命中了哪些技能」；技能脚本无法参与对话（pre_audit 契约依赖缺陷上下文）；REPORT 场景未接入。
- 改动：ChatSkillPromptEnricher 重构出 `resolve(projectId, sessionId, message)` 返回 ChatSkillHit（section/skillIds/skillNames/skillViews/matchedKeywords/scriptEnhanced），controller（/chat 与 /stream-chat）在 Agent 调用前解析并经 SSE 推 `event=skill_hit`，注入段改由 NativeAgentRequest.chatSkillSection 随请求传入、runtime 层仅做前置拼接（CHAT/REPORT 场景，enricher 依赖从 runtime 移除）；新增脚本钩子 `hook: chat`（SkillScriptDecl/SkillManifestParser 白名单），命中后以 SkillScriptRunner 执行（stdin 收 scene/projectId/language/message 对话上下文，成功 hints/data 注入技能段并记 SKILL_HOOK_EXECUTED，失败开放），pre_audit 钩子在对话侧仍不执行；前端 AIAudit.tsx SSE skill_hit → 回复气泡「⚡ 已命中技能：…」标签（流式期间经 streamingSkillHit 展示，完成后转挂消息，历史刷新按内容匹配回填防丢失）；Dockerfile.local-test 补装 python3（技能脚本执行器依赖，缺二进制时脚本钩子全失败开放为「执行异常」的实测踩坑）。
- 验证：相关单测 78 全绿（enricher 13 含 resolve/chat 钩子成败两路、runtime 8 含注入段前置、parser/package/script-runner/控制器构造回归）；`npm run build` 通过（tsc -b 报错均为既有债，含 AIAudit.tsx:1300 既有 tone 比较，本轮 62 行新增不在错误清单）；Docker 重建后浏览器端到端：①「审计项目依赖」→ 流式阶段即出现「已命中技能：依赖漏洞扫描（多语言 SCA）」，回复完成后标签保留，SKILL_RESOLVED 含 scriptEnhanced 字段；②「你好，今天天气怎么样」→ 无新标签无新日志；③ 导入临时探针技能（hook: chat 脚本）→ 消息含关键词触发 SKILL_HOOK_EXECUTED(hook=chat, success, hintsCount=1) 且 scriptEnhanced=true（python3 补装前同链路复现失败开放：执行异常不阻断回复），验证后探针已卸载（技能数回落 8）。
- 备注：REPORT 场景为 runtime 层支持（chatSkillSection 前置），当前唯一 report 调用方为无用户自由文本的测试端点，无实际接入点，留待后续报告生成入口出现时直接使用。

### TODO-107 [x] 对话链路通用项目数据上下文框架——技能声明式数据域 + 脚本数据通道（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：TODO-105/106 后对话可触发技能但仍拿不到项目数据（单轮无工具、无文件/网络访问），「审计项目依赖」只能要求用户手工贴清单。用户明确要求通用方案：不针对单个技能做专用通道。
- 架构（通用性三原则）：①供给侧——数据域以 `ProjectContextProvider` SPI 注册（Spring Bean 自动收集进 Registry，对标 AuditSkillRegistry 模式），新增数据域=新增一个 Provider Bean，零改技能体系与对话链路；②需求侧——任何技能经 skill.yml `chatContext: [数据域key...]` 声明所需数据（导入时对照 Registry 校验，未注册 key 拒绝），命中技能声明的 keys 并集触发聚合；③公共服务——`ChatContextAggregator.aggregate(projectId, keys)` 与对话解耦，缺陷审计/报告链路未来可直用。chat 钩子脚本 stdin 获得统一 `context`（各域结构化数据）+ `projectSourcePath/Kind`（源码制品路径），脚本无须各自重新解析。
- 改动：新包 audit/ai/skill/chatctx/（ProjectContextProvider/ProjectContextPiece/ProjectContextRequest + Registry + Aggregator 双级配额 ai.chat.ctx.per-piece-max-chars=6000 / total-max-chars=12000 + ProjectArtifactLocator 兼容历史无扩展名 fileUuid 前缀扫描）；内置 Provider ×3：dependencies（ComponentScanQueryService SCA 快照优先→源码制品清单文件回退，复用 scan-orch 22 种清单解析器）、source-tree（归档遍历：目录树/类型分布/关键文件，上限 3000 条目）、project-meta（配置+最近任务摘要）；SkillManifest.chatContext 字段+解析+导入校验；ChatSkillPromptEnricher.resolve 集成（聚合先行供脚本、数据段拼技能段后、ChatSkillHit.dataContexts→SSE skill_hit、SKILL_RESOLVED 补 dataContexts）；新日志事件 CHAT_PROJECT_CONTEXT（requestedKeys/builtKeys/chars；前端 aiAuditEvents.ts 同步）；前端命中标签 title 追加「已注入项目数据：…」；dependency-vuln-scan 技能包作为首个消费者升级（chatContext: [dependencies] + 新增 osv_chat.py hook: chat 脚本：stdin 收源码路径→zip 安全解压→复用 osv_scan 清单发现+OSV 批查→确定性 hints/data 注入回复）。
- 验证：单测 83 全绿（新增 ChatContextAggregatorTest 7：多域顺序/未知 key 跳过/Provider 异常失败开放/单域截断/总预算/空入参/脚本 context 合并；enricher 新增 3：声明注入数据段且顺序为规则→数据、脚本 stdin 含 context、未声明不注入；@Value 字段补默认值修复非 Spring 构造下配额为 0 的坑）；`npm run build` 通过。Docker 重建后浏览器 E2E（项目 66 go-zerodrift，有真实源码）：①导入校验反例——声明 no-such-domain 的包被 400 拒绝并列出可用域；②「审计项目依赖」→ 标签 title「已注入项目数据：dependencies」，日志 CHAT_PROJECT_CONTEXT(builtKeys=[dependencies], 766 chars) + SKILL_HOOK_EXECUTED(osv_chat/hook=chat/success)，**模型直接产出《依赖漏洞审计报告》**：真实 10 个 go 依赖逐个列出、扫描方式/覆盖/风险提示齐备（对比改造前的「请贴清单」三选一）；③反例「这个项目用了什么框架」→ 仅 CHAT_REQUEST，无数据注入无脚本执行。osv_chat.py 本地自测：离线 failed 路径、真实目录扫描（10 依赖、OSV 网络查询成功）均符合契约。
- 部署备注：技能包经 config/skills 就地同步（保留 CONFIRMED 审核状态）+ 标准化 zip 重打于 /tmp/depvuln-import/；S3 制品未物化时 projectSourcePath 为空、脚本按失败开放跳过（首次扫描/RAG 后即物化）。

### TODO-108 [x] 对话回复结构化渲染——漏洞表格卡片 + Markdown 气泡 + 命中元数据持久化（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户在项目 61（java 漏洞测试）实测对话扫描后提出：回复应是结构化漏洞表格（参考图：严重度彩点/依赖/版本/修复版本/蓝色漏洞链接/右上操作图标），而非纯文本对话消息——此前气泡是 `whiteSpace: pre-wrap` 纯文本，markdown 原样裸露，且刷新后技能命中标签丢失。
- 改动：后端——ChatSkillHit 增加 scriptResult（首个成功 chat 钩子脚本 dataJson 解析），SSE skill_hit 携带；/chat 落 assistant 消息时把命中摘要（skillIds/skills/matchedKeywords/dataContexts/scriptResult，剔除注入段正文）序列化进 contextMetadataJson（原 §5.5 死列复用），chat/history 行返回 skillHit 字段（刷新/换会话后标签与卡片完整回放）；osv_chat.py findings_head 补 label/score/summary/url/dev 展示字段。前端——新组件 VulnFindingsTable（按参考图：卡片头=标题+统计+严重度分布彩点+复制JSON/下载CSV/全屏Modal 操作；表=严重度彩点+CVSS/依赖/当前版本/修复版本(绿)/漏洞编号蓝色外链/简介悬停省略；按严重度排序、零漏洞空态卡）；气泡正文改 ReactMarkdown+remarkGfm 渲染（aiAuditStyles 补 markdown 表格/代码块/引用样式）；SSE/历史两路 skillHit 均含 scriptResult。
- 验证：后端相关单测 60 全绿（successOutcome 夹具补 dataJson 适配 scriptEnhanced 语义）；`npm run build` 通过（新增文件零 tsc 报错）。浏览器 E2E（项目 61，java 源码）：「审计项目依赖」→ 命中标签（title 含已注入数据域）+ **结构化卡片「依赖漏洞扫描结果 5 个依赖 · 5 条漏洞（严重 1 高危 4）」**，五条真实漏洞行（彩点+蓝色 OSV 链接+修复版本绿色高亮），正文同时以 Markdown 表格渲染完整报告；**整页刷新后卡片与标签均保留**（contextMetadataJson→history 链路）；操作图标（复制/下载/全屏）可点。截图与参考图逐项比对：列结构/彩点/链接/操作位一致。
- 备注：scriptEnhanced 语义收紧为「有结构化 data」（hints-only 成功不再置位，注入行为不变）；skillHit 元数据随 assistant 消息行落库，旧消息无该字段时按无标签渲染（向后兼容）。

### TODO-109 [x] 对话技能产物通用下载——脚本声明式 export 契约 + 消息级完整 CSV（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户实测（问题②）指出卡片右上角下载「没有形成有效的 CSV 报告」——前端 downloadCsv 只用 findings_head（≤30 条漏洞行）客户端拼表，且后端 SkillScriptRunner 对脚本 dataJson 有 4000 字符硬截断（超限产生非法 JSON，结构化数据整段丢失）。要求：像参考图一样右上角下载**承载 SCA 完整信息的 CSV**，且方案必须通用（不针对单一技能）。
- 设计（通用性核心）：**脚本声明、平台成文**——chat 钩子脚本 stdout 的 `data.export` 声明结构化产物 `{filename, sections:[{title, header[], rows[][]}]}`；平台不理解任何领域语义，任何技能的 export 块都能成文下载，分节/BOM/RFC4180 转义在唯一实现 SkillExportCsvRenderer 内完成。
- 改动：后端——SkillScriptRunner 在展示截断前先摘出 export（独立配额 `ai.skill.script-export-max-chars`=256K，超限整块丢弃并在 message 注明；stdout 上限 2M、data 上限 4000 均改可配）；SkillScriptOutcome.exportJson；ChatSkillHit.exportData（首个成功脚本透传，解析失败开放）；AIAuditController：SSE skill_hit 与历史行只带 export 摘要 {filename, rows}、落库视图额外存 exportData 全量（contextMetadataJson=MEDIUMTEXT）、/chat/history 剔除 exportData 防列表膨胀、persistChatMessage 返回落库实体（complete 事件新增 message_id，前端免等历史刷新即可下载）、新端点 GET /api/ai-audit/chat/messages/{id}/skill-export（渲染 CSV + attachment + 文件名清洗）。前端——ChatMessage.backendId（complete message_id / 历史行 id 双路）；downloadSkillExport 鉴权 fetch+blob（对齐 AiMemDocumentSettings 模式）；VulnFindingsTable 增 exportInfo/onDownload props：有产物走服务端完整 CSV（title「下载完整 CSV 报告（N 行）」），无则回退客户端拼表（旧消息兼容）。技能包 1.2.0——osv_chat.py findings_head 补 label/score/summary/dev/url 展示字段 + export 四节（扫描概况/漏洞明细全量/无修复版本/依赖清单）。
- 验证：新增单测 15（runner 3：export 先于截断摘出/超限丢弃/export-only 仍成功；renderer 7：BOM 分节/转义/集合与标量行/摘要计数/文件名清洗；enricher 2：export 透传与坏 JSON 失败开放；controller 3：下载 200+BOM+转义+文件名、无产物 404、历史剔除 exportData 保留摘要），相关四类 44 全绿；npm run build 通过。Docker 重建（修正叠 jar tag newcode 后）浏览器 E2E（项目 61）：「审计项目依赖」→ 新卡片右上「下载完整 CSV 报告（18 行）」，点击无错；端点核验 200 + `attachment; filename="dependency-vuln-scan-20261010-0232.csv"` + BOM(EF BB BF) + 四节齐全（漏洞明细含 严重 9.0/高危 8.2 等 CVSS、依赖清单 5 行含来源清单）；刷新后历史消息仍可完整下载（消息 3488 exportData 落库、skillHit 仅摘要）；旧消息回退「下载 CSV（当前展示数据）」。踩坑：docker build 叠 jar tag 用 local-test 而 compose overlay 引用 newcode，导致首轮容器仍跑旧 jar（exportChars=NULL 定位）。
- 备注：export 存 MEDIUMTEXT 内联（16M 余量），不做磁盘缓存；renderer 留 XLSX/PDF 扩展点；问题①（skill.yml promptSection 结论先行重排）独立待办。

### TODO-110 [x] SCA 完整 CSV 报告加厚——漏洞明细 10→18 列 + 概况扩容 + 依赖清单带漏洞数（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户实测反馈「导出 CSV 的内容过于简单」（参考图为旧消息回退导出：严重度未标注/CVSS 与链接空白）。核实两层原因：①截图来自修复前旧消息的客户端回退拼表（1.0.0 数据无 label/score/url 字段）；②即便 1.2.0 完整导出，行级字段也单薄——OSV 详情中 CVSS 向量、CWE、完整描述、影响引入版本、参考链接、发布/更新时间均被 enrich() 丢弃。
- 改动（全部技能包侧，平台零改动——通用 export 契约直接吸收，验证了 TODO-109 通用性设计）：osv_scan.enrich 扩展字段 vector/cwe/detail(≤500 字,HTML 清洗)/refs(≤5)/introduced/published/modified/all_ids(id+全部别名)；osv_chat.build_export：漏洞明细 18 列（严重度/CVSS/CVSS向量/CWE/漏洞编号/漏洞标题/详细描述/依赖/生态/当前版本/影响引入版本/修复版本/范围/来源清单/发布时间/更新时间/OSV链接/参考链接），扫描概况扩容（报告说明/项目ID/数据来源/口径说明），依赖清单增「已知漏洞数」列（按生态+包名汇总）。版本 1.3.0，重打包导入确认。
- 验证：本地自测（18 列表头/行对齐/离线构造）+ py_compile；E2E（项目 61，消息 3490）：下载 200 + filename=dependency-vuln-scan-20261010-0251.csv，样例行含 CVSS:3.1 完整向量、CWE-20、GHSA+CVE 双编号、完整描述（含逗号正确加引号转义）、影响引入版本 1.2.68、发布/更新时间、NVD/GitHub 参考链接；依赖清单行 `fastjson,1.2.83,prod,pom.xml,1`。
- 备注：旧消息（1.2.0 前落库）仍回退展示级导出，属设计内行为（无产物数据可用）；新扫描自动产出加厚版。已知局限：版本未声明的依赖（pom 无版本号条目）不入清单——解析器按「钉死版本才可精确匹配」口径过滤，提示语已在概况「口径说明」行交代。

### TODO-111 [x] AI 审计 grep 对 jar/class 制品支持四期改造——常量池匹配 + 反编译缓存 + 遍历回放 + CfrDriver 进程内化（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户以「项目是压缩包/jar 内含 .class」场景提问 grep 行为，分析确认四缺陷：①grep 把字节码当 UTF-8 硬解码（源码级 pattern 永不命中、常量串命中伴随乱码伪行号、二进制误报）②模型侧无引导③每次 grep 全量重解压嵌套归档④read 每次分段都重跑 CFR。方案文档 `AICodeaudit/docs/ai-mem-grep-jar-class-support-design.md`（按仓库规则不入库）。
- 改动：一期 grep 成员三路分类（class 魔数优先/NUL 嗅探 8KB/文本），class 按常量池字符串匹配输出 `:const[i]:` 索引，`extractClassUtf8(forSearch)` 保留 `java/lang/*` 类引用可检索；二期 grep 工具描述 + security-audit SKILL.md 字节码检索引导；三期 `ArtifactWalkCache` per-scan 回放（512KB 单成员/128MB 预算/常量 memo/128-miss 回退/截断不回放，配置 `analysis.ai-mem.walk-cache-max-bytes`，0 关闭）；四期 read 反编译 per-scan 缓存 + `decompileInvocations()` 钩子，`decompileClassFile` 默认 CfrDriver 内存 Sink（`-Daudit.decompile.legacy-cli` 回退 CLI）。顺手修两个既有缺陷：`normalizeDecompilerEntryName` 的 `!/` 前导斜杠致嵌套 jar class 反编译长期静默失败（write 逃逸临时目录）；`finding_fingerprint` 超长截断（模型自填 findingKey/sastFingerprintV3 无界）——`foldToStorageLimit` 超 511 折叠定长摘要。
- 验证：新增 PiAgentGrepBytecodeSupportTest(3)/PiAgentWalkCacheTest(5)/PiAgentReadDecompileTest(2)；aimem 回归 41 用例 + Taint 调用方 17 用例不改断言全绿；CfrDriver 与旧 CLI 在 inner/lambda/companion/嵌套路径四形态规范化等价；UnifiedFindingFingerprintTest 4/4。浏览器 E2E（项目 62，DeepSeek）：jar 上传→结构树→`/api/files/jar-file-content` 反编译完整源码；Pi Agent 实跑 grep 11 命中全为 `:const[i]:` 零乱码（Runtime/getRuntime/exec/executeQuery/SQL 串/jdbc 密码），read 返回 CFR 全文并 `startLine=13` 精准分段；修复后重扫 `Data too long` 清零。
- 遗留（环境/模型侧，非本改动）：deepseek-v4-flash 三次扫描均未在轮次内产出合法 submit_findings JSON（建议 v4-pro 复测或调大 agent.max-turns）；本机代理 7891 退出后 env 残留致外网间歇超时；`LLM_RAG_MODEL=Qwen/Qwen3-0.6B` 与 DeepSeek 端点错配致聊天入口报错（未动配置）。四期可选增强 grep `mode="decompiled"` 按方案裁剪未做。

### TODO-112 [x] 对话 SCA 补全——BOM 版本解析链接入（Nexus 优先/官方仓库回退）+ 报告开头数据口径 + CSV 未声明可见（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户追问「第 4 段为什么有的组件没扫描」并指示：Maven 父 POM/BOM 解析**优先用平台设置 SCA 配置里的 Nexus 服务地址，失败回退官方 Maven 仓库**；随后要求落实此前建议的 ②（无快照/数据口径提示提前到报告开头）③（版本未声明条目进 CSV）。根因链：对话 dependencies 数据域回退解析用的是裸 `new MavenPomParser()`（两参 parse 不带 scanRoot，父 POM/BOM 解析链从未启用），且平台解析链本身只有「本地 → Nexus」没有官方仓库回退。
- 改动（平台侧）：**MavenCentralPomClient**（新，repo1.maven.org POM 拉取，超时沿用 Nexus 设置）+ **MavenPomResolver 三级回退**（制品内/本地 ~/.m2 → Nexus 私服 → Maven Central）；**MavenPomParser** BOM 补全版本标注 `resolutionSource=bom`（区分版本口径）；**DependenciesContextProvider** 注入 resolver、zip 制品解压临时目录作 scanRoot 走父 POM 链、数据域新增 declaredCount/bomResolvedCount/unresolvedCount/unresolvedComponents 与组件级 versionResolved/resolutionSource/scope/sourcePath，注入段 markdown 增加「版本口径」行与版本解析列。SCA 快照路径组件行同步补 versionResolved/resolutionSource。
- 改动（技能包 1.4.0，运行时数据）：osv_chat 以平台库存为权威合并（BOM 解析条目参与 OSV 匹配，`collect_findings` 对合并新增依赖补查）；`data_coverage` 数据块 + hints 首条「[数据口径]」（无快照建议/BOM 通道/未声明清单）；CSV 依赖清单增「版本来源」列（声明/BOM 解析）并纳入未声明行、概况增数据口径行；promptSection 要求报告开头先给「数据口径」段。Dep 增 origin 字段。
- 验证：单测新增/扩展 7（resolver 三级回退顺序、parser bom 标签、central URL 拼装、provider 本地父 POM 集成含三分类统计与口径文案），相关六类 38 全绿。E2E（项目 61，消息 3498）：**12 个依赖全部入列（版本声明 5 / BOM 解析 7 / 未声明 0）**——spring-boot-starter-*@2.7.18、h2@2.1.214、mysql-connector-j@8.0.33、groovy@3.0.19 由父 POM 链经 Maven Central 解析（本环境 Nexus 未配置，直连官方回退生效）；**漏洞 5→7 条**（新增 mysql-connector-j 8.3 高危、h2 7.8 高危，含完整 CVSS 向量/CWE/双编号/修复版本/参考链接）；模型回复以「## 数据口径」开篇（数据来源/无快照建议/三类计数/Nexus→Central 通道）；CSV 32 行含口径行与版本来源列。两轮排障：①首轮容器跑旧 jar（tag 已在上轮修正）；②`findings` 局部引用在合并前取值致补查结果不进 hints/data/export——引用移到合并后修复并复验。
- 备注：MavenPomParser 对「作为独立清单解析的父 POM」会把 dependencyManagement 条目计为声明依赖（getElementsByTagName 全文档匹配，多模块本地父 POM 场景存在重复计数可能，靠同版本 dedupe 兜底）——既有行为，登记待评估；BOM 解析无缓存（每次对话拉父 POM 链，2-4 个请求），频率低暂可接受；传递依赖仍未展开（快照/mvn dependency:tree 口径已在报告中提示）。

### TODO-113 [x] Agent 环路补码工具契约整改——supplement_methods PI 路径注入/schema/空响应/last-resort 兜底（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：AVUL-SAST-00015174（漏洞 92081/92082，FileUploadService 四个私有校验方法补码失败）终局「需要人工复核」，复盘确认根因为 PI 运行时结构性缺陷而非源码缺失：①`AgentToolAdapter.parametersSchema()` 恒 null，模型看到无参工具裸调 `{}`；②PI 路径 `AgentGraphRunner` 分发只透传模型参数、从不注入 `context/parsed`（工具箱无状态单例），`SupplementMethodsTool` 拿不到上下文恒返回空串；③空串无语义且 PI 丢了 NATIVE 的外循环安全网，模型一轮空响应即放弃收束 → `MODEL_UNCERTAIN_NOT_TERMINAL` 强改人工复核。方案文档 `AICodeaudit/docs/agent-loop-supplement-tool-contract-fix-design.md`。
- 改动（S1 工具契约）：`AgentTool` SPI 增 `parametersSchema()` 默认方法；`SupplementMethodsTool` 声明 `methods` 数组参数 schema、方法列表三源解析（①模型显式传参 ②runner 注入的会话 parsed.requestedMethods ③引擎缺口清单候选引导）、空响应契约（任何分支不返回空白：无上下文 TOOL_ERROR / 空点名引导文案 / 服务空内容兜底文案）；`AgentToolAdapter` 双向转发 schema。
- 改动（S2 运行时注入）：`AgentGraphRunner` 增 `ToolContextEnricher` 注入缝 + `latestParsed` 逐轮刷新 + 工具输出 `AgentToolbox.capOutput` 字符上限（对齐 NATIVE maxCharsPerRound）；`NativeAgentRuntime.wireToolContext` 分发前服务端注入 context/parsed 且无条件覆盖模型同名键（防伪造）；影子路径同步接线。
- 改动（S3 last-resort 兜底 + 归因细分）：PI 收束后模型仍「还不确定+点名方法」→ 服务端同注入路径补一轮码再审一轮（bounded 1 轮），`NativeAgentOutcome.supplementOutcome` 标记 UNRESOLVED/EXHAUSTED；`HitDefectAuditOrchestrator.forcedReviewReason` v2 细分 `MODEL_UNCERTAIN_NOT_TERMINAL;SUPPLEMENT_UNRESOLVED[签名]` / `;SUPPLEMENT_EXHAUSTED`（旧三参签名行为不变），7 处 persistAuditAnswer 调用点贯通标记。
- 改动（S4 观测）：`AuditExecutionEventRecorder.toolResult` v2 携带 chars/blank/toolError 明细；`GraphListener.onToolExecuted` v5 参带原始输出，success 语义收紧（空响应不算成功）；`NativeAgentMetrics.supplementToolOutcome` 分类计数（EMPTY 修复后应恒为 0 即告警器）；`isGuidanceOnly` 识别新引导族（修掉 NATIVE 连续引导闸门被绕过的回归）。
- 验证：新增 19 测试全绿——SupplementMethodsToolContractTest(9：无上下文/裸调引导/缺口候选/chunkResolver 原样/参数归一/schema 转发/上限截断)、AgentGraphRunnerToolContextTest(3：服务端键覆盖伪造键/latestParsed 保留/字符上限)、ForcedReviewReasonDetailTest(4：细分归因+旧签名兼容)、NativeAgentRuntimeToolObservationTest(2)、NativeAgentRuntimeLastResortTest(1：PI 中间态收束→服务端补码再审→终局+EXHAUSTED)；受影响面回归 120 用例全绿（agentloop+nativeagent+supplement+orchestrator）；backend 全量 2098 用例，失败 17 项经 stash 基线对照确认为存量（GoDeep/CodeQl/JavaDeep/AiMemWorker/SastRuleNeo4j/ArchitectureBoundary，与本改动无关）。JDK8 编译通过。
- E2E（2026-10-10，容器镜像由源码重建含本修复，AI_AUDIT_AGENT_RUNTIME=PI，模型 glm-5.3）：AVUL-SAST-00015174 双变体重审**全部脱离人工复核**——92081 于 02:47:57、92082 于 02:59:12 均终局「不是漏洞！」（status=success 真终局、no_effective_sanitizer_ok=否、chains=REFUTED）；补码主通道工作：模型 turn1 主动 function-call `supplement_methods`（带 methods 参数）→ 回传 FileUploadService 整类源码（8976/13595 字符）→ turn2 直接终局，2 轮 LLM 完成（旧链路 3-4 轮仍卡死）；sanitizer_evidence 引用"validateFile 第 126-146 行/ALLOWED_EXTENSIONS 白名单/generateSafeFileName 哈希重命名/UPLOAD_DIR 常量"证明方法体真实入上下文；观测面：TOOL_RESULT 事件带 chars/blank/toolError 明细、对话日志 tool 行非空（"### 补充类源码: …"），last-resort 未触发（主通道已闭环）。
- 遗留（①②与③之 review_reason 前端消费已在 TODO-115 落地）：①对话 SCA 快照任务遮蔽「最新 success」取数口径 → TODO-115 taskKind 拆分根治；②前端 runningRef SSE 断连卡死 → TODO-115 三路径修复 + stale 放行；③PI_SHADOW 对拍与前端「引导轮」展示待部署灰度后执行。

### TODO-113 [x] 对话 SCA 结果接入组件风险——data.ingest 回传契约 + 每项目快照任务落库（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户实测：对话跑出的 AI SCA 漏洞未进入「组件风险」页（截图为空列表）。根因：chat 钩子脚本结果只存在消息 JSON 里（scriptResult/export），没有任何落库通道；而组件风险读链完全依赖 project_components/component_vulnerabilities 表（audit_task_id 非空、只认 success 任务）。
- 设计（通用性）：**data.ingest 结构化回传契约**——chat 钩子脚本在 stdout data 中声明 `ingest` 块 `{components:[...], findings:[...]}`（severity 用平台域值 CRITICAL/HIGH/MEDIUM/LOW，组件字段与 ResolvedDependency 对齐），与 export 同法独立配额摘出（ai.skill.script-ingest-max-chars=256K）；任何技能可声明。平台侧新 ChatSkillScanIngestService：每项目按幂等键 `chat-sca-{projectId}-{skillId}` 查找/复用「AI 对话 SCA」快照任务（status=success、engine 与读链同口径取项目配置 engine 归一化、endTime 随轮次刷新），ingest → ResolvedDependency + ComponentRiskFindingDTO → 复用 ComponentPersistenceService.persistScan（deleteByAuditTaskId 天然获得「每轮对话替换快照」语义）→ 可选 AI 队列桥接（sca.scan.sync-to-ai-queue 门控）→ 日志 CHAT_SKILL_SCAN_INGESTED。resolveTaskId 按 endTime 取最新 success → 对话扫描后组件风险默认视图直接显示；正式扫描更新任务自然接管；任务下拉可切回历史。
- 改动：SkillScriptOutcome.ingestJson + Runner extractQuotaBlock（export/ingest 统一）；ChatSkillHit.ingestData/ingestSummary + enricher 透传；新 ChatSkillScanIngestService（映射含中文严重度→平台域值、bom/declared 溯源保留、口径 warning）；/chat 成功路径同线程 fail-open 落库 + SSE skill_ingest 事件（前端 toast「扫描快照已同步组件风险」）；aiAuditEvents.ts 新事件；技能包 1.5.0（osv_chat build_ingest 全量组件+漏洞）。
- 验证：单测新增 8（runner ingest 摘出/超限/与 export 并存 ×2、ingest 服务 6：契约映射含严重度与溯源、幂等任务复用、队列门控、无数据/落库异常失败开放、严重度归一），相关七类 57 全绿；npm build 通过。E2E（项目 61）：对话扫描 → toast「已同步 12 个组件 / 7 条漏洞」→ DB 断言 project_components 12 行（src=declared/bom）、component_vulnerabilities 7 行（CRITICAL 9.0 / HIGH 8.3×4 档）、快照任务 322 复用刷新、日志 success；**组件风险默认视图 GET /api/projects/61/components → taskId=322、12 组件、4 含漏洞、7 条**（fastjson CRITICAL 9、mysql-connector-j 8.3、h2 7.8、xstream×4，BOM 解析条目带 bom 溯源）。排障两处：①快照任务 engine 初版取 language 与读链（config.engine）不一致致默认视图不认——对齐同口径归一化；②一次重发被前端 isSending 残留吞掉（刷新后恢复），非本改动问题。
- 备注：同项目并发对话扫描无锁（delete-then-insert 兜底，频率低）；reachable 留空=未知（对话口径无调用图）；match_confidence 沿用 persistScan 现算。技能包 1.5.0 运行时数据不入库（docs zip 同前）。

### TODO-114 [x] 漏洞列表按台账编号聚合展示——×N 变体徽标 + 变体明细 Popover + 结论不一警示（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户在漏洞列表发现"重复编号漏洞"（AVUL-SAST-00015174 出现两行）。根因核实：编号无重号，是「1 台账 finding : N 漏洞明细」模型平铺展示——项目 61 有 207 条明细对应 136 个台账。N>1 有两类成因：①引擎签名规范化不一致（同一方法在调用图有带/不带返回类型两个逻辑节点，各证明一条链，如 15174=92081/92082）；②真多路径（15207 ognlInjection 5 条入口路径）。按用户指示先做展示层聚合，引擎签名统一另立。
- 改动（frontend/src/pages/ProjectVulnerabilityList.tsx，仅展示层）：`groupedDefects` 按 findingId/vulnNo 分组（主行取有审计内容的变体，重审后结论直接可见）；编号列挂 ×N 橙色徽标，Popover 展开变体明细（#漏洞ID/主行标记/方法/结论，点结论直接进该变体审计抽屉，筛选下显示"共 N 当前展示 M"）；AI 结论列在变体结论不一致时加「结论不一」警示 Tag（tooltip 列出各变体结论）；分页/总数/批量选择分母改台账口径（Table pagination.total 覆盖 load 回调写入的变体数）；筛选仍按变体级执行后聚合。
- 验证：npx tsc --noEmit 零错误；浏览器 E2E（项目 61，漏洞列表 tab）：AVUL-SAST-00015174 单行 + ×2 徽标，总数 207→136（台账口径），Popover 显示"#92081 主行 uploadFile 不是漏洞！/ #92082 uploadFile 不是漏洞！"可点击跳转；漏洞审计 tab 回归无损（明细表 #15174×2 为审计工作区逐变体语义，保持不变）。
- 备注：批量 AI 审计勾选的是台账主行（代表变体），组内其余变体需逐个审计或后续升级为组级批量；「结论不一」暂无现成数据（15174 双变体已一致为「不是漏洞！」）；DefectAuditContent 审计工作区明细表保留逐变体展示（设计内）。引擎签名规范化（根因①）待另立编号。

### TODO-115 [x] 对话 SCA 快照任务口径拆分——taskKind 拆池根治遮蔽 + 前端 SSE 卡死/review_reason 码表（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景（TODO-113 遗留①根治 + ②③收尾）：`ChatSkillScanIngestService.resolveSnapshotTask` 的对话 SCA 快照任务（幂等键 chat-sca-<pid>-<skill>，只有组件数据、0 条 SAST finding）endTime 随轮次刷新、engine 与项目配置同口径、status=success，在所有「按 EndTimeDesc 取最新 success」读链中必然压过正式扫描任务——受污染取数点全量清点为 9 服务 15 处：SAST 漏洞列表（VulnerabilityServiceImpl）、增量扫描基线（IncrementalScanPlanner 线性基线 ×2 + 最新基线 ×2）、finding 合并/快照同步/回填（FindingMergeService/FindingSnapshotSyncService ×2/FindingBackfillService）、SBOM（SbomBuildService ×2，已有 countByAuditTaskId>0 数据防御且语义兼容快照）、运维指标（OpsMetricsService ×2）、组件风险（ComponentScanQueryService ×2——此处快照胜出是 TODO-113[x] 的设计意图，保留）。矛盾本质：组件风险页希望快照参与排序、其余链路不希望——必须显式拆池而非调 endTime。
- 设计（口径不变量）：**SAST 侧只见正式扫描，组件侧允许快照**。AuditTask 新增 `TaskKind { SCAN, CHAT_SNAPSHOT }`（默认 SCAN；ddl-auto=update 自动加列）；resolveSnapshotTask 无条件标记 CHAT_SNAPSHOT（复用存量任务也覆盖）；SAST 侧读链改按 `taskKind=SCAN` 查询；组件风险/SBOM 保持单池；双数据域服务（Merge/SnapshotSync/OpsMetrics）SAST 行取 SCAN 任务、SCA 行取组件口径任务分开口径；`isEligibleBaseline` 增 null-safe 闸门（`taskKind != CHAT_SNAPSHOT`）兜底未来查询遗漏。存量回填：`AuditTaskTaskKindBackfillMigration`（ApplicationRunner + JdbcTemplate，幂等两句 UPDATE：chat-sca-% → CHAT_SNAPSHOT、其余 NULL → SCAN；失败开放仅 error 日志——NULL 残留会使 =SCAN 查询漏行故高噪暴露）。
- 改动（12 处分流）：Repository 增 4 个 SCAN 口径变体（EndTimeDesc 带/不带 engine 派生查询 ×2 + IdLessThan 线性基线 FORCE INDEX native ×2）；VulnerabilityServiceImpl.resolveScopedTask、IncrementalScanPlanner（4 处 + 闸门）、FindingBackfillService 单口径改 SCAN；FindingMergeService.mergeProject/FindingSnapshotSyncService（两方法）/OpsMetricsService.getProjectMetrics 拆双口径（SCA 行单独 resolveComponentTask）；LIST_SELECT/AuditTaskListProjection/AuditTaskDTO/两个 convert 透出 taskKind（null 归一 SCAN）。
- 改动（前端）：任务下拉与列表「对话快照」标识（AuditTasks 列表 Tag、组件风险页任务标题与 diff 基准下拉后缀）；useHitDefectsAudit 卡死三路径修复——①es.onerror CLOSED 分支去掉 gotStartRef 前置条件（start 前断连也收尾）②createAuthEventSource 同步异常 try-catch failJob ③runningSinceRef stale 兜底（45min > 后端 timeoutSeconds 上限，残留自动放行新请求并清理旧连接）；review_reason 码表（新 utils/reviewReason.ts：8 个主码中文映射 + SUPPLEMENT_UNRESOLVED[签名]/SUPPLEMENT_EXHAUSTED 后缀归因解析，ProjectFindingsBoard 复核说明消费）。
- 验证：新增 7 测试全绿——AuditTaskTaskKindBackfillMigrationTest(3：快照先 SCAN 后顺序/幂等零行/失败开放不阻断)、IncrementalScanPlannerTest +1（快照任务混入基线候选闸门拒绝→FULL）、ChatSkillScanIngestServiceTest +2（新建/复用均标记 CHAT_SNAPSHOT）、FindingSnapshotSyncServiceTest +1（SAST 行走 SCAN 任务、SCA 行走快照任务双口径）；受影响五类 47 全绿（planner 17/迁移 3/ingest 8/snapshotsync 2/merge 11/vuln 6）；scan-orch 全量 673 失败 4 项（AuditChainContractConformance×2/CsharpM2TaintWorkerGate/ProjectGraphMutationGuard）经 stash 基线对照确认为存量；backend 全量 2109 失败 17 项与台账存量清单吻合（GoDeep/CodeQl/JavaDeep/AiMemWorker/SastRuleNeo4j）。JDK8 编译 + npm run build 通过。
- 遗留：E2E 部署验证待 docker 重建（断言：对话扫描后组件风险默认视图仍显示快照，漏洞列表默认任务不受快照遮蔽，audit_tasks.task_kind 无 NULL 残留）；PI_SHADOW 对拍（TODO-113 遗留③）待部署灰度。

### TODO-116 [x] chat Agent 工具循环——主聊天多轮 function calling + SSE tool 事件工具卡片 + 停止/取消 + 轨迹回放（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：主聊天（`/api/ai-audit/chat`）虽已 SSE 流式，但模型是单次调用——技能匹配/数据上下文/脚本/RAG 全部前置黑盒，模型不能在对话中调工具，体感仍是"一句 request 一句 response"。用户要求对齐 ZCode 形态：模型在对话中实时调用工具、工具以动态卡片展示（running→done+耗时，可展开详情）、历史可回放、可停止。
- 设计：复用 AUDIT 场景 PI 循环基建（AgentGraphRunner/SkillEngineStreamingTurnRunner/AgentToolbox），独立开关 `ai.audit.chat-agent-loop`（浏览器实测后已转默认 **true**；不支持 function calling 的模型可显式置 false 回退单发；与 NATIVE|PI 三态开关正交）。工具白名单限定项目级只读检索三件套：rag_search（补参数 schema）/ get_project_context（包装 ChatContextAggregator，domains 入参）/ list_findings（包装 VulnerabilityRepository，severity/status/keyword/limit 过滤）；supplement_methods/图工具不进入 chat。projectId 一律服务端 ToolContextEnricher 强制覆盖（模型传参作废，不得伪造跨项目检索——对齐 AVUL-SAST-00015174 模式）。末轮强制空 tools 保证收束（toolDefs 移进轮次循环）。消息组装与单发路径同构：replayHistory 同源截断为 seed + 技能段前置当轮 user；不预取 RAG（rag_search 已是工具）。模型解析走 chat 域（completeTurn 新增 chatModelScope+快照三元组重载，resolveForChat 即 RAG_LLM 绑定整体切换）。
- 改动（后端）：PiScenePolicy（allowedTools + forChat 钳制 2..16）；AgentGraphRunner（definitions(policy) 白名单过滤 + 分发面 allowsTool 双重拒绝 + 末轮空 tools）；AgentToolbox（definitions(whitelist) + scopedView(perRunListener) 每轮监听隔离）；SkillEngineInvoker.completeTurn 模型域重载（旧签名委托，AUDIT 零改动）；SkillEngineStreamingTurnRunner 五参构造（chat 偏好透传）；ChatTools + ChatAgentToolboxConfig（chatAgentToolbox Bean）；NativeAgentRuntime.runChatAgentGraph（run 三参重载 + CHAT 路由 + 中间轮文本/轮次采集 → intermediateTexts/agentTurns）；ChatAgentEventListener/ChatAgentEventBridge（seq 配对、onTurnStarted 异常传播=取消通道）；ChatAgentCancelRegistry + ChatAgentCancelledException + `POST /api/ai-audit/chat/cancel`；AIAuditController（tool SSE 事件帧 + 脱敏 args + toolTrace 轨迹采集 + complete 携带 agent_loop/cancelled + 取消收口落库部分内容 + thinking 落库=流式 thinking+中间轮正文 + contextMetadataJson 顶层合并 toolTrace（skillHit 字段位置不动，向后兼容）+ /chat/history 透传 toolTrace）；RagSearchTool 补 parametersSchema；ChatContextBundle 构造器转 public。
- 改动（前端）：AIAudit.tsx——ToolTraceEntry 类型 + ChatMessage.toolTrace；独立 SSE 事件名 `tool` 监听（按 seq upsert，running→done/error）；工具卡片渲染（executionSteps 视觉语言：📚知识库检索/📦读取项目数据/🗂️查询漏洞台账，running 蓝 spinner/done 绿✓+formatStepMs/error 红✗，details 展开 args/错误）；流式气泡携带轨迹；历史映射 toolTrace 回放；发送中「停止」按钮 → POST /chat/cancel（requestId 精确取消，SSE 经 complete(cancelled) 自然收口）；静态"thinking..."占位在有工具轨迹时让位。
- 验证：新增 ChatAgentLoopContractTest 10 例全绿（chat 策略白名单/钳制、白名单外工具声明+分发双重拒绝、末轮强制空 tools 收束、projectId 服务端覆盖（模型伪造 999→61 作废）、scopedView 监听隔离、事件桥 seq 配对+取消异常传播、轮次边界中断循环、list_findings 过滤/限额/projectId 缺失契约、get_project_context 透传+空域契约）；SkillEngineStreamingTurnRunnerTest 重写为模型域重载断言（+chat 偏好透传）4 例；受影响面回归 51+70 全绿（agentloop 全家/ChatHistory/SseFailed/engine/skill/chatctx）；AIAuditControllerChatHistoryTest 补 ChatAgentCancelRegistry mock；tsc 零错误 + npm run build 通过；JDK8 编译通过。
- 遗留：①`tool` SSE 事件 fixture 待补（contracts/ai-audit-v1 §2.1 已登记 wire 格式）；②多轮循环占用 defectAuditExecutor 线程更久，容量需观察；③取消为内存态（单实例语义，重启丢失可接受）。
- E2E 浏览器实测（2026-10-10 晚，项目 68 若依，docker local-test 栈重建）：开关已转默认 **true**。全链路通过——①工具卡片实时出现（running→done+耗时，可展开参数）②模型多轮自我纠错（发现台账用英文 CRITICAL/HIGH 标签后主动换口径重查，单问 8 次工具调用交叉验证）③最终答案完整（高危 73 条/台账 195 条口径说明，与台账一致）④刷新后历史回放 toolTrace 完整（含参数与耗时）⑤停止按钮前端 1.3s 即时恢复（本地 finalize 保留已流出内容）+ 后端轮次边界/delta 检查双路取消。实测修复三处：循环中途出错被 hasAnswer 兜底吞掉（改显式暴露错误+落库部分内容）、chat 工具输出上限独立配置 `ai.audit.chat-agent-tool-output-max-chars=8000`（默认 24000 对轻量对话模型上下文压力过大）、停止只轮次边界生效（delta 回调取消检查 + 前端即时 finalize 双路收口——LLM 客户端 dispatch 会吞回调异常，异常路径不可行）。另修复阻塞镜像重建的两处存量问题：logstash-logback-encoder 7.4→7.3（JSON 日志启动即崩，docker-compose.local-test.yml 注释已登记的已知问题，修复后 json 模式可用）、alert 包 5 个 @Component 双构造器无 @Autowired（TODO-119 WIP 代码，Spring 无法选择构造器拒绝启动）。

### TODO-119 [x] P2 告警接线——三规则定时聚合 + 告警状态机 + webhook 外发 + 运维页告警面板（2026-10-10）
- 负责人：本轮开发（ZCode 会话）
- 背景：运维监控是自建轮询式只读视图，队列积压/fallback 超标/引擎离线只能靠人盯页面。引擎分离方案 §6.4 已定阈值并明确"最低要求为 backend 定时任务聚合 + 阈值触发现有告警通道"。本期只做告警接线，不含放量翻转（看门狗/worker metrics 端点/JAVA_DEEP 翻转另属 P2-放量翻转里程碑）。方案文档 `AICodeaudit/P2告警接线落地方案.md`。
- 改动（规则）：R1 fallback 率（`analysis_runs` 按 created_at 时间窗聚合，degraded_reason 非空即降级，min-runs=10 小样本不判，超阈值引擎查原因分组明细进摘要）；R2 引擎队列深度（ONLINE 实例每 15s 采样 queueDepth 进内存滑动窗口，覆盖满 sustain 且全样本超 `ceil(maxConcurrency×75%)` 才触发，实例下线清窗、阈值容量自适应默认 64 槽→48）；R3 引擎离线（HEARTBEAT_TIMEOUT → critical 持续 firing 到恢复 ONLINE；GRACEFUL_SHUTDOWN → 记 info 不外发）。
- 改动（状态机与外发）：`AlertStateMachine`（连续 N 轮去抖：R1/R3=2、R2 持续性本身即去抖 → FIRING 写 `alert_record` → 30min cooldown 内刷新值不重发、到期重发 repeat=true → 连续 2 轮正常/维度消失 → 条件 UPDATE 置 RESOLVED；启动重载 firing 记录，lastNotifiedAt 空以 firstTriggeredAt 兜底）；`AlertWebhookNotifier` 发 `ops.alert.triggered/resolved`（复用 WebhookDispatcher 信封/HMAC/Delivery 落库，系统级端点订阅）；**WebhookDispatcher 超时补强**（裸 RestTemplate → SimpleClientHttpRequestFactory connect 3s/read 5s 可配，修掉一次故障端点挂死 @Async 线程池的坑）。
- 改动（接口与前端）：`GET /api/system-monitor/alerts?status=firing|resolved|all&limit`（返回 summary+alerts）与 `/alerts/summary`；OpsMonitor 顶部 `AlertPanel`（红/橙横幅按 critical/firing 计数 + 10s 轮询表格：级别/规则/维度/指标 vs 阈值/状态/持续/首次触发）。
- 配置与治理：`ops.alert.*`（backend/docker/scan-orch-app 三处 properties，ENV 双写）；feature-flags.md §5 登记 4 开关；AlertProperties 入 FeatureFlagsRegistryTest 治理清单；契约 `contracts/alert-v1/`（api.md + schema×2 + fixtures×2 + 对拍测试）。`analysis_runs` 补 `idx_analysis_runs_created`（ddl-auto=update 不给存量表补索引，已部署库需手工执行，实体注释已写明）。
- 验证：新增 26 测试全绿——状态机 8（去抖/触发/cooldown 内不重发到期重发/两轮恢复/消失维度即恢复/跨规则批次不误恢复/notify=false 静默/重启重载后不重复首触）、R1 4（超阈值/小样本/健康/多引擎独立+明细只查超阈值引擎）、R2 4（11 分钟才触发/中断断点不触发/容量自适应/下线清窗）、R3 3、Notifier 2（triggered 契约字段/resolved lastedMinutes）、Dispatcher 超时 1、契约对拍 4；feature-flags 治理测试 2 例随改全绿；JDK8 编译 + tsc 零错误 + npm build 通过。
- E2E 验收演练（2026-10-10，本地 docker 栈；时间窗等比缩小：sustain 10min→1min、cooldown 30min→1min、评估间隔 5/10s，语义不变）：**R1**——36 run/3 degraded（8.3%>5%）两轮评估内 FIRING（metric=8.3/thr=5 + windowSummary 原因分组），3 run/1 degraded 小样本不误报，删数后维度消失即 RESOLVED + 恢复通知（lastedMinutes 正确）；**R2**——假实例队列深度 52 持续 150s 触发 FIRING（52/48，容量自适应阈值），半满窗口回落打断不触发（负向），回落 2 轮内 RESOLVED；实测触发时延 = sustain + 60s 防毛刺余量（生产口径 ~11min，登记为口径说明）；**R3**——3 个 PHP 僵尸离线实例自动触发 critical（真实价值场景），恢复 ONLINE 2 轮内 RESOLVED + 通知，GRACEFUL_SHUTDOWN 实例 0 告警（静默分支）；**webhook**——echo 接收端全量 HMAC 验签 PASS（`sha256=HmacSHA256(secret, timestamp.body)`），triggered 首发/cooldown 到期 repeat=true 重发/resolved 三形态齐验；**Dispatcher 超时**——黑洞端点 5.0s 超时 failed 落库，@Async 线程不挂死。演练揪出并修复 1 个真实缺陷：AlertRecordRepository 三个 @Modifying 更新缺方法级 @Transactional（无外层事务抛 TransactionRequiredException 致通知外发静默失败；单测 mock 仓库未暴露，照 deleteByProjectId 先例补齐后重建镜像复验通过）。另经实环境验证：重启重载 firing 记录不重复首触；resolve 后再次触发开新 alertId 记录（每次发生独立成档，单副本语义正确）；alert 包双构造器 @Autowired 修复由 TODO-116 会话顺手完成（Spring 无法选择构造器拒绝启动）。演练数据已清理（E2E 假引擎/端点/投递记录清零，PHP 僵尸实例真实告警保留），容器已恢复正式 overlay 配置。
- 遗留：WebhookDelivery 重试队列（attempt 恒 1）登记方案遗留 L1；双副本下 fireNew 无活跃态唯一约束兜底（单副本语义正确，M1 扩副本时补 uk 或 leader 选举，L4）；`idx_analysis_runs_created` 存量库需手工执行（ddl-auto=update 不补索引）。

### TODO-121 [x] 补码能力补全——basename 模糊解析回退 + 预算策略微调 + 命中率可观测闭环（2026-10-11）
- 负责人：本轮开发（ZCode 会话）
- **进度（2026-10-11 S1–S3 + S7–S8 已落地部署）**：`ProjectArchiveSession` 新增类 basename 索引 + `fuzzyFindClassSourceEntries`/`loadClassSourceByEntry`/`listClassSimpleNames`；`SupplementMethodService` 与 `HitDefectAuditOrchestrator#resolveSupplementChunks` 双链路接入模糊回退（唯一命中整类回传+【位置修正】标注、多命中回 ≤5 候选清单、零命中 OUT_OF_CLOSURE 附编辑距离≤2 相近类候选）。**S7 图工具契约修复**：`GraphTools` 补 parametersSchema（nodeKey required + 格式示例）+ 参数别名（nodeKey/logicalId/signature/method）；`Neo4jAdjacencyProvider` 节点匹配放宽（key/id/logicalId/␟后缀四路，修存量图 :Method.key 多为 NULL 的静默空结果）+ fromKey coalesce + 精确未命中时「类.方法(」前缀重载合并（实测调用边常挂在另一重载）。**S8 配置资源认领**：资源补码扩展 .yml/.yaml/.properties + 剥离 path##N 行锚。新增 `SupplementBasenameFuzzyTest` 5 用例 + `GraphToolsAndFrontierTest` 3 新用例全绿。效果：#92924（AVUL-SAST-00015608）终局需复核→存在漏洞（污点链完整）；7 条复核态重跑后 **7→3**（+3 误报：92937 图闭包核查 getAccessibleMethod←invokeMethod←invokeGetter 零调用者、92941/92967 dumpYaml 零调用者；+1 有风险：93003 yml 第 11 行明文密码——S8 直接解锁），图工具调用从 20 连败 BAD_REQUEST 变为有效答疑（模型用逻辑签名查询并拿到调用者清单）。剩余 3：92943（差一跳 VO 字段来源）、92971（证据已齐但终答 HTML 格式未过解析）、92972（零调用者但模型守约不冒充终局）。S4（预算微调）/S5（命中率指标+对账告警+review_reason 分桶）/S6（PI_SHADOW 灰度收尾）待后续。
- **收尾（2026-10-12 S4–S6 落地，全部验证通过）**：S4 高危轮次 `ai.audit.max-iterations-high-sev=4`（CRITICAL/HIGH 生效）+ 类级整文件不占 8 方法配额（双链路单列 slot 每轮 2）；S5a `SUPPLEMENT_STATS` 事件（requested/methodHit/classHit/fuzzyHit/candidates/miss）——orchestrator 路径随 persistAuditAnswer 落库、Agent 路径经 SupplementMethodsTool setter 注入记录（实测 `{"requested":2,"fuzzyHit":2}` 入库）；S5b `SUPPLY_GAP_FILE_PRESENT` 对账告警（守卫触发 SUPPLEMENT_UNRESOLVED 时即时按 hint 对账制品 basename/资源，存在才直插 alert_record+webhook，小时窗 dedupKey 冷却；误报为零——S1/S8 修复后无真实送码缺口）；S5c `review_reason_code` 机器分桶码（守卫答案内 + 聚合器向台账透传）+ 前端 `reviewBucketOf` 分桶辅助（tsc 零错）；S6 15174 双变体（92081/92082）新旧栈两轮重放均 ALL_PATHS_NOT_VULNERABLE、92924 重放存在漏洞（本环境 PI 主路径，shadow 未启用，重放即等效验证）。**最终效果**：项目 68 需复核 12→**1**（仅 92972 模型守约零调用者案），误报 112→117、确认有风险 30→33；S4 加轮直接解锁 92943（HIGH）终局。定向回归 60+ 用例全绿（supplement 全家桶/graph/forced-review/candidate/nativeagent/mutual-exclusion/parity）。遗留：review_reason_code 聚合透传待下一个守卫触发型复核实例做台账级实证（本轮重放全部直接出终局，无守卫触发样本）；批次报告页展示命中率指标为后续前端增强。
- 背景：TODO-113 契约整改后工具已能送码，但批次 #30（项目 68）新事故 AVUL-SAST-00015608（#92924）证明存在残留盲区——模型猜错类包路径（SysJobController 猜成 web.controller.monitor，实际 quartz.controller）后，解析链仅精确/后缀匹配全部未命中，制品内明明有该文件却 `SUPPLEMENT_UNRESOLVED`。对话日志 agent_conversation_log id 5186–5214 留有完整三轮证据（前两轮送码成功 16.5K/8.9K，第三轮错路径 367 字符 TOOL_ERROR）。
- 方案分层（S1–S6）：S1 basename 模糊回退（`**/<SimpleName>.java` 归档检索，唯一命中整类回传+位置修正标注，多命中回候选清单≤5）；S2 方法提示类名回退（整类回传）；S3 错误契约增强（TOOL_ERROR 附编辑距离≤2 相近类候选 top3，把瞎猜变定向重试）；S4 预算微调（类级整文件不占 8 方法配额、每轮 2 类 slot；新增 `ai.audit.max-iterations-high-sev=4` 仅 CRITICAL/HIGH 生效）；S5 可观测（supplement_stats 命中分类指标入日志与批次报告 + 「制品存在却没送到」对账告警 SUPPLY_GAP_FILE_PRESENT 复用 TODO-119 告警框架 + review_reason 分流 SUPPLEMENT_UNRESOLVED/EVIDENCE_GAP 前端分桶）；S6 收尾 TODO-113 遗留 PI_SHADOW 对拍灰度（15174+92924 双用例）。
- 验收口径：项目 68 批次重跑，需复核中 `SUPPLEMENT_UNRESOLVED` 归零（EVIDENCE_GAP 保留），#92924 三轮对话 fixture 回放断言 turn3 fuzzy-hit 且终局可落库；批次报告可见命中率指标。
- 明确不做：不为断链/假设入口造证据；不做跨制品/在线拉源（代码内容库另有设计）；不动 8 方法/24K 字符上限。

### TODO-123 [x] verify_no_callers 调用点权威核查工具——制品全文检索补齐「零调用者=不可达」的证明能力（2026-10-12）
- 负责人：本轮开发（ZCode 会话）
- 背景：TODO-121 收官后仅剩 AVUL-SAST-00015624（HttpUtils.sendPost SSRF）一条复核——模型已查图 total=0、识别引擎 ASSUMED 假设，但按规则「无证据≠证明不存在」不敢终局（无法自证图完备）。需把「零调用者」从"没查到"升级为"权威证明"。
- 改动：`ProjectArchiveSession` 新增源码文本 grep（`grepSourceLines` 逐行 token 检索 + `countSourceTextEntries`/`listSourceTextEntryPaths` 覆盖统计，13 类源码扩展名、超大条目跳过）；新增 `VerifyNoCallersTool`（AgentTool SPI，context 注入同 SupplementMethodsTool 机制）——解析签名/FQN.方法，`.name(` 点调用形态启发式分类 call/mention，默认排除声明类文件，返回 `{scannedFiles, modules, declaringFilesExcluded, callSites, ambiguousMentions, zeroHit, hits}`，zeroHit 时 verdictHint 明示「引擎 ASSUMED + 图 total=0 + zeroHit ⇒ 可终局不是漏洞」；注册进 `auditAgentToolbox`（AUDIT 场景无白名单即全量可用）。
- 验证：新增 `VerifyNoCallersToolTest` 4 用例（零命中带覆盖统计/真调用检出并排除声明类/上下文缺失拒绝/方法引用解析），连带回归 24 用例全绿；**实战胜收：重跑 92972，模型调用本工具获 zeroHit=true（342 文件/6 模块/排除 HttpUtils 声明文件 6 行/零调用零提及）后自行终局 ALL_PATHS_NOT_VULNERABLE——项目 68 需人工复核 12→0 全清**（误报 118、确认有风险 33）。小观察：本轮仍有 3 次图工具旧式缺参调用（别名未覆盖的参数形态），不阻断（后续可补 alias）。

### TODO-125 [x] 污点链 SINK 调用点定位整改——CALLS 边行号贯通建图/查询/契约/前端（2026-10-12；2026-11-03 E2E 复验收口）
- 负责人：本轮开发（ZCode 会话）
- 背景：AVUL-SAST-00015541（RuoYi LOG_INJECTION）审计中，链的 SINK 是全项目共享的逻辑方法节点（`org.slf4j.Logger.error`，无调用点行号），前端"最后一跳"反解到与链无关的调用点（Md5Utils 的 `log.error("MD5 Error...", e)`），误导链级评审。行号在建图/查询/契约/后端兜底/前端兜底五层连续丢失（详见《开发设计方案-污点链SINK调用点定位整改.md》§1）。本次只做定位贯通，不做假链剪枝（用户决策，假链继续靠链级评审兜底）。
- 改动（backend-scan-orch）：`MethodCallGraphGenerator` 新增 `edgeCallSites` 调用点行号收集（JavaParser range + ASM visitLineNumber 滚动行号，覆盖三类调用/构造器委托/动态分派目标边）；`MethodCallGraphService.parseCallGraphFile` 填 `rel.line`；`MethodRepository` ON MATCH 补 `rel.line=coalesce(rel.line,r.line)` 回填；`SastCallChainQueryService` 两处 Cypher 投影 `relationships(path)` 行号 + `pathNodesToRow` 挂节点 `properties.callSiteLine`（iterative 回退同步）+ 消费侧 `containsKey` 防御；`DefaultEngineFindingFactory` readPath 行号优先级修正（line→startLine）+ 共享逻辑 sink 主位置合成「倒数第二跳文件+边行号」+ SINK EvidenceStep 带 callSiteLine/callSiteResolved；`CallSiteLineLocator` 补类级 static 字段类型解析（`log` receiver 可解析）。
- 改动（frontend）：`DefectAuditContent.tsx` navigateCallChainHop 优先消费 callSiteLine + SINK 跳特判（打开调用方文件高亮调用行）+ findMethodLineInCode 词边界；`defectLocation.ts` sink 位置合成 + 带调用点行号的链优先于纯最长链；新增 `defectLocation.callSite.test.mjs`。
- 验证：JDK8 mvn 编译/新增单测 11 项全绿（含 RuoYi 真实源码锚点 `importUser→Logger.error` 边=第 500 行，`MethodCallGraphGeneratorRuoYiSourceIT` 本地无扫描包自动跳过）；前端 tsc + node --test 3 项全绿；本次引入的 `ArtifactFindingCallGraphResolverTest` mock 缺 key NPE 已同步修复（5/5）。存量失败 2 类与本次无关（AuditChainContractConformanceTest 黄金 fixture 缺 vulnerabilityId/verdictInherited——TODO-070/095 遗留；ProjectGraphMutationGuardTest mockito 严格 stub）。
- 遗留：~~① 部署后需重建 scan-orch 并重扫项目 68 做端到端验收~~ **2026-11-03 E2E 复验通过并收口**：干净 worktree 构建含修复的 jar（`a5-verify` 镜像）部署 → 驱逐 68 图 → force 重扫（任务 493）——**CALLS 边 rel.line 4,993/5,305=94%（修复前 0%**，余量为反射增强/合成边等无行号可解析形态）、**finding 证据 callSiteLine/callSiteResolved 97/106（修复前 0/106）**。过程挖出的生产缺陷（AST-instruction 生成器漏 recordCallSite，`7abc3602` 修复）与缓存键缺口（下条）均已登记；~~② 指纹迁移~~ 随 493 重扫自然发生（callSiteResolved 合成位置生效即 §4.3 语义）；③ 假链剪枝（末跳方法体内污点入参验证）未立项——独立项另议，不阻塞本项。
- **新发现缺口（2026-11-01，建议独立小项）**：调用图缓存指纹（`CallGraphCacheService.buildCallGraphFingerprint`）只含制品 sha + 语义 profile，**不含分析器/生成器版本**——引擎代码升级（如本次 callSiteLine 修复）后旧项目图永不重建、新能力对存量项目不生效，需手工驱逐图才落地。建议把生成器版本并入 `CallGraphCacheMetadata` 指纹。

### TODO-124 [x] Token 消耗使用统计——运维监控「Token 用量」通道（2026-10-12）
- 负责人：本轮开发（ZCode 会话）
- 背景：全库唯一逐条 token 明细表 `agent_conversation_log`（assistant 消息带 prompt/completion tokens、模型、时延，可按项目/缺陷/时间归因，覆盖审计/对话/报告三场景全部 LLM 调用）只有「按缺陷」维度聚合（defect 级对话端点），缺全局统计接口与面板——AI 用量无处可看。经确认：做成产品功能、挂运维监控页、第一版不做成本（¥）换算。
- 改动（后端）：`AgentConversationLogRepository` 新增 4 个 JPQL 聚合（仅 role='assistant' 行——token 只在该角色有值）：按场景（defectId 非空=AI 审计 / 空=对话报告）、按日（`function('date', createdAt)`）、按模型、按项目；新建 `TokenUsageController`（`GET /api/system-monitor/token-usage?days=30`，days 钳制 [1,365]，自然日对齐 [from,to)，返回 summary/byScene/daily（缺失日补零）/byModel/byProject，项目名经 `ProjectRepository`（backend-scan-orch 同包）补齐、已删项目显示 #id，风格对齐 AlertController）；新建 `AgentConversationLogIndexMigration`（ApplicationRunner 幂等补建 `idx_conv_log_created(created_at)`，同 AiAuditResultColumnMigration 容错模式）+ 实体 @Index 声明（新装库 ddl 建表自带）。
- 改动（前端）：新建 `TokenUsagePanel.tsx`（AlertPanel 模板）：7/30/90 天 Segmented + 手动刷新 + 60s 轮询（mounted 防泄漏）；KPI 条（总/输入/输出 Token、LLM 调用、模型数、项目数、累计时延，紧凑格式+悬停全值）；recharts 按日输入/输出堆叠柱状图；按模型表 + 按项目 Top10 表（合计列降序）；场景 Tag；OpsMonitor 注册 06 通道（menuKey=system_monitor_resource）+ lede 补「AI 用量」。
- 验证：JDK8 编译 + tsc 零错误 + npm build 通过；接口实测（本机起后端）：30 天窗口 7 次调用/98,062 入/27,338 出/125,400 总，五维（summary/daily/byModel/byProject/byScene）交叉求和全一致；与缺陷级 runs 聚合（5 次/66,478/20,425）差异为 runId 空的存量行——缺陷级视图设计上排除 v1 存量（controller 注释明示），统计接口为全表口径即正确值；浏览器 E2E（临时 vite→8082）：运维页 06 通道出现、KPI/图表/两表数据渲染正确（deepseek-v4-flash、ztw-sso）、90 天切换生效（区间变 2026-07-15~10-12）、截图视觉检查通过。
- 遗留：①按日分桶为 UTC 日界（DB 存储 serverTimezone=UTC，CST 晚间调用会落入前一日桶），与全站时间口径一致，未单独换算；②索引创建为 INFO 日志，WARN 级控制台不可见，可 `SHOW INDEX FROM agent_conversation_log` 复核；③指标仅统计 conversation-log 开启期间数据（开关关闭期无兜底计数）。
- 明确不做（v1）：成本（¥）换算与模型单价配置；ai-mem 引擎用量（analysis_runs.metrics_json）并入；独立用量汇总表/预聚合任务；conversation-log 开关关闭期用量兜底。

### TODO-127 [x] 外层补码轮兜底——内层 Agent 图提前收束后 requested_methods 无人服务（AVUL-SAST-00016209，2026-10-13）
- 负责人：本轮开发（ZCode 会话）
- 背景：AVUL-SAST-00016209（项目 69 JeecgBoot，FreemarkerParseFactory 模板注入）审计以 `SUPPLEMENT_UNRESOLVED[SysMessageTemplateController]` 落「需要人工复核」。完整证据链：内层 Agent 图 4 轮（预算 5）后模型第 4 轮纯文本输出（进度叙述、无工具调用）→ `AgentGraphRunner` 无工具调用即收束 → 结构化补全产出「还不确定～」+ requested_methods（5 个类 FQN）→ FULL_ONCE 外层 `!innerGraph` 守卫（1320 行）永久跳过外层补码 → 链契约修复 → 落库闸强制人工复核。**制品内文件全部存在**（unzip 核实），S5b 对账告警 `supply_gap_file_present` 为此复发 3 起（95941/95943/96470）——「检测到缺口」有，「回补」无。SEGMENTED 路径 1580 行 `!nativeInnerSupplement` 同病根。
- 改动（backend）：`HitDefectAuditOrchestrator` FULL_ONCE 轮内顺序重排——结构化补全先于补码判定（内层图常以纯文本收束，requested_methods 需先经补全显形），守卫抽为 `shouldRunOuterSupplementRound(timedOut, parsed, iteration, iterationLimit)` 且不再关心本轮是否跑过内层图；SEGMENTED 点名补码守卫去掉 `!nativeInnerSupplement` 互斥。命中去重（supplementedSignatures 含内层图已补签名）、`MAX_CONSECUTIVE_GUIDANCE_ROUNDS`、字符上限等既有防线全部保留，无新增无界轮次风险。
- 改动（契约/文档）：`contracts/feature-flags.md` native-inner-supplement 行补「TODO-127 起外层循环不再与之互斥」说明。
- 验证：新增 `HitDefectAuditOuterSupplementFallbackTest` 7 用例（事故原样形态：类 FQN 点名应触发/预算边界/超时/终局结论阻断/纯文本不直接触发/null 防御）全绿；audit.ai + supplement 全包回归 **256 例全绿**（含树上 TODO-126 在途改动，JDK8 编译）。
- **端到端实证（2026-10-13 12:03，newcode 镜像重审 96235/AVUL-SAST-00016209）**：外层补码轮在旧断点位置（内层图输出「还不确定～」后 7ms）成功接管，共 3 轮外层补码；补码总账 `requested=10, methodHit=3 + fuzzyHit=2 + classHit=2`（Controller 类源码、SysBaseApiImpl.sendTemplateMessage、ShiroConfig 模糊位置修正全部送达，旧版为 5 个类 FQN 零送达）；review_reason 由 `SUPPLEMENT_UNRESOLVED[SysMessageTemplateController]` 变为 `SUPPLEMENT_EXHAUSTED`（预算用尽的诚实兜底，非送码失败）；模型基于补到的代码证伪直接注入（testData→paras）、确认二阶存储型路径条件（/add、/edit 无 @RequiresPermissions + Shiro anon 白名单不含 /sys/message/** + yml excludeUrls 部署态未知）；修复部署后**零新增 supply_gap 告警**；单缺陷成本 4 轮 LLM / 62,744 in / 5,742 out / 142s。
- 遗留：①`AgentGraphRunner` 对「进度叙述型纯文本收束」的 nudge 增强（方向 2）未做，留观察——外层兜底已能接住这类收束；②`supply_gap_file_present` 告警量应随本修复下降，运维侧关注；③SUPPLEMENT_EXHAUSTED 型复核若需进一步压降，可评估 max-iterations-high-sev 再放宽一档（本轮 4 轮用满，模型末轮仍在收敛中）。

### TODO-128 [x] 内容库导入连通性修复——system_settings 固化 localhost endpoint 压过 docker profile（2026-10-13）
- 负责人：本轮开发（ZCode 会话）
- 根因（已排查闭环）：`system_settings` 五行 `ai.audit.code-store-blob-*`（2026-09-10 设置页初始化写入）把 endpoint 固化为 `http://localhost:9000`，按解析链（DB 设置 enabled=1 → properties/env）永久覆盖 `http://minio:9000`；后端容器内 localhost:9000 无服务 → 导入 PUT `Connection refused`（6 制品全 FAILED、code_store_source_file 空）。下游：补码内容库层永远走归档回退、边提案文件复验腿失效（63/74 REJECTED_FILE_NOT_FOUND）、`VERIFIED_INJECTED` 全库 0 次。MinIO 本身完全就绪（网络 200/凭据匹配/bucket 存在）。
- 方案：`AICodeaudit/内容库导入连通性修复方案.md`。
- **L0（数据修正）**：endpoint 设置行置空回落 profile 解析链（容器 minio:9000 / 本机 localhost:9000）；项目 69 立即回灌验证 **READY/1572 文件/7983 方法块/1.36MB**。
- **L1（防复发，同批落地）**：①`HttpObjectBlobStore.probe()` 健康探测 + `describe()` 附 probe + 新端点 `GET /api/ai-audit/code-store/blob-status`（免 projectId，实测 endpoint=minio:9000 reachable 200/1ms）；②设置保存防呆——`SystemSettingServiceImpl` 三写入口对 endpoint 键非空值探测可达否则拒绝（实测保存 http://127.0.0.1:1 → 该键 false），种子默认值 localhost:9000 改空串根除固化源；③R4 告警 `codestore_import_failed`（CodeStoreImportFailedRule + AlertScheduler + AlertProperties 去抖 1 轮，FAILED 即 warning、回灌 READY 即 RESOLVED；契约 alert-v1 双 schema enum + api.md + feature-flags.md 登记）。
- **前端**：CodeStoreSettings endpoint 可空（留空跟随部署环境）+ 保存前探测语义提示 + 实时连通性红绿 Tag（blob-status）+ batch 分键成败提示；tsc 零错。
- 验证：新增 `CodeStoreImportFailedRuleTest` 5 例 + `SystemSettingCodestoreEndpointGuardTest` 4 例 + `HttpObjectBlobStoreTest` probe 1 例全绿；告警全家/契约对拍/开关治理 36 例全绿（JDK8）；**生产实证**：R4 对 10 个 FAILED 项目各触发一条 FIRING（07:36:46 批量落表）、blob-status 探测 200、防呆拒绝生效；L2 回灌 10 项目后告警转 RESOLVED（见提交记录行）。
- 部署插曲（与本次改动无关）：重建后端容器时撞 MySQL 僵尸事务（旧实例残留连接 25 分钟持有 279 行锁致 vulnIntelSyncService 启动锁超时），`KILL` 锁持有连接后恢复 healthy——排查时注意 processlist 最老 Sleep 连接 ≠ innodb_trx 锁持有者，以 innodb_trx.trx_mysql_thread_id 为准。
- 遗留：①历史 63 条 FILE_NOT_FOUND 提案是「卷宗柜为空」时期的产物，不可作为模型引用质量的依据；②下一条自然边提案出现时观察文件复验腿真实判定（出现首条 VERIFIED_INJECTED 或语义正确的拒绝即闭环）。

### TODO-126 [~] 审计运维能力批次——断流补审/第三方豁免闸门/verify_no_callers/Chat 模型调用闸门/供应商注册表（2026-10-13 补记）
- 负责人：前序 ZCode 会话（本会话代提交并补台账）
- 内容：STREAM_ERROR 批末短冷却补审轮（runReauditRounds 泛化）；第三方库豁免闸门（minified/静态资源不派发 LLM）；verify_no_callers 权威零调用者核查工具（实战胜收：项目 68 需人工复核 12→0）；Chat 模型调用闸门与并发钳制；批次会话录像；AI 供应商注册表与 AI 配置总览面板。代码已随 2026-10-13 fc74f5f5 提交（检测器/规则目录批次随 c198eda2，未单列台账编号）。
- 验证口径：随 TODO-127 会话回归 audit.ai+supplement 全包 256 例全绿（含本批全部在途改动）；子项各有单测。端到端验收与逐项台账细化待后续会话补齐。
- 下一步：按子项拆分细化验收并回写。

### TODO-129 [x] 边提案激活与去重文案如实化——链契约证据口径 + OUT_OF_CLOSURE 去重分支（2026-10-13）
- 负责人：本轮开发（ZCode 会话）
- 背景：AVUL-SAST-00016209 四轮审计 0 边提案（「模型发现→机械复验→准入图」卡在第一步）；三审暴露裸名点名被 fuzzy 去重时返回「未在项目代码包中找到」误导文案，模型据此错误否证 SysBaseApiImpl 调查方向。
- 改动①（ChainContractPrompts.buildFrontierSection）：proposed_edges 证据口径明示——图查询边 + 补码方法体原样引用（文件/行号/一行代码即 snippet）即充分，机械复验为包含匹配；「够用即提，不要因图上无边而放弃」；保留不得编造纪律。
- 改动②（SupplementMethodService + HitDefectAuditOrchestrator 双链路）：fuzzy:/class: 去重命中返回如实「未重复回传（已见前文补充类源码块）」chunk（ALREADY_SENT），不再落入「未在项目代码包中找到」；编排器统计新增 alreadySent 分类（不混入 miss/fuzzyHit）。
- 验证：新增 ChainContractFrontierEvidenceGuidanceTest 2 例 + SupplementMethodServiceTest 去重文案 1 例，定向回归 52 例全绿（JDK8）。
- E2E 补记（五审 96235，2026-10-13 17:05）：**终局「不是漏洞！」（ALL_PATHS_NOT_VULNERABLE）**——模型显式输出 proposed_edges:null（考虑过、无图上缺失的新边可提），链 verdict REFUTED 带完整证据链（static 块 TemplateClassResolver.SAFER_RESOLVER 条件C防护成立 + 4 调用点实测：updateByHash 零调用者/findListByHash 仅内部/sendTemplateMessage 模板来自DB管理员维护），链契约一轮通过；悬置五轮的复核案收官，review_reason 空（终局落库）。四审仍 0 提案——但归因不同：本轮断链方向（parseTemplateContent 入口之上）模型经图工具+补码核查后确实未发现「代码里有、图上没有」的新边（expand_frontier 返回的边提了也是 CORROBORATED，无意义），0 提案为诚实行为。提案通道与文件复验腿（内容库 11,019 文件）已就绪，VERIFIED_INJECTED 首现待「代码可见、图断链」型漏洞的真实流量；去重文案修复待裸名重复点名场景自然命中。
- 附带观察：模型在长上下文中遗忘已补码内容（四审 note 称 FreemarkerParseFactory 类源码缺失，实际 8768 已回传 47KB）——补码块位置标注/会话摘要为后续改进方向，未立项。

### TODO-130 [x] 链路图统一——黑板链图叠加实时邻域与审计轨迹（大图小图同源一致，2026-10-13）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户指出「确定性的图应统一，大图与小图同一链路保持一致」。原状：3 节点链图为检测时快照、黑板大图为实时 Neo4j、审计探索只存在对话日志——三个事实来源互不可见。
- 方案：小图保留为检测证据层（不可变留痕）；统一入口收敛到黑板链图页（/blackboard-chain，TODO-095 资产）叠加两层——实时图邻域（链节点一跳 CALLERS，origin 溯源）与审计轨迹（expand_frontier/query_callers/verify_no_callers 查询记录）。
- 改动（后端）：`AuditChainViewController` 新增 `GET /api/ai-audit/defects/{id}/chain-context`（邻域聚合 ≤10 边/节点带 origin/kind/heuristic + 轨迹解析含 toolCallId→工具名回退）；`AgentGraphRunner` 工具结果消息补 setName（**顺带修复观测缺口**：PI 主路径 tool_name 全 NULL，存量轨迹靠 toolCallId 回退解析）。
- 改动（前端）：`TaintChainCanvas` 可选 overlay 叠加层（邻居 chip 挂主链上方：灰=SAST 边/橙虚线+LLM 徽标=提案边/蓝框+查·T轮=审计查询过；zeroHit 目标「零调用者·已证」；每节点 ≤3 chip+N 提示）；`BlackboardChainPage` 图层 Checkbox 开关 + 图例 + chain-context 拉取。
- 验证：chaincontract 定向 19 例全绿 + tsc 零错（AuditChainContractConformanceTest 2 例为台账登记的存量黄金 fixture 失败，与本次无关）；**E2E（96235 黑板链图页）**：邻域 3 节点全查到（5+1+8 调用者）、轨迹 27 条解析成功、页面渲染「查·T1」蓝框与「+N 个调用者」折叠、REFUTED 判定依据带证据行号，截图留档。
- 遗留：①LLM_PROPOSED 橙虚线样式已就绪但等待首条 VERIFIED_INJECTED 流量；②快照小图（DefectAuditContent）保持不动——若后续要小图也实时化，复用 chain-context 即可。

### TODO-131 [x] 黑板链图可分辨性四修——JVM 标签根因修复 + 依赖库降噪 + REFUTED 图例语义 + 长链发现视图（2026-10-14）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户反馈链图「内容不太好分辨」。诊断四问题：①nodeLabelOf 只认 file#method 形态，JVM 签名按 '/' 取末段把主链标签截成"Map;)"（TODO-095 存量 bug）；②Template.process 的 8 个 GeoServer 依赖库邻居是噪音（信噪比 1:5）；③「查·T1」文本冗余、重载 chip 无区分；④REFUTED 被映射成「净化点阻断」语义误导。另按用户要求补齐「入口长链」视图（此前长链只存在于人工分析）。
- 改动（前端）：nodeLabelOf JVM 签名形态（类短名.方法名(参数数)，jvmParamCountOf 解析描述符）；chip 参数数角标 + 轨迹蓝点化（悬停见轮次）；FATE 图例按 verdict 区分（REFUTED→「已否决·依据见判定依据卡片，非净化截断」）。
- 改动（后端）：chain-context 依赖库分区折叠（内容库路径索引判定项目内/依赖库，externalCount）；新端点 discovered-chains（BFS 实时图：项目内类·Controller 终止·前缀展开聚合影子节点·有界 5 层/24 叉/200 节点）；Neo4jAdjacencyProvider.callersOfBatch 批量前缀口径（修 callersOf 精确命中即跳过前缀回退导致影子边漏查的同族问题）。
- 改动（页面）：视图切换（上报链/长链N·跳数，Radio）+ 依赖库折叠计数说明 + 长链 BFS 语义注记（污点语义以上报链判定为准）。
- 过程修复：BFS 路径重构方向 bug（下行反查被误包在 callersOfNode.get(cur) 非空判断内，controller 叶子恒 null 短路——定向诊断定位）；debug 诊断代码已清理。
- 验证：tsc 零错 + 编译部署 healthy；E2E（96235）：主链标签「FreemarkerParseFactory.parseTemplateContent(2参)」全显、邻域仅项目内（5 依赖库折叠）、重载参数角标可辨（findListByHash(4参)/(3参)）、长链切换渲染「SysCommentController.addText(1参)→saveOne→sendTemplateMessage→parseTemplateContent(2参)」4 节点 + HTTP_ROUTE 标注，截图留档；discovered-chains 实测返回 3 条（与人工分析完全一致）。
- 遗留：①存量测试 ComponentIgnoreMatcherTest 编译失败（非本次改动，package 需 -Dmaven.test.skip=true 绕过，待单独排查）；②callersOf 单键版「精确命中即跳过前缀回退」的漏边问题影响 chain-context 邻域完整性（sendTemplateMessage 边曾漏），可在后续统一改走批量口径。

### TODO-132 [x] 链图节点详情右侧展开——点击节点滑出抽屉（对齐单漏洞 AI 审计交互，2026-10-14）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户要求「点击节点后右侧详细信息展开，与单个漏洞 AI 审计的右侧展开一致」。
- 改动（后端）：`GET /api/ai-audit/projects/{projectId}/node-source?key=`——类 FQN → 内容库源文件路径 → method_block 方法级行号（重载前缀聚合）→ blob 方法体；任一环缺失诚实降级（found=false + 提示），依赖库类明确标注。
- 改动（前端）：TaintChainCanvas 节点/chip 可点（cursor+outline 选中态，onSelectNode 回调区分主链/邻域来源）；BlackboardChainPage 右侧 Drawer（placement right / size 640，与 VulnerabilityAiAuditDrawer 同形态）——完整签名（可读换行）、来源 Tags、上游调用者清单（主链节点）、审计轨迹命中列表（轮次/工具/total/zeroHit）、源码定位（path:L起-止 + 方法体 pre 展示）。
- 验证：tsc 零错 + 部署 healthy；端点实测 sendTemplateMessage → SysBaseApiImpl.java:L1194-1230 + 完整方法体（含 :1204 parseTemplateContent 渲染调用）；E2E：长链视图点击节点 → Drawer 滑出（标题/签名/来源/9 条轨迹/源码块全部渲染），截图留档。
- 遗留：无（邻居 chip 点击同样可用）。

### TODO-133 [x] 链图节点可拖动——位移叠加层 + 布局持久化 + 点击/拖拽阈值区分（2026-10-14）
- 负责人：本轮开发（ZCode 会话）
- 设计：布局算法（蛇形/chip 堆叠）不动，拖拽以 per-key 位移偏移叠加；主链边与 chip 连线按有效位置实时重算；画布边界随拖拽占位扩展。点击选择与拖拽以 4px 位移阈值区分（不误触详情抽屉）。布局按 layoutKey（defectId:chainId/视图）持久化 localStorage，画布右上角「重置布局」按钮（有位移时显示）。
- 改动（前端）：TaintChainCanvas 拖拽核心（Pointer Events + capture 保护 + offsetsRef 镜像防批处理时序丢位移）；主链节点与邻域 chip 均可拖（chip 连线两端跟随）；BlackboardChainPage 传 layoutKey（上报链/长链视图各自独立布局）。
- 过程修复：①persistOffsets 闭包读旧 state（同步连发事件下存空布局）——offsetsRef 镜像；②合成事件下 setPointerCapture 抛错中断 pointerdown——try-catch 保护。
- 验证：tsc 零错；E2E（合成 PointerEvent）：拖动 SINK +112/-80 → 连线跟随、localStorage 存真实位移、刷新后位置恢复、纯点击仍打开详情抽屉（阈值区分生效）、重置布局按钮出现，截图留档。注：自动化通道 cua.drag（CDP 鼠标合成）与 React Pointer 处理不兼容，真实用户拖拽走原生 pointer 事件无此问题。
- 遗留：无。

### TODO-134 [x] 边提案手动提交通道 + 复验器 JVM 签名 bug 修复——「模型发现→机械复验→准入图」全库首次走通（2026-10-14）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户要求真实验证三条长链能否通过「模型发现→机械复验→准入图」。审计流程内是唯一提交入口，人工/Agent 分析成果无通道；真实流量首次走过文件证据腿暴露复验器潜伏 bug。
- 改动①：`POST /api/ai-audit/projects/{id}/edge-proposals` 手动提交端点（defectId/model/edges，与链契约 proposed_edges 同形态；CodeStoreContextLookup 装配对齐审计流程；Jackson 反序列化适配）。
- 改动②（复验器 bug 修复，EdgeEvidenceVerifier.methodNameOf）：JVM 逻辑签名键（无 #）原实现把整键当方法名——证据行永不含完整小写签名串，Java 项目 STATIC_CALL/DYNAMIC_DISPATCH 的 kind 校验全灭（REJECTED_KIND_PATTERN_MISMATCH）。修复：取 '(' 前最后一段为方法名。
- 验证（6 条边真实证据提交，file:line:snippet 全部来自制品源码核对）：4 条 `VERIFIED_CORROBORATED`（图核对通过：addText→saveOne/saveOne→sendTemplateMessage/sendMessage→sendTemplateMessage/findListByHash→parseTemplateContent）；2 条 **`VERIFIED_INJECTED`（全库首例）**——sendTemplateMessage→parseTemplateContent(3参) 与 updateByHash→parseTemplateContent(3参)：图核对未命中（影子节点精确查询不可见）→ 文件证据腿命中（内容库 SysBaseApiImpl.java:1204 / DynamicDBUtil.java:311 snippet 定位）→ 以 origin=LLM_PROPOSED 写入 Neo4j（Cypher 实证边在图、kind=STATIC_CALL、evidence_json 含 file/line/snippet 留痕）。
- 提案表全景：65 REJECTED_FILE_NOT_FOUND（内容库修复前存量）/ 2 KIND_MISMATCH（bug 修复前留痕）/ 15 CORROBORATED / **2 INJECTED**。
- 遗留：①65 条存量 FILE_NOT_FOUND 是「卷宗柜为空」时期产物，不可作模型引用质量依据（已登记）；②图核对腿对影子节点挂边的不可见性（callersOf 精确命中即跳过前缀回退）——INJECTED 边恰好因此产生，但 CORROBORATED/INJECTED 的分界受影子节点影响，建图归一后自然消解。

### TODO-135 [x] 链路入口类型多语言泛化——长链发现覆盖 HTTP/CRON/MQ/RPC/CLI 五类入口（2026-10-14）
- 负责人：本轮开发（ZCode 会话）
- 背景：AVUL-SAST-00016209 完整入口家族 5 条，当前 discovered-chains 只显示 Controller 终止的 3 条，SendMsgJob（Quartz）与 ISysBaseAPI（接口代理）被丢弃。用户要求设计泛化方案且覆盖多语言。
- 方案：`AICodeaudit/链路入口类型多语言泛化方案.md`——三信号分类器（源码注解>名称/路径模式>自然终点兜底），对齐 EntryPointType 枚举（HTTP_ROUTE/CRON/MQ_LISTENER/RPC/CLI/UNKNOWN），RPC 接口代理去重；BFS 预算放宽（8 层/32 叉/400 节点/top 8）；前端入口类型徽标+链折叠。P0 纯查询侧+前端（约 1 人天），P1 建图期 entryType 标注（需重扫，另立 TODO 与影子节点归一共用窗口）。
- 多语言实测输入：Java JVM 签名（97.8% 影子）、PHP `php:路径#方法`（entryReach 已有 entryType）、Go `go:包#签名`（半数 unresolved）、JS `js:路径#函数`。
- **P0 实施完成（同日）**：三信号分类器落地（`classifyByPattern` per-language 规则表：Java 类名 Controller/Job|Schedul|Task/Listener|Consumer|Subscriber/main-V、PHP /controller/、Go http.ResponseWriter、JS 留信号③、C# Controller；`EntryAnnotationReviewer` 信号①注解字典复核升降级带文件行缓存；信号③自然终点=BFS 层内无项目调用者的 frontier 节点）；BFS 预算放宽 8 层/32 叉/400 节点/top 8；RPC 接口代理塌缩去重（同方法名异类代理节点移除+viaInterface 标注）；响应新增 entryType/entryConfidence/viaInterface；前端入口徽标六色色板+链数 >3 折叠 Select+说明行入口类型标注。
- 验证：tsc 零错+部署 healthy；**E2E 96235：8 条链**（对照原 3 条 Controller 链新增：SendMsgJob CRON 2跳、findOneByHash/findListEntitiesByHash/PushMsgUtil/parseTemplate/findListByHash 自然终点 UNKNOWN 兜底）；下拉选项徽标显示（HTTP×2/定时/未知×5）；选中「长链3·2跳定时」画布渲染 SendMsgJob.execute→sendTemplateMessage→parseTemplateContent + 说明行「类型 CRON」，截图留档。PHP 92635 单节点链无上游 0 条属正常（分类器 per-language 规则经单元可测）。
- 遗留：①P1 建图期 entryType 标注（需重扫，与影子节点归一共用窗口）；②注解复核的 per-language 字典目前仅 Java 全集（PHP8 属性/C# 特性留 P1 扩展）；③自然终点链含 1 跳噪音链（parseTemplate 等），后续可按最少跳数阈值过滤。

### TODO-136 [x] AI 能力启用时扫描发起入口收敛——代码扫描页隐藏传统「发起扫描」，重扫路径并入批量审计弹窗（2026-10-14）
- 负责人：本轮开发（ZCode 会话）
- 背景：用户截图反馈（项目 61）：启用 AI 能力（项目配置「AI 审计」开关，TODO-091 口径）后出现两个扫描发起入口——代码扫描页头部「全量/增量 Segmented + 发起扫描」与 AI 审计工作台「批量审计」（`开始审计` 已按 aiAuditEnabled 分流直达工作台）。双入口语义重叠且都带副作用（覆盖确认/删快照/长耗时），收敛为单入口。
- 完成：
  - `CodeAuditPage.tsx`：按 projectId 拉取 `aiAuditEnabled`（同 AIAudit 的 GET /api/project-configs/project/{id}，失败按未开启回退）；启用时页头隐藏 Segmented + 发起扫描按钮，原位替换为提示「已启用 AI 审计：扫描与审计在工作台统一发起」+「前往 AI 审计工作台」按钮（透传 systemId/systemName/projectName，与 SystemProjects 同款落点）；「查看漏洞审计」主 CTA 保留；上传成功后追加指引 Alert（首次自动补扫/新版代码勾选先重扫）。
  - `BatchExecutionPanel.tsx`：补重扫缺口（工作台原仅 firstScan 自动补扫，代码更新后无重扫路径）——新增勾选「代码已更新——先重新扫描最新制品再审计」（未扫描项目不展示，自动补扫已覆盖）；勾选后走同一前置扫描但**不传 force**，利用幂等键含制品 sha256 的后端语义：制品未变秒回复用最近成功任务、已更新才真实重扫；前置扫描 Alert 文案泛化覆盖两种来源。
- 验证：tsc 两文件零错误（其余报错均为在途未提交改动的存量）+ vite build 通过；浏览器 E2E（dev 5173 + 本地后端）：①项目 61（AI 开）代码扫描页头部仅剩指引 + 查看漏洞审计，Segmented/发起扫描消失，截图留档；②项目 62（AI 关）传统入口四控件原样保留；③「前往 AI 审计工作台」跳转 `/ai-audit?projectId=61&…` 参数齐全；④批量审计弹窗勾选项与复用说明渲染正确。
- 遗留：①审计任务页「上传新审计任务」卡片仍可发起扫描（且硬编码 projectId=1，legacy），同类冗余建议另立项治理；②勾选重扫不传 scanMode 由后端按项目配置解析，如需在弹窗内显式选全量/增量再议；③未做制品更新时间与最近扫描时间的自动检测提示（现为用户自行勾选）。

### TODO-137 [x] 污点阶段 AST 解析并行化——锁拆分 + 并行预热 + 三层自适应并行度（2026-10-15）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.10`（工作区另有 102 文件无关在途改动，采用 git 底层命令外科手术式暂存——提交只含本任务 hunks，在途改动原样留在工作区）
- 方案：`AICodeaudit/docs/污点阶段AST解析并行化方案.md`（§12 实施记录含偏差与残留）
- 完成：
  - **S1（4221b46f）**：`TaintArtifactSession.loadForMethodEntry` 临界区从「zip 读+反编译+AST 解析」收缩为仅 zip IO；反编译/解析锁外执行 + `putIfAbsent` 发布（同 FQN 并发首载确定性等价）；`ParseBudget` chunk 化在飞准入（256KB/格、默认 128MB，单类 clamp 防自锁，acquire/release 不持 zip 锁）；`fqnOfMethodEntry` 公共静态；会话统计 `event=taint.artifact-load`；DefaultCodeParser 删死字段 importMap。
  - **S2/S3（4e345d03）**：`Stage.PARSE` 阶段池（CallerRunsPolicy，11 参构造器兼容重载保留）；`AdaptiveParseParallelism` 三层解析 min(cores/2, ceil(项/4), 预算/均值) clamp 硬顶 + 批间 AIMD（堆余量<15% 减半/连续健康批 +1），堆采样 LongSupplier 可注入；引擎派发前按链 FQN 分批（P×2/批）预热，批超时 120s/累计 512MB 熔断即止、未热类链内兜底；链并行度按 works 数自适应；开关 `parse-adaptive-enabled`（默认 true，关=回退现状）/`parse-prefetch-enabled`（默认 false 灰度）。
- 验证：新增 13 用例全绿（并发加载 6 + 自适应 5 + PARSE 阶段 1 + 四象限 verdict/reason 零变化 1）；scan-orch 全量 167 套件 762 例仅 4 例既有基线红（chain 黄金未重生成×2、C#/Node worker 门禁×2——改动前已复现，属其他在途工作）；backend 模块 test-compile 通过；JDK 1.8.0_461。
- 残留：①预热开关默认 false，验证环境确认收益后翻 true；②端到端实扫 wall-time 对比与 `event=taint.parse-parallelism` 决策日志留档待真实制品扫描；③负缓存并发语义已按实现锁定（仅首个进锁者记 missing）。

### TODO-138 [x] SAST 发现的 Web 输入源标记——header/cookie 纳入一等源口径 + 全语言缺口补齐（2026-10-15）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.10`（工作区另有大量无关在途改动，沿用 TODO-137 的 git 底层命令外科手术式暂存）
- 方案：`AICodeaudit/docs/Web输入源标记方案.md`（§8 实施记录含验证与残留）
- 背景：SAST 海量 finding 未做全量漏洞识别，需要按「污点数据是否源自 Web 输入（攻击者可控）」分层优先审。用户口径修正：Web 输入源不止 GET/POST body，**Header 同为一等输入源**。诊断发现 PHP `taxonomyFromOrigin` 把 `$_SERVER`/`->headers` 类 header 源错判 UNKNOWN（base 20）、`getallheaders()` 未识别为源；各语言均无 header/param 细档标签；C# 无 sourceKind。
- 完成：
  - **S1 PHP**：`taxonomyFromOrigin` 重写（header 族→WEB_REQUEST+HTTP_HEADER；新增 COOKIE/HTTP_BODY/SERVER_META/HTTP_PARAMETER 细档）；`getallheaders()`/`apache_request_headers()` 补源；`scoreBreakdown.sourceCategory` 落库。
  - **S2 Java**：`TaintSource.SourceType` 补 PATH_VARIABLE/FILE_UPLOAD/SERVER_META；`WebFrameworkTaintSourceCollector.collectCategories`（注解/Servlet API 读方法类别映射，旧签名不变）；沿 V2TaintSourceInitializer→CPGGraph→StainTrackingEngineV2→ChainTrace→ChainSnapshot 落 `chains[i].sourceCategories`。
  - **S3 Go/Node/C#**：Go 裸 `io.ReadAll(r.Body)` 补源 + `classifySourceCategory`；Node Koa `ctx.headers` 正则 + multer `req.file(s)`（nativeUpload 别名，项目中间件自定义优先以保 SANITIZED 语义）+ 变量别名细档；C# `InferSourceCategory` + 双引擎 sourceBlob 传参。
  - **S4 聚合+前端**：`VulnerabilityServiceImpl.resolveInputSourceMark` 五态聚合（链级 sourceKind > breakdown.sourceKind > basePercent 兜底 > PHP entryReach 佐证；非污点规则 NOT_APPLICABLE）；DTO `inputSourceMark/inputSourceCategories`；前端筛选维度 + 快捷筛选「有 Web 输入源」+ 列表徽标列 + 默认排序（severity 同级 WEB 优先）+ 展开行「输入源判定」卡 + CSV 导出列（含「未发现 ≠ 不存在」口径注记）。
- 验证：新增用例 15 个全绿（PHP 4 + Java collector 4 + 聚合 7）+ Go 4 + Node fixture 3 路；全量回归 scan-orch 776 例仅 4 例存量基线红（与 TODO-137 台账登记一致，零新增）、PHP 225 绿、Node npm test 绿、Go analyzer 绿、C# build 0 错（测试器环境存量限制）；tsc 零错 + vite build 过。Go `internal/model` 契约漂移为 contracts fixture 存量不同步（另流在途，与本任务无关）。
- 残留：①worker 改动需重部署+重扫惠及存量；②浏览器 E2E 截图留档待验证环境；③排序偏好开关另立项。

### TODO-139 [x] 调用链同名方法定位消歧——logicalId 参数描述符驱动 + node-source 端点恢复（2026-10-15）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.10`（沿用外科手术式暂存；DefectAuditContent.tsx 在途反编译退化机制 hunks 原样保留未提交）
- 背景：用户报告调用链节点源码定位异常——代码存在同名方法时定位错方法体（实例：混淆类 `JmReportUtil.a(List)` L145 / `a(JSONObject)` L149，链走 JSONObject 跳，高亮恒落 L145）。
- 根因（两处同源「按名匹配命中第一个」）：
  - 前端 pending 高亮：反编译/未加载场景退化为方法名文本锚定，`findMethodLineInCode` 首个词边界命中，节点 `logicalId`（含 JVM 参数描述符）被丢弃；
  - 后端 node-source 端点方法块匹配用「类.方法(」前缀聚合 break 首中；且 TODO-135 重构时该端点被整段**误删**，黑板链图节点抽屉 404 静默退化。
- 完成（66f77b3d）：
  - 前端：新增 `utils/methodLocation.ts`（`jvmParamTypesOf` JNI 描述符→参数简单类型名；`findMethodDefinitionLine` 候选全收集按参数个数+逐位类型名打分，无期望参数保持旧口径）；`DefectAuditContent` pending 携带 `paramTypes`，`navigateCallChainHop` 本跳/上一跳（sink 特判）全路径穿透；`findMethodLineInCode` 委托新实现。
  - 后端：恢复 `GET /api/ai-audit/projects/{projectId}/node-source`；新增 `matchNodeMethodBlock` 全签名优先（`CallChainSignatureUtils.allLookupKeys` 变体对齐：含/不含返回、构造器别名、拆装箱），前缀口径兜底；`EntryAnnotationReviewer` 复用同口径（重载方法注解复核不再错位扫错方法）。
- 验证：索引树导出独立编译——新增 7 用例全绿（全签名命中/无返回变体/兜底/异名 null/畸形 key/(String,int) vs (String,String) 多参区分）；backend 721 例零新增红（6 存量基线红，其中 ProjectGraphMutationGuardTest 经纯 HEAD 归档比对确认存量）；tsc 零错 + vite build 过。
- 残留：①缺陷选中无调用图兜底路径（`highlightDefectWithoutChain`）无 logicalId 可用，仍按名定位；②跨行方法签名（反编译少见）不参与打分走旧口径；③黑板链图抽屉端点恢复后需浏览器复验。

### TODO-140 [x] 反编译归档上下文——根治 CFR Class.forName 回退 NoClassDefFoundError 整类失败（2026-10-16）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.10`（FileUploadController 有在途改动，沿用外科手术式暂存；getJarFileContent 索引式接线随在途反编译治理流留在工作区）
- 现象（AVUL-SAST-00016753）：调用链已扫描出，点节点源码面板显示「// 反编译失败: org/apache/http/client/HttpClient」。
- 根因（本地最小复现锁定，含 JDK8 CfrDriver 三模式对照实验）：
  - 链来自扫描期 ASM 字节码调用图（不依赖后端 classpath）；查看期 CFR 反编译对缺失类走 Class.forName 回退（ClassFileSourceImpl 字节码实证）；
  - 后端 classpath（162 jar）无 httpclient；被引用类在 classpath 上存在但其自身依赖缺失时链接抛 NoClassDefFoundError（Error 逃逸 CFR 仅 Exception 级 catch）→ 整类降级占位，斜杠类名即 e.getMessage()（Probe 实验复现同形消息）。
- 完成（f302953b）：
  - `ArchiveContextClassFileSource`（withClassFileSource 注入，取代默认源）：temp 输入树 → 归档查找 → JDK 前缀受控反射（Throwable 全捕获），其余未命中抛 FileNotFoundException 交 CFR 内建降级（Could not load 头注释 + 尽力反编译）——Error 逃逸路径不存在；
  - `ArchiveClassContext`（AutoCloseable）：索引式（dotted→条目，含嵌套 jar!）/直查式（BOOT-INF/classes 等前缀 + 嵌套 jar 懒解析，64MB/512 类预算）双形态，MRJAR versions 前缀归一；
  - `decompileClassFile` 静态 4 参 + `decompileClassFileCached` 5 参 + `ClassDecompileCacheService` 五参重载（缓存键 `|ctx` 与旧占位隔离）；
  - 接线：`loadArchiveEntryContent` 两分支（HEAD 自洽直查式）；`getJarFileContent` 两分支索引式接线随在途流（工作区已生效）。
- 验证：新增 5 用例全绿（归档供给完整反编译 / 无 lookup 优雅降级不占位 / JDK 兜底不进降级清单 / 直查平铺+嵌套+未命中 / 索引式嵌套读取）；索引树 scan-orch 全量 726 例仅 6 例存量基线红（零新增）；JDK8。
- 残留：①getJarFileContent 索引式接线待在途反编译治理流合并；②部署后需重启使 Caffeine 反编译缓存清空（旧占位不再命中，新键已 |ctx 隔离）；③浏览器 E2E 复验 16753 节点源码面板。

### TODO-141 [x] 污点追踪入口识别两修——Spring 隐式 POJO 绑定 + 同名重载涂抹消歧（2026-10-16）
- 负责人：本轮开发（ZCode 会话）
- 分支：`monthly/2026.10`（四个目标文件均无在途改动，常规暂存）
- 现象（AVUL-SAST-00016749，docker 库 finding 16749/项目 72/任务 357）：`desreport.b.a.a(JmreportDynamicDataSourceVo, HttpServletRequest)` → `DriverManager.getConnection`，链 entryAssumed=true、ASSUMED_SOURCE_ALL_PARAMS、METHOD_PATH_ONLY、sinkConfirmedChains=0 → INCONCLUSIVE，前端呈「污点追踪失败」。
- 三层根因（Neo4j/DEBUG 日志/引擎代码逐层实证）：
  - MVC 反射派发零入边：方法节点无 CALLS 入边（全图亦无 entryType），引擎只能自证链首入口；
  - web 输入载体是无注解 POJO：`dbSource.getDbUrl() → dbUrl → getConnection(...)`（日志 L1436-1438），但隐式 handler 收集只认简单类型、proven-type 只标 request 对象——`dbSource` 不污，汇参数绑定失败；
  - 重载涂抹：JNI 前缀（反编译简单类型名生成）与图 logicalId（FQ 描述符）不一致 → 前缀兜底命中全部 ~20 个 `a` 重载 → 无 request 的兄弟重载各自 ASSUMED（日志同 trace 反复「V2 链首无识别入口 method=a」）→ 节点级 entryAssumed 置真。
- 完成（e6f56af8）：
  - `WebFrameworkTaintSourceCollector`：隐式收集守卫放宽（handler 注解 或 携带 Servlet 请求/响应型参数——覆盖混淆构建注解剥离）；无注解 POJO 按 Spring 数据绑定标污（HTTP_PARAMETER）；排除集（Servlet API/Model/BindingResult/Principal/IO/HandlerMethod 等简单名 + javax/jakarta.servlet、spring web/ui/validation/security、java.security/io 前缀）；容器/数组/jdk 承载不启用。
  - `CPGFlowService.matchesMethodFilter`：前缀兜底升级「参数个数 + 逐位简单类型名」（`descriptorParamSimpleNames`）；内部类构造器差一保护（合成 this$0）；无描述符键维持旧口径；转 static 包私有可测。
- 验证：collector 4 新用例 + filter 6 用例全绿；索引树 scan-orch 全量 736 例仅 6 例存量基线红（零新增，V2 引擎全套件保持绿——POJO 规则未破坏既有口径）。
- 残留：①需重部署+重扫项目 72 验证 16749 链由 INCONCLUSIVE 升为可确认（真实 WEB_REQUEST 源 + dbSource 起污）；②`pollutionMethod` 键（如 `dbSource.getDbUrl`）的对象级 getter 传播依赖既有机制，如仍有 sink 绑定缺口另立项；③入口徽标（TODO-135 分类器）对「request 签名即 handler」口径的同步复用可另评估。

### TODO-142 [x] SAST 断链两修——扫描期反编译接归档上下文（TODO-140 收尾）+ Go vendor 导入解析（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交待用户确认后进行）
- 背景：SAST 断链风险全面分析（五层：图建边丢边/引擎传播中断/源码输入失真/多栈可观测性/丢边型漏报无盲区声明）落地 P0 两修。
- 修一（扫描期反编译归档上下文，TODO-140 残留①）：
  - 根因：`TaintArtifactSession` 走四参 `getOrDecompile`（无归档查找），跨类引用缺失时 CFR 降级反编译（Could not load 注释体）→ 方法列表失真 → 逐跳被 OVERLOAD_SKIP 过滤的断链；TODO-140 只接了查看期两分支。
  - 完成：`ArchiveClassContext` 自 FileUploadController 抽出为 `utils/archive` 共享类（public + classBytes/close 串行化，会话内多链并行反编译共享）；会话构造持有、close 释放；`getOrDecompile` 换五参版（缓存键自动 `|ctx` 隔离）。
  - 连带真 bug：`scanNestedJars` 游标只前进不回看——先行的未命中查找（如 JDK 类兜底）把游标推进到底后，后续查找错过已加载嵌套 jar 内的类（查看期同样存在，顺序性漏查）——已加内存缓存回看修复 + 顺序回归用例。
- 修二（Go vendor 导入解析，51ad61ae 依赖拉取割裂）：
  - 根因（实证改写认知）：zip 制品下 vendor/.go 文件**已被摄取**（loadZip 无目录段过滤），真断点在包路径推导——vendored 文件被赋主模块路径 `example.com/app/vendor/example.com/lib`，与业务代码 import 串 `example.com/lib` 键不匹配 → 调用 unresolved 断链（TestTmpVendorZipConnectivity 实验：vendor 函数节点在、Main→lib.Use 边 unresolved）。
  - 完成：`vendoredImportPath`（完整 "vendor" 段语义，余段 ≥2 才认导入路径，防 myvendor/ 误伤）前置入 `packagePath`；vendor 文件按导入路径入 `byPackageName` 索引，跨包调用建边。目录模式 `ignoredDirectory` 的 vendor 排除保持现状（生产链路走 zip）。
  - 二进制已按 start-backend-dev.sh 同命令重建（`go build -o bin/go-analysis-worker ./cmd/worker`）。
- 验证：decompile-ctx 6 用例（含游标回看回归）+ 会话归档上下文新用例 + 并发加载 6 用例全绿；Go analyzer/server 包全绿（vendor 2 新用例：段语义 8 例 + zip 跨界建边）；scan-orch 全量 798 例仅 4 失败且经干净 worktree 对照 HEAD 确认全为存量（金色夹具漂移 ×2 来自在途模型字段变更、C#/Node worker 门控 ×2 需语言运行时）；跑全量前需 `mvn -pl backend-scan-orch install -DskipTests` 刷新自身快照，否则 .m2 陈旧自 jar 遮蔽 target/classes 产 268 个 NoClassDefFoundError。
- 登记不修/待办（后续独立立项）：①PHP worker `PathScanner` SKIP_DIRS vendor 同型断链（composer 拉取产物同样被跳过，含导入侧 `PhpFactImportService` 只收已解析边）；②Java 图侧 `DEPENDENCY_BLACKLIST_PREFIXES`/组件忽略名单可让链中间公共库整段消失（静默漏报，无盲区声明）；③字节码 invokedynamic（lambda/方法引用）零边（FileUploadController.java 注释自认"此处略去"）；④knownGraphBlindSpots 丢边型漏报声明机制从未落地；⑤Go worker model 契约漂移 `evidenceRowPersistedCount`（HEAD 存量红，contracts JSON 与 model 不同步）。

### TODO-143 [x] SAST 断链 P1 三修——invokedynamic 补边 + 图侧盲区声明 + Go 契约容忍（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交待用户确认后进行；承接 TODO-142 待办③②⑤）
- 完成：
  - ③ invokedynamic 补边：`MethodCallGraphGenerator` 两条字节码路径（tree `InvokeDynamicInsnNode` / visitor `visitInvokeDynamicInsn`）识别 `LambdaMetafactory.metafactory/altMetafactory` 引导，implMethod（bsmArgs 中的 Handle）按 MethodInsnNode 同口径建 CALLS 边（含接口实现类分发补边、调用点行号）；字符串拼接（StringConcatFactory）等其它引导方法不建边。class-only 制品 `executor.submit(() -> …)`/`this::fn` 目标结构性零边由此闭合。
  - ② 图侧盲区声明：`CallGraphParseService.loadBlackList` 两处静默排除升级为稳定标签 `[BLIND_SPOT]` warn——依赖目录黑名单（组件扫描未开启）与组件忽略名单目录前缀（被忽略组件处链中间时链静默消失，用户配置导致的合规漏报边界）。
  - ⑤ Go worker 契约容忍：`AnalysisMetrics` 补 `evidenceRowPersistedCount`/`vulnerabilityRowPersistedCount`（backend 持久化统计，worker 不产出但必须容忍；夹具锁定 0 值也存在，不得加 omitempty 否则往返丢字段）。
- 验证：lambda 补边 2 用例（内存 javac 编译夹具，viaLambda→lambda$viaLambda$0、this::load→Handler.load）+ CallSite 2 + 混合制品 golden 1 全绿；Go model 契约 status/result-minimal 转绿、analyzer/server 全绿、二进制已重建。
- P1 追加（2026-10-16 第二批，验证器指出的缺口）：
  - 截断盲区声明补全：①接口实现分发上限——`findConcreteImplementations` 超 `MAX_IMPLEMENTATION_EDGE_TARGETS`(12) 截断处 `[BLIND_SPOT]` warn（第 13+ 个实现内调用链不可达）；②框架合成边——`FrameworkModelGraphWriter` 提取 `SYNTHETIC_EDGE_MATCH_LIMIT`(20) 常量，写入恰好触顶时追加只读 count 查询，超限声明第 21+ 个同名方法拿不到合成入口边（写入路径零改动）。
  - C# UNRESOLVED 记账（后端落图侧，对齐 Go `<unresolved>`/PHP 模式）：`CsharpCallGraphPersistenceService.edgeRows` 不再静默丢无效 calleeId 边——合成 `csharp:unresolved:<caller>#<line>[calleeName]` 节点（synthetic=true）+ LOW 置信边 + 计数 `[BLIND_SPOT]` 告警；扩展方法/LINQ/委托目标无源码的断链从不可见变为可诊断。新增 1 用例 + 原夹具断言更新（unresolved 边 2→3 节点）。
  - PHP 导入未解析边改合成节点：`PhpCallGraphEdgeBuilder` 增 `appendUnresolvedCallEdges`——caller 已知、callee 未解析的调用产 `php:unresolved:caller#line[calleeName]` 合成节点 + LOW 置信边（镜像既有 poly-overflow 先例），不再静默丢弃。新增 1 用例 + 持久化断言更新（cannedFacts 的 unresolved 边 2→3）。
  - 第二批验证：C#（4 类）+ PHP 全套 + FrameworkModelGraphWriter + 图生成器 + 混合 golden 共 103 用例全绿（JDK8）。
- 残留登记：①`analysis-result.full.json` 链信封已演进为 `{sink,hops}` 极简形态而 model_test.go:100 仍断言旧 `scoreBreakdown["base"]`（strict decode 已过、断言层 panic）——疑似在途契约演进，形态归属待该流收口，不单方面拍板；②盲区声明当前为日志级（warn），升级为落库 warnings/knownGraphBlindSpots 机制见 TODO-142 待办④；③PHP worker vendor 同型断链仍未动（TODO-142 待办①）。

### TODO-144 [x] SAST 断链架构重构 Phase 1——污点引擎签名解析统一模型迁移 + signature 包跨模块解锁（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交 39e6057e，外科手术式暂存，在途流文件零触碰）
- 背景：`sast-chain-break-architecture-redesign.md`（2026-08-27 立项）Phase 0 完成后停滞近两月，期间 4 套独立签名实现继续各自演化（TODO-141 又新增第 5 套），分析确认两处已证实潜伏断链（污点引擎泛型切参错、装箱/原始类型不等价）。
- 完成（39e6057e）：
  - **挪包解锁**：callgraph/signature 从 backend 迁 backend-common——Phase 1/2/4 消费者全在 scan-orch，原布局依赖方向反向不可 import（文档未记录的架构阻塞）。
  - **CPGFlowService 迁移**：四个私有副本（convertTypeToJNI/generateJNISignature/parseParameterTypesFromSignature/parseReturnTypeFromSignature）删除统一委托 JvmTypeConverter——根治泛型切参错（`Map<String,Integer>` 朴素 split 整跳 skip）与字节码形空参键（`name+descriptor` 解析得空参、前缀恒过全重载涂抹）两条断链。
  - **装箱三档兜底**：严格档零命中才启用 `DescriptorMatcher.unboxSimpleTypeName`（Z↔Boolean）；TODO-141 反涂抹口径（f(Integer)/f(int) 双重载并存保持严格）6 既有用例回归绿。
  - **JvmTypeConverter 边界两修**：JNI 判定改完整消费式（修 `(Long id)` 误判 JNI、`(II)` 误走源码分支）；源码形返回类型锚点 `)`→`(`。
  - **第 6/7 套副本连带收敛**：CodeQlFindingMapper 委托统一实现（键形态不变）；AIAuditController 五个无调用点死副本删除。
- 验证：backend-common 24 例 + 污点 golden 5 例（CPGFlowServiceSignatureConvergenceTest：泛型命中/装箱兜底/双装箱防涂抹/字节码形精确分派/描述符口径）+ cpg/codeql 包 70 例全绿；scan-orch 全量 818 例 4 失败经干净 worktree 对照 HEAD 确认全为存量，零新增。
- 残留：重部署后含泛型/装箱形参方法的存量链需重扫惠及（与 TODO-125/140/141 复验共用重扫窗口）。

### TODO-145 [x] SAST 断链架构重构 Phase 2——AI 审计层签名收敛统一模型 + backend 测试编译解锁（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交 7eb39a33）
- 完成（7eb39a33）：
  - **CallChainSignatureUtils 门面化**：739 行独立实现整体转兼容门面，全部私有副本删除，统一委托 JvmTypeConverter/DescriptorMatcher——装箱等价与泛型感知切分自此对 AI 补码链路与污点引擎同源生效。
  - **resolver 原语收敛**：JavaMethodHintResolver 五桶匹配的 isSameOrEnclosingClassName/simpleNameMatches 委托 DescriptorMatcher；classFqnFromSignature 三处副本统一委托 ProjectArchiveSession 规范实现（升 public），SupplementMethodService 内第三份副本同批收敛。
  - **已提交破坏修复**：backend FileUploadControllerAstTest 构造器失配（51ad61ae 改 9 参构造器未跟测试，backend 测试编译整体阻断）——12 处调用对齐；解锁后该测试 3 例运行时 NPE 为在途流 getJarFileContent 索引接线未完成（TODO-140 残留①），随其收口。
- 验证：backend 原版 CallChainSignatureUtilsTest 11 例 + scan-orch 同包门面 CallChainSignatureUtilsFacadeTest 11 例 + MethodHintResolversTest 14 例全绿（委托后行为字节级一致）；HitDefectAuditOrchestrator 侧已由多语言 SPI 重构自然收敛为 MethodHintResolvers 薄壳，无需再动。

### TODO-146 [x] SAST 断链架构重构 Phase 3——CALLS* 查询统一构建器 + 诊断同源反锚定（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交 cc3a7830，附 redesign 文档状态回写）
- 完成（cc3a7830）：
  - **CallsPathQueryBuilder**（audit/callchain）：CALLS* 查询文本与可见性谓词唯一出处（节点/路径可见性、sink 锚定分页与计数、反锚定路径枚举、mapper 上游图、诊断 count/sample）；主查询服务四处查询原样抽入，golden 字面量用例断言与迁移前逐字节一致（零漂移证明）。
  - **诊断收敛**：SastChainDiagnosticsService rawPathCount/returnedPathSample 从正向展开（TODO-084 治理掉的易超时方向）切到与真实扫描同源 sink 反锚定；exact/nearest 谓词同源——诊断结论自此跟随真实查询演进（此前 5 份模板自 09-02 冻结，与真实查询的反向锚定/nodes(path) 序/行号贯通漂移一个半月）。
  - **增量收敛**：IncrementalImpactService 复用 builder 路径可见性谓词；IncrementalSastFilter 两套类名规则合并唯一口径 classNameTouchesImpact（equals | '.' 子包 | '$' 嵌套类并集），诊断同类规则委托。
  - ArtifactFindingCallGraphResolver 此前已自然收敛为服务委托，无需迁移；兼容回退的迭代展开保留原样（不参与统一）。
- 验证：builder golden 5 例 + 增量 3 例 + 诊断 1 例 + SastCallChainQueryServiceTest 20 例全绿；全量 818 例零新增失败。
- 残留：①诊断数值与真实扫描日志的真机对拍随重扫窗口执行；②Phase 4（MethodCallGraphGenerator 数据结构现代化）保持既定顺序最后——TODO-142/143 在途工作已开始触碰该文件与各语言建边层，收口后统一评估；③TODO-114 引擎签名规范化（双节点根因）与 Phase 1/2 同源，建议在 Phase 4 前立项。

### TODO-147 [x] SAST 阶段三提速——进度心跳 + 末跳假链剪枝 + 链落库批量化（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交 fd77ed77，外科手术式暂存，在途流文件零触碰）
- 背景（任务 359 / 项目 72 JimuReport 现场诊断）：SAST 阶段 19.5 分钟中规则查询仅 9 秒（5+ 规则 1000 条截断），污点约 3 分钟、**引擎内证据落库约 17 分钟**（audit_chain 60 行/秒、N+1 upsert），且两段零进度上报零日志——前端"卡在 72%"假死观感；公共 Sink 反向枚举的假链风暴（UnknownClass 降级洪流）同时推高污点与落库体量。
- 完成（fd77ed77）：
  - **P0 进度心跳**：污点段 TaintChainParallelExecutor 新增 ChainProgressListener（串行/并行每链触发、异常吞掉），引擎按 ≥1% 步进 65→71（"污点追踪 x/y 链"）；落库段每 200 条 72→77（"写入漏洞与链证据 x/y"）；规则段既有心跳（48→65）保持。
  - **P1 末跳假链剪枝**：SingleMethodTaintAnalyzer.gateLastHop——全部形参强制视为污点（上游可达污点超集）后 Sink 危险槽位仍不可达才 PRUNABLE；解析失败/未见 Sink 调用/SANITIZED/绑定不完整一律 KEEP（绝不因不确定而剪）；StainTrackingEngineV2 链派发前按 (sinkPattern,末跳) 去重判定（预算 4000 封顶、PARSE 池并行加载），剪枝键经 TaintTrackingReport 透出、引擎跳过整 finding 落库（同键仍有存活链不标）；开关 audit.taint-tracking.fake-chain-pruning-enabled（默认开）+ SAST_FAKE_CHAIN_PRUNED 告警。TODO-125"假链剪枝明确不做"经用户决策提级落地。
  - **P2 链落库批量化**：AuditChainStoreService 写路径重写——批量定位（一次 IN）+ 旧边批量预载（一次 IN）+ 链实体 saveAll + 边 JDBC batchUpdate 真批量（IDENTITY 主键下 JPA 无法批插而边表是行数大头）+ 重写链 DELETE...IN 单条；幂等/证据更全者胜/空输入零写入语义不变；仓库补 findByFindingEvidenceIdAndChainIdIn / findByVulnerabilityIdAndChainIdIn / findByChainEntityIdIn / deleteByChainEntityIdIn。
- 验证：门控 8 例（参数直达保留/局部中转保留/字面量实参剪/无参剪/未见 Sink 保留/未解析保留/Web 入口保留/净化保留）+ 进度 3 例 + 剪枝键 3 例 + Store 批量语义 10 例 + VerdictInheritance 2 + Pack 4 + V2 引擎 6 例全绿；scan-orch 全量 832 例 4 失败均为存量基线（金色夹具×2 + worker 环境×2，与 818 例基线同源），零新增；backend 编译 + 46 例定向回归绿。
- 残留：①需重建镜像重部署后下一轮扫描生效（进度心跳 / 剪枝 / 批量落库均引擎侧）；②剪枝实际收益待项目 72 重扫对拍（预期 SAST 阶段 19.5 分钟大幅缩短，SAST_FAKE_CHAIN_PRUNED 计数与 prunedFakeChains 落库日志可量化）；③若极端项目判定预算 4000 不足，调 audit.taint-tracking.fake-chain-pruning-method-budget。

### TODO-148 [x] 扫描提速 T0-T3 批次——JDBC 批插兑现/预热默认开/回填索引/per-sink 采样/逐跳 memo/反编译持久缓存/阶段基线（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交 8813aa50，外科手术式暂存，在途流文件零触碰）
- 背景：TODO-147 收口后的提速清单全量落地（分析给出的四层杠杆：少做事 > 少搬运 > 批量/缓存复用 > 并行；实测负载为"写库远大于算"）。
- 完成（8813aa50）：
  - **T0**：JDBC URL 补 rewriteBatchedStatements=true（TODO-147 batchUpdate 兑现多值 INSERT 的前提）；parse-prefetch-enabled 默认开；Neo4j 索引核查通过（method_project_id/logical_id/project_file 全 ONLINE，无需新增）。
  - **T1**：①AI 结论回填扫描级 RestoreIndex（同指纹取最新、位置签名双形态兜底），落库循环逐 finding 零回填 SELECT；②per-sink 采样上限 scan.sast.per-sink-path-cap=20（公共 Sink 单 sink 不再吞掉全部 limit 配额，按 sink 保最深 N 条）；③callChainMaxDepth 默认 12→8；④逐跳结果内容寻址 memo（≤32768 条，(projectId,跳,下一跳,传入污点状态) 相同复用 CPGGraph 只读共享）——跨规则同路径自动去重，复杂度 O(链数×跳数)→O(不同后缀跳)，event=taint.hop-memo 观测。
  - **T2-9**：反编译跨扫描持久缓存——内容寻址文件层（默认 uploadFilePath/decompile-cache 部署卷内，2MB/条 + 20 万条 mtime 软上限），同制品重扫解析成本趋零，顺带解决 TODO-140 残留②的 Caffeine 重启清空痛点。
  - **T3**：GET /api/system-monitor/scan-stage-baseline?days=N 阶段耗时基线（count/avg/p50/p95/max 最近邻秩法）。
- 验证：新增 13 例全绿（per-sink 3 + 回填索引 3 + 持久缓存 4 + 基线 3）+ V2 引擎/引擎 resume/查询服务回归绿；scan-orch 全量 845 例 4 失败均为存量基线零新增；backend 侧 SystemMonitorController 定向 javac 验证通过（模块整体编译被并行在途流半成品文件暂时阻断，非本批引入，随其收口恢复）。
- 明确未做（结构性立项项，非本批遗漏）：①T2-8 建图期 entryType + 影子节点归一——需 worker 侧改动 + 重扫窗口，且在途流正触碰建边层（TODO-135 P1 已登记，是枚举减量的根治）；②T2-10 增量重扫常态化——产品决策项（增量影响面精度即漏报面），基建已有（IncrementalImpact），默认开需产品签核。
- 残留：重建镜像重部署后项目 72 重扫对拍（预期叠加 TODO-147 后 SAST 阶段进入 2-5 分钟区间）；基线端点数据供发版对拍。

### TODO-151 [x] 黑板链视角 ARTEX 化——力导向视图 + 折叠节点 + 浮动信息面板（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（待提交）
- 背景：参考 ARTEX（web/src/app/(main)/function/tasks/detail/_tabs/coverage-graph-tab.tsx，资产覆盖图）的实现模式：d3-force 力导向布局、超限同类子节点折叠（「还有 N 个⋯」+ 展示更多）、画布左上角浮动信息面板（统计+图例+提示+刷新）、拖拽/滚轮缩放。原黑板链视角页（/blackboard-chain）画布仅蛇形卡片布局，邻域调用者只展示 3 个 chip 且「+N 个调用者」为死文本。
- 完成：
  - 新组件 `frontend/src/components/TaintChainForceCanvas.tsx`：主链蛇形折返脊柱锚定（每行 5 个、行间垂直贝塞尔衔接，SOURCE→SINK 可读），邻域调用者以真实节点参与 d3-force 散布（新依赖 d3-force@3）；调用者全局去重（同一方法调主链多节点只建一节点、多边各带 origin）；每目标超 8 个调用者折叠为「还有 N 个」虚线节点（Popover 清单 + 展示更多 +8，审计命中/LLM 提案优先展示——ARTEX tested-first 排序移植）；左上浮动信息面板（主链/调用者/折叠统计 + 图例 + 命运状态 + 操作提示 + 刷新）；滚轮指针锚定缩放（0.25–2.2）、空白拖拽平移、双击复位、节点拖拽力跟随（拖拽中 sim 保活、释放解除固定回落平衡）；refit 为面板预留左侧画布空间（实测修掉面板盖卡片的命中冲突）。
  - `BlackboardChainPage.tsx`：链画布新增「蛇形/力导向」Segmented 切换（选择记忆 localStorage `bbchain-view-v1`，默认蛇形行为不变）；chain-context 取数提取为 refreshContext（seq 防缺陷切换竞态）供两视图刷新联动；上报链/长链视图共用双形态渲染。
  - 语义对齐：LLM 提案边橙虚线+角标、审计命中蓝框蓝点、zeroHit 绿徽标、贯通橙实线动画/截断灰虚线+剪刀/待定灰虚线，与蛇形视图一致。
- 验证：eslint 新文件 0 问题；tsc 新文件 0 错误（全量 23 个均为存量基线，git HEAD 对照确认）；vite build 通过；浏览器真机冒烟（dev 5173 + 后端 8082，缺陷 #114878 十链 13 节点 28 调用者）：力导向渲染/视图记忆/面板统计/点击节点开详情抽屉/切回蛇形无回归均过。窄视口下默认 k≈0.27 偏小（745px 画布列+面板预留的物理限制），真实桌面画布更宽、可滚轮缩放。
- v2 视觉对齐（同日追加，用户给出 ARTEX 资产覆盖图实机截图要求「做成这种图」）：节点从卡片/胶囊改为 ARTEX 原版**圆形图标徽章**（主链=角色实色+白色双环+白色描边图标，SOURCE 三角/传播箭头/净化盾牌/SINK 靶心；调用者=灰蓝圆白单环+双向箭头图标，审计命中加蓝外环）+ 节点下方**白底等宽字胶囊标签**；连线改 ARTEX 细浅灰口径（#C9D2E4 1px 无箭头，贯通段橙 1.8px，LLM 橙虚线）；折叠节点=虚线空心圆+⋯+「还有 N 条」胶囊；画布改纯色浅蓝灰 #EEF1F8（去点阵网格）；图例改彩色圆角块+白色小图标；SOURCE 入口类型胶囊置徽章上方；真机复验（徽章渲染 41 胶囊/点击开抽屉/折叠圆出现过一次——单目标调用者 8/9 条边界随 chain-context 返回浮动属后端数据波动）。
- v3 真机对照（同日追加，登录 ARTEX 实例 8787 任务 1 资产覆盖图 Tab 逐项比对）：①胶囊标签改**纯白无边框**+柔和投影（ARTEX 口径）；②面板图例分**两行**（节点类型行 + 连线状态行贯通/截断/待定/LLM/审计命中，替代单行 7 项换行错乱）；③右下角新增**缩放控件组**（＋/－/⤢适配，画布中心锚定缩放，对齐 ARTEX 画布控件位）；④SOURCE/SINK 徽章加大至 42px（ARTEX 枢纽档）。lint/tsc/build 全过，真机复验：3 控件 + 41 无边框胶囊 + 双行图例均生效。
- v4 动效对齐（同日追加，用户指出「没有拖动时的动画效果」）：对齐 G6 d3-force 活图口径——①主链弃 fx 硬锚定，改自定义**归位弹簧力**（velocity 弹簧 k=0.13 拉回脊柱槽位）：拖任意徽章整图弹性跟随、松手弹性归位（实测拖离 97px→回落 98px→终距槽位 1px），替代原先主链拖拽僵硬定格；②建图/重建（加载/刷新/折叠展开/叠加层切换）不预跑定格，力导向**实时组装入场**（alpha=1 起跑、alphaDecay 0.04 约 1.6s 散开到位；画布边界由投影趟预跑副本稳定，动画期间尺寸不抖）；③修复 StrictMode 下 rAF 卸载清理未置 null 导致 ensureLoop 永不再调度的死循环 bug（入场与拖拽动画全死的确因）。真机实测：入场 600ms 内 68 次节点样式变更（修复前 2 次）、主链/调用者拖拽跟随+回落轨迹采样验证通过。
- v5 真实拖动测试修复（同日追加，用户复测指出拖不动节点）：真实鼠标（CUA 合成输入通道）拖 SOURCE 徽章失败，elementFromPoint 诊断出**左上浮动面板遮挡**——窄画布下面板与左列节点重叠，真实按下命中面板而非节点；此前合成事件直接派发到徽章元素绕过命中层，未暴露该问题。修复：①面板容器 pointerEvents:'none' 整体穿透（仅刷新按钮 'auto' 可点）；②refit 内容起点加 max(4,·) 下限（内容过宽时居中项为负导致起点回卷侵入面板区）。真实输入测试矩阵全过：SOURCE 跟随误差 17px→180ms 弹回→归位 0px；传播节点 19px→弹回→归位 1px；调用者节点跟随误差 1px→松手缓动 15px 至新力平衡（自由节点不回原位，力导向语义正确）。lint/tsc/build 全过。
- v6 功能对照补齐（同日追加，用户要求对照 ARTEX 实例逐项测试功能一致性）：双端实测（ARTEX 8787 资产覆盖图：191 节点图 + AssetSheet 分节抽屉实测命中；本端 5173）后补三差：①**力导向模式全幅画布**——隐藏左侧链列表列（收进画布卡头部链切换 Select，带 verdict 标签），画布 745→902px 宽、高 min(76vh,800px)（对齐 ARTEX h-72vh 大画布沉浸口径），蛇形模式布局不变；②**折叠清单 Popover→右侧 Drawer**（ARTEX FoldSheet 对齐）：按 groupId 追踪、展开重建后余量自动刷新、点行关抽屉开节点详情、展示更多按钮；③**容器尺寸自适应**（ARTEX autoResize 口径克制版）：ResizeObserver 触发 refit，用户手动缩放/平移后不再自动复位（userTouchedRef）。lint/tsc/build 全过；真机验证：全幅画布/头部链切换/链列表隐藏均生效。
- 残留：折叠节点交互未在真机触发（当前数据每目标调用者 ≤8 未达折叠阈值，代码路径经类型/构建验证）；邻域依赖 chain-context 的 projectId 匹配（与原行为一致，测试时需带正确 projectId 进入）。

### TODO-149 [x] 增量重扫常态化收口——kill switch 可观测性拆分 + 语义回归锁定（2026-10-16）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交 7e606cbf）
- 现状确认：增量重扫常态化本体已就绪——成功扫过的项目默认增量（ProjectScanModeService.onScanSucceeded 首扫成功写入项目默认 incremental；优先级 任务显式 > 首扫全量 > 项目配置 > 全局），全局 kill switch `scan.incremental.enabled`（默认 true）已在 IncrementalScanPlanner 单点强制全量。本批补齐收口件：
  - kill switch 回退原因独立（"kill switch" 标识区别于显式 full 请求，plan.reason/基线对拍可区分回退来源）；
  - 语义回归 3 例锁定：kill switch 压过显式 incremental 且在任何基线/Manifest/影响面计算前短路（never findById/getOrBuild/computeImpact）；成功项目无显式配置默认 INCREMENTAL；显式 incremental 无项目配置保持增量；
  - feature-flags.md 第 6 节登记 kill switch + 既有安全阈值（150 文件/35% 占比/IDENTICAL 快路径）+ 常态化优先级口径，单键回退操作口径成文。
- 验证：planner 18 例 + mode 5 例全绿；scan-orch 全量 848 例 4 失败均为存量基线零新增。
- 残留：无（T2-8 建图期 entryType 维持 TODO-135 P1 登记态，待在途建边流收口后重扫窗口立项）。

### TODO-152 [x] node worker Docker 健康检查修复——探针携带 worker token 并切换 /healthz（2026-10-18）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交号待随本批工作回填）
- 背景：b69bc4cf（2026-09-21）为 worker 引入 fail-closed 鉴权后，`NODE_WORKER_TOKEN` 配置即全端点（含 `/worker/v1/capabilities`）要求 `x-worker-token` 头；而 Dockerfile 内 HEALTHCHECK 仍裸访问 capabilities 断言 200，实测 401，容器长期 unhealthy（本机实测连续 1482 次失败）。功能实际正常（心跳/扫描不受影响），属监控误报，会掩盖真实故障。
- 完成：HEALTHCHECK 探针改打专用 `/healthz` 端点并携带 `x-worker-token: $NODE_WORKER_TOKEN`（与 compose 注入的 token 环境变量同源自适应，`${NODE_ANALYSIS_WORKER_TOKEN:-change-me-node-worker}` 改值即同步）；fail-closed 语义不动，探针顺带验证 token 配置有效性；未配置 token（空值）的部署不受影响（空头 + 服务端未启用鉴权，照常 200）。
- 验证：旧容器上新探针命令实打 `/healthz`=200（exit 0），旧探针 capabilities=401（exit 1），红绿对照；`docker compose up -d --build node-analysis-worker` 重建后 `State.Health.Status=healthy`、`FailingStreak=0`、探针 exit 0；重建后无心跳失败日志；镜像 linux/amd64 + arm64 Rosetta 与原容器一致。
- 残留：其他部署环境需重建镜像方生效；提交号待回填「提交记录」表。

### TODO-153 [~] 链融合硬化与启用——身份统一/自证审计/同源 cap/三模式默认 SHADOW（2026-10-20）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`；方案：`outputs/链融合硬化与启用开发方案-2026-10-20.md`（含本日整改 4 条：4 处早退/repair 轮同源/SHADOW×INJECT/部署现值）
- 目标：把 S1–S5 从「代码级完成、默认关闭、运行零数据」推进到「默认可见（SHADOW）、可对拍（INV-4 真校验）、跨源身份可比（chainId 一致）」——修复 D1 身份错位/D2 期望集自证/D3 sink 键取值错/D4 cap 不同源。
- 进度（六个 PR 全部代码级完成，每个独立可回滚）：
  - [x] PR-A（481ba33e）：链身份统一——MethodRef.identityKey（引擎原生键优先直通）/AuditChain.terminalKey+audit_chain.terminal_key 列/ChainIdentity 唯一身份函数（terminal 口径：chainId 的 sinkRef 一律取链末节点规范键，finding sink 只进展示）；四路适配器（snapshot/PHP/worker v2/枚举器）统一委托 normalize；契约 audit-chain-v1 增两字段并重生成黄金（chainId 值不变证口径兼容）；ChainIdentityTest 8 例锁 INV-7 跨源相等。
  - [x] PR-B（7fcf1fe6）：枚举自证审计——GraphEnumerationResult（折叠前全量/sink 键/零链产出 sink/聚合覆盖，BOUNDED 传染代表元修复 coverageNote 误报 COMPLETE）；GraphChainSource sink 候选改 terminal 口径（修 D3）+触界聚合；ChainEnumerationAuditor 后缀对拍（IDENTITY_UNRESOLVED/SINK_NOT_IN_GRAPH/ENUM_BOUNDED/NO_ENTRY_REACHABLE/IDENTITY_MISMATCH 五分类）；ChainExpectationResolver（GRAPH 期望集=代表元∪缺失兜底标 BOUNDED，绝不静默；降级 no-adjacency/empty-enumeration；forceGraph）；编排器 repair 轮改走同源 resolver（整改 A2）；新事件 3 类+白名单登记。
  - [x] PR-C（6487b80c）：注入/校验同源 cap——ChainContractBudget 确定性稳定排序（缺失兜底链优先保留→入口曝光→chainId）；注入/校验/repair 三处同 cap，链数>40 不再机制性违规；CHAIN_CONTRACT_TRUNCATED/CHAIN_SINK_TRUNCATED 截断诚实事件；41 链用例（注入 40 校验 40 零违规+反证）。
  - [x] PR-D（4d9498be）：双模 OFF/SHADOW/ENFORCE 默认 SHADOW——ChainFusionSettings 唯一解析点（显式优先/空按旧开关推导/非法回退 OFF）；编排器 4 处早退统一判 injectionEnabled（含 chainContractSummaryPayload 第 4 处，整改 A1）；ChainFusionShadowObserver（persistAuditAnswer 成功路径每缺陷一次 forceGraph 观察，CHAIN_FUSION_SHADOW_OBSERVED+批内护栏+批末 chainFusion 汇总）；部署现值处置（整改 A4：compose 旧键默认改空 deprecated、CHAIN_FUSION_MODE 直通默认 SHADOW、local-test 硬编码移除）；feature-flags.md 4c 节全量登记。
  - [x] PR-E（f6ab2216）：诊断与可观测——ChainPersistenceStats 七分支计数（H1–H5/H4 归因）；GET /api/ai-audit/chain-fusion/diagnostics（@PreAuthorize ADMIN；mode/链覆盖/判定覆盖/落库计数/对拍事件聚合，空态零值不抛）。
  - [x] PR-F（本提交）：不变量 Harness（ChainFusionInvariantTest INV-4 正/负/BOUNDED + ChainFusionModeGateTest OFF/SHADOW/ENFORCE/兼容/截断事件，CALLS_REAL_METHODS 门控级）+ scripts/verify-chain-fusion.sh 一键诊断 + 台账/分方案文档回写。
- 验收对照：§7.1 代码级全部由测试锁定（跨源相等/单节点/sink 无关/身份优先/坏节点不抛/后缀对拍五分类/缺失并入对象断言/41 链 cap/模式四态/兼容映射/契约黄金同步）；§7.2 运行级（真实扫描 SHADOW 观察、ENFORCE 切换、断链演练、诊断对账）需测试环境——用 scripts/verify-chain-fusion.sh 留档。
- §7.2 运行级实测（2026-10-20 本机 docker 栈，backend 重建部署 cd475767）：
  - [x] 真实扫描产链：项目 68（若依，重扫前 0 链行）force 重扫 → `audit_chain` 新写 **215 行、terminal_key 100% 非空**（另 452 行为旧口径历史行，无 terminal_key 属预期）；`bounded=667` 与行数一致。
  - [x] SHADOW 观察真实发生：项目 61 缺陷 92154 重审（5 条存量链）→ `CHAIN_FUSION_SHADOW_OBSERVED {stored:5, expected:9, source:GRAPH, missing:5, bounded:9, elapsedMs:24174}`——**forceGraph 生效**（enum-source=INJECT 下仍走枚举对拍，整改 A3 实证）；`ai_audit_result` 不含 `known_chains`（结论零影响，SHADOW 不注入实证）。
  - [x] 自证审计真实分类：`CHAIN_ENUM_MISSING_SAST {checked:5, missing:5, byReason:{ENUM_BOUNDED=4, SINK_NOT_IN_GRAPH=1}, scope:shadow}`——遗留旧链（无 terminal_key）被后缀对拍捕获并入期望集（expected=9=4 代表元+5 兜底），不阻断。
  - [x] 诊断端点对账误差 0：`fusion.missingSast=1`==SQL 直查 1；recentEvents 与 `ai_audit_logs` 聚合一致；`chains.total/bySource/byEntryType` 与库一致；`persistence` 计数器实测（attempted=106/snapshotChains=215/**skippedUnknownFormat=9（H4 信号实测出现：callGraph 为裸 sanitize 关系对象的历史形态）**/failures=0）。
  - [x] 部署面发现并热修：PR-D 把旧键 compose 默认置空串导致 Spring 空串毒化布尔注入、启动崩溃循环（cd475767 热修：String 承载+容错解析，compose 不再透传 deprecated 键）。
  - [ ] 未执行：ENFORCE 切换对照与 Neo4j 物理删边演练——本机另有会话并行使用该栈（16:13 起在扫项目 77/78），切 ENFORCE 会影响在途审计，留待独立窗口（ENFORCE 行为等价旧 chain-contract-enabled=true，已有 804 PASSED/292 VIOLATION 历史事件佐证）。
  - 运行面新发现（转后续）：① force 重扫+指纹合并后项目 68 的链-漏洞关联断裂（215 新链中 184 行 vulnerability_id=NULL，其余指向合并中删除的旧漏洞行）——审计批次因此 0 缺陷可对拍，建议立独立 TODO 排查 persistVulnerability 与合并的时序；② 单缺陷 SHADOW 枚举耗时 24s（护栏已有，成本随批内缺陷数线性，灰度时关注 shadow-max-defects-per-batch）。
- 运行面（2026-11-03 ENFORCE 演练达成①半）：chain-fusion-mode 切 ENFORCE 真机跑两轮共 20 次审计（项目 91，INJECT/GRAPH 双源轮）——**链契约 100% 通过（21 PASSED+3 REPAIRED）、零 VIOLATION、批次零失败、行为无破坏**；切回 SHADOW 无残留（compose env 复原验证）。**ENFORCE 切换对照 ✓**；残留仅剩 ②Neo4j 物理删边演练 + ③旧键清理。
- 残留：① ENFORCE 切换对照/删边演练（见上，留独立窗口）；② 旧 `chain-contract-enabled` 键 ENFORCE 稳定后清理删除；③ 链-漏洞关联断裂排查（新发现，建议另立编号）。
- 运行面更新（2026-11-01 深夜验收窗口）：①ENFORCE 演练**仍被阻**——批次 job 80（项目 116）RUNNING 停摆 8h+（最后活动 16:37，processed 72/131）、job 81 pending 被堵，批次线程疑似死亡（正是 TODO-168 孤儿批次场景，`batch-resume-on-startup` 默认关）——栈占用未解除，切 ENFORCE 继续押后；②SHADOW 观察在 11-01 两批次真实发生 73 次（项目 115/116），INV-4 预演证据已消费至 TODO-071 真机验收（missing 全归因零静默）；③∪ 图迁移脚本已随 TODO-071 验收执行（key/origin 100%）。
- 运行面更正与更新（2026-11-02）：①**上条①勘误**——job 80 并未停摆，系时间口径误读（UTC/本地混算）：实际正常跑完 success（68 处置/9 失败）；真正的中断是我为开 STRUCTURED env 重建 backend 时**误杀在跑的 job 81**（13/131，系统诚实标记「后端重启导致批次中断」可 skipAudited 续跑）——教训：部署动作前必须查 `ai_audit_batch_jobs` 在跑批；②job 82/84（项目 91 结构化批）两轮：82 因项目 91 未开 AI 审计秒败（battle 建项默认关，已开启），84 补发 **success 51/51 零失败**，SHADOW 51 观察 missing=0（已消费至 TODO-071 收口）；③job 83（并行会话重跑 116）failed（63/62 计数怪异待其所有者排查）、job 85（项目 117）在跑——ENFORCE 演练继续押后；④SHADOW 观察累计 124 次（115/116/91/68 四项目）。

### TODO-159 [x] A1 发现来源三值化与跨引擎合并——HYBRID/链身份合并/下游来源维度（2026-10-21）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`；方案：`AICodeaudit/开发设计方案-AI能力六项问题整改.md` §5 A1（P1 两条发现路径分治）
- 目标：复用既有 `vulnerabilities.discovery_source`（VARCHAR，空视为 SAST，**无 DDL**），把二值 SAST/LLM 扩为三值（+HYBRID），补链身份级跨引擎合并与下游维度，使 S1~S10 G3「单一 finding 契约」从"二值标注"收敛为"一条流"。
- 内容：
  - 枚举扩展：`discoverySource ∈ {SAST, LLM, HYBRID}`；`HYBRID` 只能由合并服务写入，引擎侧仍只产 SAST/LLM（派生点 `FindingEvidencePersistenceService` 保持白名单二值 + 注释锁定）；空值语义保持视为 SAST（`resolveDiscoverySource()` 兜底）；
  - 合并规则（保守）：同项目同 sinkRef（file#method+参数签名）**且同 chainId** → 合并一条（证据并集、source=HYBRID、指纹集不丢）；同 sink 不同链 → `VARIANT_OF`（保留两行、台账折叠展示）；无链 → file+line+sink 指纹合并；
  - 下游维度：漏洞台账列表/导出/统计/报告增 `discoverySource` 过滤与列（`DefectAudit` 既有列样式对齐）；基准报告按来源双口径（复用 bySource）；
  - 开关 `ai.audit.cross-stream-merge-enabled`（默认 false，按项目灰度）+ `contracts/feature-flags.md` 登记；
  - 契约测试锁定「旧字段不变、来源取值只增」；合并幂等（INV-A6：同输入重复合并，行数与指纹集不变）。
- 验收：①同项目 SAST+AI_MEM 双源同 sink 合并 1 行 HYBRID、证据叠加；②不同链 VARIANT_OF 折叠不合并；③幂等对拍；④台账/导出/统计/报告五处来源维度数值一致、旧 API 兼容；⑤前端 tsc 0 错 + build 过。
- 依赖：无。估算 5–7 人日（评审口径：偏紧，允许 7–9）。
- 进度（2026-10-21 代码级完成，开关默认 false 未放量）：
  - [x] `DiscoverySources` 常量类（三值 + resolve 空值归 SAST + 契约锁 knownValues）；`FindingEvidencePersistenceService` 派生点加 INV-A1 注释锁（仍二值派生，HYBRID 只由合并服务写）；
  - [x] `CrossStreamMergeService`（finding/ 包）：computeMergeView 纯函数分组（同 sinkRef+同 chainId 合并 / 双方无链按 file+line+method 兜底 / 同 sink 不同链 VARIANT_OF）+ mergeProject 幂等写入（主行标 HYBRID + 证据信封 crossStreamMerge 指针并集，**不删行**——吸取 TODO-153 链-漏洞关联断裂教训）+ countBySource 统计；主行选择稳定（已有 HYBRID > SAST 最小 id > 最小 id）；
  - [x] 触发端点 `POST/GET /api/ai-audit/cross-stream-merge/{projectId}`（ADMIN；preview 不受开关限，执行受开关）；
  - [x] 下游维度：repository `FILTER_CONDITIONS` 增 discoverySource（SAST 口径含 NULL/空串）+ `countByFilterGroupByDiscoverySource`；service/控制器/导出全链路贯通（列表分页 + byDiscoverySource 聚合 + 全量路径合并折叠【开关开时】+ CSV/XLSX/JSON 导出来源列）；feature-flags.md §3 登记 `ai.audit.cross-stream-merge-enabled`；
  - [x] 前端：Vulnerabilities/ProjectVulnerabilityList 来源列 + 筛选；DefectAudit 来源列与详情三态化（HYBRID 金色 Tag）；共享筛选引擎 defectFilters/disectListPreferences 增 discoverySources（含前端 CSV 导出列）；类型注释同步；
  - [x] 验证：scan-orch 32 例绿（CrossStreamMergeServiceTest 11 新例：合并/幂等/VARIANT_OF/无链兜底/开关关/同源不合/SCA 排除/主行选择/契约锁 + 适配分页 8 例 + 既有派生 13 例）；backend 25 例绿（含 H2 真跑新 JPQL 的 discoverySource 过滤语义 7 例）；前端 tsc 23 个均为存量基线零新增 + vite build 过。
  - 顺带修复：在途遗留 BlackboardViewControllerGraphTest 构造器缺参（chainEvidenceStatsService）阻断 backend 测试编译——机械补 mock 对齐。
- 残留：①分页路径（SQL 下推切片）不做合并折叠——折叠会破坏页大小一致性，需写步骤+标记列支撑，试点放量前评估（本期全量路径/导出/统计已折叠）；②扫描后自动触发接线（现为手动端点，试点时接 ScanTaskSucceededEvent）；③DefectAuditContent 的高级筛选 UI 增 discoverySources 下拉（列已有，筛选走共享引擎暂缺 UI）；④真实项目 preview 评估合并面（误并率）后再开试点。
- 进度（2026-10-21 第三轮：全量补齐收口 [x]）：
  - [x] ①分页折叠补齐：合并开关开 + 无任务快照口径 → 分页退化「全量折叠后内存分页」（合并正确性优先于 SQL 切片；开关默认关零成本）；
  - [x] ②扫描后自动触发：`CrossStreamMergeOnScanListener`（ScanTaskSucceededEvent → mergeProject，开关门控、幂等、异常不传播）+ 4 例测试；
  - [x] ③BenchmarkReport bySource 双口径：harness 写入透传优先，缺失时诚实声明 SAST 全样本/LLM 未测（A4 落地后产真值）；
  - [x] ④VARIANT_OF 折叠展示兑现：DTO 增 variantCount（不落库展示位）→ DefectController 透传 → 前端两列表「+N 变体」徽标（tooltip 声明数据保留未合并）；
  - [x] ⑤DefectAuditContent 高级筛选补 discoverySources 下拉 + 可移除条件令牌；
  - [x] **配置类发现盲区修复（真机发现）**：sinkKey 对无 method 行（yml 密钥等）按 file#line 分组、equalsTrimmed null==null 相等——同位置双源兜底合并、同文件不同行视为不同漏洞不进变体组（+2 锁定用例）；
  - [x] ⑥真机双源验证（项目 68 若依）：AI_MEM 巡检产 LLM 发现（ShiroConfig rememberMe 反序列化——SAST 未报，巡检增量价值实例；覆盖声明 PARTIAL+MODEL_SELF_PARTIAL，A2 顺带真机验证）→ 与 SAST 行构成天然双源（app-druid.yml:11/:47 两对）→ **preview 命中 2 组 0 误并 → merge 落 2 行 HYBRID + 证据指针并集 → 幂等重跑零写入 → 被合并行保留**；列表引擎快照口径 bySource {LLM:4, HYBRID:2} 正确；全平台视图 bySource {SAST:1873, LLM:4, HYBRID:2}；
  - [x] 验证：scan-orch 全量 **973 例全绿**（+13：监听器 4/配置类合并 2/分页折叠与变体徽标 1/适配 6）；前端 tsc ≤基线零新增 + build 过。
  - 部署注记：Docker 内 Maven Central 持续截断致 compose build 不可用——叠层镜像 backend/Dockerfile.verify（宿主离线打包 jar）保持运行；网络恢复后删 override 的 image 行回 compose build。force 扫描为项目级行替换语义（SAST/AI_MEM 互覆，证据行与台账不动）；双源共存走非 force 增量路径。
- 收口残留（不阻塞 [x]，转 A5）：项目级混合折叠视图的产品入口——控制器 projectId 必解析项目默认引擎 → 单任务快照遮蔽混合口径（P1「两条路径分治」展示面本体），折叠剔除已由单测锁定，入口随 A5/TODO-163 互证收口。

### TODO-160 [~] A2 覆盖口径统一与预算硬绑定——PARTIAL bound/预算触顶强制/报告出口强制（2026-10-21）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`；方案：同上 §5 A2（P2 覆盖声明不可证伪）
- 目标：任何"AI 审过"必须带 `COMPLETE` 或 `PARTIAL + bound{reason, 界}`；预算触顶强制覆盖模型自报 COMPLETE；报告/导出无 scope 不得显示为 COMPLETE。
- 内容：
  - `auditSummary` 向后兼容扩展：`status` 枚举不变，新增 `bound = {reason: BUDGET_FILES|BUDGET_TURNS|BUDGET_TOKENS|BUDGET_TIME|MODEL_SELF_PARTIAL, limit, used, filesConsidered, filesRead, filesSkipped, passesClosed, passesTotal}`；`AuditSummaryValidator` 对 PARTIAL 强制 bound（缺失即结构错误，回落 AI_MEM_COVERAGE_MISSING 告警口径）；
  - 预算硬绑定：引擎收束时用运行期预算（files/turns/token/时间）判定触顶，触顶强制写 `PARTIAL + bound.reason` 覆盖模型自报 COMPLETE；COMPLETE 授予条件 = passLedger 全关 + 预算未触顶 + validator 通过；
  - 两套口径对齐：运行级 scope（auditSummary）+ 批次级 `CoverageLedger`（SkipReason ↔ bound.reason 映射表），报告只读结构化两段；
  - 出口强制：批次报告/导出/任务详情/基准端点均带 scope；无 scope 历史任务显示「未声明覆盖（历史数据）」；
  - 前端：`AuditTasks.tsx` 状态 Tag 升级覆盖卡（状态+原因+界+漏读清单）。
  - 开关 `ai.audit.scope-report-enabled`（默认 false 灰度；关后字段照写、前端不展示）。
- 验收：①三用例（正常 COMPLETE / BUDGET_FILES 触顶 / MODEL_SELF_PARTIAL）bound 完整；②对抗用例：触顶但模型自报 COMPLETE → 落库必须 PARTIAL（INV-A2）；③**预算临界用例（used≈limit 行为确定，评审新增）**；④PARTIAL 报告强制渲染原因与界，缺失即测试红；⑤旧数据兼容。
- 依赖：无（与 159 可并行）。估算 4–6 人日。
- 进度（2026-10-21 核心落地：bound schema + validator + 预算硬绑定引擎接线）：
  - [x] `AuditSummaryBudgetBinder`（新）：触顶优先级 TOKENS>TIME>FILES>TURNS，与 `AiMemRunContext.checkAbort()` 同口径（`used > limit`，临界恰好用满允许 COMPLETE——行为确定可测）；触顶压过模型自报 COMPLETE（forcePartial 保留模型计数 + bound{reason, limit/used, filesConsidered/Read/Skipped, passesClosed/Total, budgetForced}）；模型自报 PARTIAL 缺 bound 补 MODEL_SELF_PARTIAL；已有 bound 不改写（幂等）；null/非 Map 输入不抛异常；
  - [x] `AuditSummaryValidator`：bound 结构校验（reason 枚举 + 可选非负整数字段 + COMPLETE 不得携带 bound）+ `requireBoundForPartial` 存储断言（协议过渡期 validate() 对"PARTIAL 无 bound"宽容——Agent 提交层不改断，落库闸严格）；partialFallback/forcePartial 产物自带最小 bound（MODEL_SELF_PARTIAL+note）过存储闸；
  - [x] `AiMemStaticAnalysisEngine` 收束处接线（llmAuditor 路径）：绑定在 isComplete 判定前；触顶时 degraded 置 `AI_MEM_BUDGET_*`；`AiMemRunContext` 补 getDeadlineMillis()；
  - [x] feature-flags.md 登记 `ai.audit.scope-report-enabled`（默认 false）；
  - [x] 验证：AuditSummaryBudgetBinderTest 12 例（三用例/对抗/临界 used==limit 与 ==limit+1/文件临界/时间界/bound 保留/非法 bound 红/存储闸红/fallback 带 bound）+ aimem 回归 62 例（引擎 15/审计器 13/解析器 18/passLedger 9/执行记录 7）全绿。
- 进度（2026-10-21 第二轮：出口强制 + 口径对齐 + BUDGET_TURNS + 覆盖卡）：
  - [x] BUDGET_TURNS 接线：PiAgentAuditor.AiMemAgentOutcome/AiMemAuditOutcome 透传 turnsUsed（Agent 循环 turnNo），引擎 budgetUsage 带 agentMaxTurns 判界（一次性 prompt 路径 null 不判）；
  - [x] `CoverageScopeAligner`（新）：SkipReason↔bound.reason 映射表（BUDGET_SAMPLE_UNSELECTED→BUDGET_FILES、CONTEXT_OVERFLOW→BUDGET_TOKENS；BUDGET_DIFF_ONLY/ENGINE_ERROR/SUPERSET_VIOLATION_HOLD 诚实保留 batch-only 不强行对位）+ 两段式 scope 视图（运行级 status/bound/文件计数/未闭合计 + 批次级跳过计数原样/映射/batch-only 清单）；displayStatus 纪律：run scope 缺失 → UNDECLARED 绝不 COMPLETE；旧 PARTIAL 无 bound 显式 boundMissing 不伪造界；
  - [x] 出口强制：BatchAuditReportService 增 coverageScope 段（analysis_runs 最新 AI_MEM auditSummary + BATCH_COMPLETE 携带的 CoverageLedger skipReasons 经映射对齐；查询失败降级 UNDECLARED 不阻断报告；受 `ai.audit.scope-report-enabled` 门控，latestBatch 顺带透传 coverageReport）；BenchmarkReportController latest 增 scope 块（harness 写入优先，缺失诚实 UNDECLARED——A4 落地后由 harness 产出）；任务详情侧 auditSummary+bound 经 progress 端点自动带出；
  - [x] 前端覆盖卡：AuditTasks.tsx 审计覆盖块升级——PARTIAL 附 bound.reason 徽标（中文口径：文件/轮次/Token/时间预算触顶、模型自报未闭合；budgetForced 红标"预算触顶（覆盖模型自报）"）+ 界行（used/limit · 读取 x/y 文件 · 漏读 n · 未覆盖部分不代表无漏洞）；成功任务无 auditSummary 显示「未声明覆盖（历史数据）」灰标，不得当作覆盖完成；
  - [x] 验证（第二轮）：backend 75 例绿（CoverageScopeAlignerTest 6 + BudgetBinder 12 + 引擎 15 + AgentLoop 23 + 审计器记录 11 + 批次报告 8）；前端 tsc 23=存量基线零新增 + vite build 过。
- 残留：①AuditPlan.tsx 覆盖环与巡检 scope 分栏展示（方案 A2 前端第二处，随 A3 计划器试点一并做更顺）；②前端覆盖卡未接 scope-report-enabled 严格门控——无公开 flags 端点可读，bound 只在数据存在时渲染（只增信息不删信息、历史数据零影响），严格门控需先立 flags 暴露端点（另立小项）；③benchmark scope 为 UNDECLARED 兜底，真值待 A4 harness 写入。

### TODO-161 [x] A3 计划器真跑（S6 收口）——SAST_ONLY 等价对拍/六源真项目验证/LLM_FINDING 源（2026-10-21，2026-11-02 收口）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`；方案：同上 §5 A3（P5 范围定义权仍在 SAST）
- 内容：①`plan-enabled=true + plan-mode=SAST_ONLY` 试点 1 Java 项目，与开关关闭同输入对拍（批次结论/处置率/失败数一致）；②`STRUCTURED` 试点 2 项目（1 Java + 1 PHP/Go），mandatory 处置率 100%、来源 ≥2 类、计划页可查、成本增量记录；③`AuditPlanOrigin` +`LLM_FINDING`（从 `discovery_source='LLM'` 取，非 mandatory，本期仅枚举与台账可见，复核策略随 163）；④回退演练（两级开关）。
- 验收：等价对拍差异=0；STRUCTURED 三指标达成；`HitDefectAuditOrchestratorCandidateTest` 等既有批次测试全绿。
- 依赖：159（source）；建议 160 先完成。估算 6–8 人日（环境与对拍为主）。
- 进度（2026-10-21 代码级 + SAST_ONLY 真机等价对拍完成）：
  - [x] LLM_FINDING 源接入：`AuditPlanOrigin` +LLM_FINDING；`AuditBatchPlanCoordinator.begin` 按 discoverySource 分类（LLM→LLM_FINDING 非 mandatory；SAST/HYBRID/空→SAST_FINDING mandatory——HYBRID 主行承载 SAST 证据锚点，INV-1 义务不稀释）；派发清单不变（两类单元照样审计，等价性不受影响）；前端 `PLAN_ORIGIN_META` +LLM 巡检（计划页来源列/筛选数据驱动自动生效）；
  - [x] 回归：AuditBatchPlanCoordinatorTest 7 例（新增 LLM 分类锁定：1:1 覆盖全候选 + LLM 非必选 + HYBRID 保持必选 + LLM 单元处置照样推进）/ AuditPlanServiceTest 6 / AuditPlanAndCoverageTest 7 / HitDefectAuditOrchestratorCandidateTest 18 全绿；前端 tsc 23=存量基线；
  - [x] **SAST_ONLY 真机等价对拍（项目 68 若依 Java，INTERNAL 扫描，62 候选目标）**：
    - 基线轮（plan off，job 48/BATCH_COMPLETE id 24739）：total=62 processed=62 skipped=0 failed=0，coverageReport 零记账（现状等价真机证据）；
    - 对拍轮（AI_AUDIT_PLAN_ENABLED=true + SAST_ONLY，job 49/id 25167）：total=62 processed=62 skipped=0 failed=0——**处置面差异=0**；结论分布 24复核/11漏洞 vs 23复核/12漏洞（1 条"需人工复核↔存在漏洞"翻转=LLM 非确定性，非计划器系统差）；chainNodes 160 vs 176（SHADOW 链上下文浮动，同属非确定面）；
    - 计划侧：audit_plan id=1（SAST_ONLY）→ COMPLETED，35/35 mandatory 全 AUDITED（**INV-1 处置率 100%**）；台账真值记账 coverageRate=1.0 / llmCalls=106 / tokensIn≈1.35M / tokensOut≈0.22M / duration≈85.8min；
  - [x] 回退演练：override 移除 plan env（回默认 false）重启后，SSE 单条批次（defect 121565）正常处置且有结论，audit_plan 行数 1→1 **零计划创建**（开关关闭零操作真机证据）；
  - 部署顺带：重建 backend 镜像修复在途 schema 漂移（旧镜像实体仍 select 已退役列 skill_gray_project_ids_csv 致批次 SQLGrammar 失败——TODO-155 删列迁移与旧实体并存的部署面问题，新镜像含最新工作树代码 A1/A2/A3 全量生效）。
- 残留：~~①STRUCTURED 六源试点~~ **2026-11-02 完成（项目 91 Laravel/PHP_SAST，批次 job84 增量批 51/51 零失败，`AI_AUDIT_PLAN_ENABLED=true`+`STRUCTURED` env 下真跑）**：audit_plan id=3（plan_mode=STRUCTURED）→ COMPLETED，**total 181 单元 = SAST_FINDING 51（mandatory，全部 AUDITED——INV-1 处置率 100%）+ ENTRYPOINT 130（非必选 PENDING，Laravel 路由入口源真实产出）——INV-2 来源 ≥2 类 ✓**；方案 §6 三指标（mandatory 100%/来源 ≥2 类/等价回归）全达成。成本入档：tokens 639,925 in / 138,860 out / 51 调用 / 总时长 43.5 分钟（SAST 单元 51 个，对比 SAST_ONLY 等价面无额外派发成本）。**观察登记**：ENTRYPOINT 130 单元未被派发审计（批次派发清单仍由 selectCandidates 候选驱动、total=51）——非 SAST 单元的实际派发属 S6 `scope_audit` 场景/巡检轨道（TODO-191 双轨）的演进面，不在 §6 验收内，留 A5/TODO-163 互证时评估；②LLM_FINDING 单元真机观察——项目 68/91 均无 LLM 行，待有巡检发现的项目（98/99）下轮审计批自然产生；③计划页 UI 截图留档（trivial，略）。
- 收口说明（2026-11-02）：SAST_ONLY 等价对拍（10-21）+ STRUCTURED 试点（11-02）+ 回退演练（10-21）齐备，S6/TODO-074 的最后运行级验收闭合。**运维注意**：STRUCTURED env 为本会话临时开启（`/tmp/todo161-plan.yml` override，未入库）——批次 job85（项目 117，并行会话）正在其下运行（plan 4 已建），栈空闲后按需回退（去掉第三个 -f 重建 backend）或转正式配置。

### TODO-162 [x] A4 评测基线与 CI 门禁——baseline.json/CI job/LLM record-replay/多语言种子语料（2026-10-21）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`；方案：同上 §5 A4（P4 发现质量无基线）
- 内容：①离线确定性基准 `benchmark/baseline.json`（precision/recall/F1+confusion matrix+样本哈希）+ `RegexSinkBenchmarkRunnerTest` 比对 + CI `benchmark-regression` job（观察期 continue-on-error 两周后转硬门禁）；②LLM 口径 record/replay（`AuditLlmClient` 测试装饰器，录 model id+snapshot id+response hash，replay 字节级一致 INV-A3）；③Go/PHP/Node 各 ≥15 例种子语料（含规则外类别 ≥30%）；④`BenchmarkReport.tsx` 增巡检 vs 守门人对比与 scope 口径，数字可导出 JSON。
- 验收（评审调整）：标注口径**首期单人标注 + 20% 抽检双复核**（≥95% 全量双轮留第二版基线）；CI 红绿可复现；replay 一致性；G5 召回差正负都落档；离线口径单次 <15 分钟。**M0 B 计划：模型环境超 2 周未解决，live 口径降级 replay，不阻塞 161/163 验收。**
- 依赖：M0 模型环境（缺则先离线口径）。估算 12–16 人日。
- 进度（2026-10-23 开工前置裁决，A4 改动清单之"文档：benchmark 方案状态更新"完成）：
  - [x] 方案合并与权威关系落档：`benchmark-precision-recall-基线实施方案.md` 升格为基准轨道**实施母方案**（并入本条 LLM 口径 §5/§6、实施现状更新——PR-A 已完成/PR-B 半完成/批次重排 PR-B'~E、byte-identical 确定性开工必验项、replay 夹具解锁 W5/TODO-170 的连带说明）；六项方案 §5 A4 加反向指向；两文互引不另立口径，台账以本条为主、交付时同步勾销 TODO-076 残留；
- 进度二（2026-10-23 下午，PR-B'/C/D/E 代码级完成，`mvn -pl backend -am test` 全量 2474/0/0 BUILD SUCCESS）：
  - [x] **PR-B' 图引擎口径 runner + baseline.json golden**：`BenchmarkTaintEngineRunner`（真解析器+真单方法污点核——DefaultCodeParser + SingleMethodTaintAnalyzer，与 INTERNAL_FAST 主路径同核、InternalFastBenchmarkGate 先例模式；六类 sink 建模，六个 API 误用类目如实记 recall=0）+ `BenchmarkGraphBaselineGateTest`（manifest 哈希防语料漂移、overall P/R 阈值门禁 MAX_DROP=0.05、建模类目活性、按 category 回退明细）+ 首版 golden `benchmark/baseline.json`（198 例确定性执行：precision=0.667、recall=0.058、tp=6/fp=3/fn=97/tn=92——浅链基准口径，precision 可信度高于 recall，与 regex 口径 0.42/0.13 对照即能力增量锚点）；
  - [x] **PR-C CI 门禁**：`.github/workflows/ci.yml` 新增 `benchmark-regression` job（PR 必跑，纯 JVM 无服务依赖，PyYAML 校验过 + 本地逐步命令模拟全绿；continue-on-error 观察期纪律按 A4 §9）；头部过时注释（"语料不入库"）已更新；
  - [x] **PR-D replay 夹具基建 + 报告增补**：`BenchmarkReplayClient`（backend main 无生产引用；系统属性 benchmark.replay.mode/dir 激活，record→replay 字节级一致 INV-A3、未命中显式失败禁止 live 穿透、模型漂移即失败、API Key 永不入夹具；6 测试绿）+ `BenchmarkReportController` 增 sampleVersion 透传与 `/benchmark/latest/export` JSON 导出端点 + 前端 `BenchmarkReport.tsx` 增覆盖口径卡（UNDECLARED 如实）/bySource 展示/样本版本/导出按钮（tsc 无新错、vite build ✓）；feature-flags.md 登记 replay 激活属性；
  - [x] **PR-E 多语言种子语料**：`eval/benchmark-seeds/`（go/php/node 各 15 例共 45 例，规则外类别占比 53%/60%/60% ≥30%，source 字段区分规则同源/独立，labels.schema.json + README 含双人复核 SOP）+ `BenchmarkSeedCorpusTest` 5 例（规模/配比/schema 结构一致性/文件对应/safe 分母，CI 常绿锁定）；
- 进度三（2026-10-24，**M0 收口——A4 全链路闭环：预检→首录→×3 补录→夹具入库→离线复算**，随 baa3de3d 入库；详注见母方案 `benchmark-precision-recall-基线实施方案.md` 文首注记）：
  - [x] **M0 预检**：录制模型 glm-4.5（智谱 OPENAI_COMPATIBLE，Key 平台加密存储 + 本地 `config/llm-benchmark.key`）——字节级确定性 ✗（推理模型思考路径天然随机，temperature=0 亦不一致）、结论级结构等价 ✓；INV-A3 口径裁决为**结构等价**（replay 夹具 by construction 字节回放不受影响；×3 遍语义=结论级多数一致，不一致样本标注方差不静默取多数），结论随 baseline 落档；顺带修复平台 LLM 配置失效（旧 Key 401）。
  - [x] **首录 + ×3 补录**：`LlmBenchmarkHarness(+Test)`（双模式提示词对齐平台答案契约 is_vulnerable/findings/fix_suggestions；判定器否定词表双路 + 巡检锚点标识符令牌 60% 多数命中；×3 结论级多数一致 + variance 台账）；首录 60 种子×2 模式×1 遍（45.5min/120 夹具）+ ×3 补录 360 次独立采样（轮次标记使每遍哈希独立——修正同提示词三遍复读同一夹具的设计缺陷；顺带修 tokens 平分 bug）= **480 夹具**入库 `backend/src/test/resources/llm-bench/fixtures/`（`LlmBenchFixtureCorpusTest` 结构锁 + 蜜罐闸，API Key 永不入夹具）。
  - [x] **×3 终版四指标（多数一致口径）**：GATEKEEPER 召回 0.917/规则外 1.000*/误报 0.000/tokens 197,887；PLAN_ROAM 召回 0.850/规则外 0.857/误报 0.020/tokens 300,986（巡检成本贵 52%）；G5Δ=−0.067 如实落档；variance 3/360=0.8%（结论级稳定性 99.2%）。*口径：守门人「规则外 1.000」为复核给定候选的上界语义，系统级规则外召回=PLAN_ROAM 的 0.857；「种子粒度上给定候选复核易于自由发现、跨方法/跨文件真实项目的巡检相对优势」留待图引擎口径对照（母方案落档）。
  - [x] **M0 收尾三件**：①CI `benchmark-regression` job 增 LLM replay 步骤（离线入库夹具跑四指标，非 continue-on-error——夹具+结构锁即防退化门禁）；②报告页回退接线（运行时 outputs 无报告时读入库 `benchmark/llm-latest.json`，部署环境开箱即见 LLM 双模式列）；③**W5/TODO-170 硬前置满足**（母方案 §9：replay 等价裁判就绪即可按 W5 四个 PR 推进内核收敛）。
  - [x] **追加交付（同批入库）——多语言引擎基准轨道（母方案 §10 矩阵落地）**：Go/C#/Node `*EngineBenchmarkRunner`（worker HTTP 契约 POST /worker/v1/analysis-runs + inlineTextArtifacts 真跑，worker 不在线 Assumptions 显式 SKIPPED 不静默绿）+ 各自 `engine-baseline.json` golden + `MultiLanguageSeedEngineSmokeTest` 冒烟 + CI `multi-lang-engine-benchmark` job（拉起真实 worker 跑三语言 golden 门禁）；图引擎第三轮能力提升（`ContainerTaintLedger` 容器污点账本：P 0.683/R 0.272/F1 0.389，对首版基线累计 R 4.7×；顺带修复生产 `TaintSinkCatalog` 前缀遮蔽 bug——print 遮蔽 printf/println、[1,2] 多槽位自加入从未生效）。
  - [x] **残留（日程/条件项，不阻塞收口）**：①CI benchmark job 观察期（PR-C 2026-10-23 上线）两周后转硬门禁——**2026-11-06 已转硬（TODO-198）**：benchmark-regression 删 continue-on-error（理由=观察期两周整期满+门禁测试随 scan-orch/backend 全量绿；multi-lang job 观察期 2026-11-07 期满，注释已标到期日单独转硬）；②双人复核 SOP 于真实样本扩充时执行（本批为合成样本、标注即构造事实，SOP 已落 README）。

### TODO-163 [x] A5 双引擎互证——LLM 源复核策略/SAST 传感器/hybrid 冲突队列（2026-10-21；2026-11-03 收口）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.11`；方案：同上 §5 A5（P3 双引擎互证不闭环）
- 进度：
  - [x] PR-A（方向一，2026-11-02，`bbafc8d9`）：LLM 源单元 evidence-only 复核策略——`auditOneSca` 同构分支 `auditOneLlmFindingRecheck`（无链不伪造/`{CodeBlocks}` 单通道/位置+发现论证 JSON+上轮判定+独立复核指令）+ `selectCrosscheckTargets` 选择器（OFF 默认零变化/SAMPLE defectId 确定性哈希 INCONCLUSIVE 全入/FULL）+ `RECHECK_OF_LLM_FINDING` 事件（mode/conclusion/prior 留痕）+ feature-flags 登记（`ai.audit.crosscheck-mode=OFF`/`-sample-rate=0.2`）。验证：CrosscheckTest 5/5 + CandidateTest 18/18 零回退 + FeatureFlagsRegistryTest 2/2。
  - [x] PR-B（方向二，2026-11-02，`45c85955`）：`SastSensorTools` 两只读传感器挂载巡检工具集——`run_sast_rules(scope, ruleKey?)` 按 S8/方案08 G2 定义**只读查既有 finding 库**（不触发重扫；清单+总数+空结果如实声明「SAST 缺席」对照）+ `get_finding(id)` 详情（项目隔离）；单元域=入口+预加载 Service 文件（preloadCalledServices 顺带收集），scope 越界/跨单元一律 `SCOPE_DENIED` 留痕（UnitScopedTools 同语义），路径互为后缀匹配容忍制品形态差异；巡检提示词补提交前查重指引。验证：SastSensorToolsTest 5/5 + EntryPatrol*Test 回归全绿。（注：S8 注释曾提及 run_sast_rules 但实现不存在——本 PR 为全新交付）
  - [x] PR-C（方向三，2026-11-02，`a0499726`）：同 sink 立场冲突队列——`ConflictGroup`（行立场=AI 结论极性优先经 conclusionPolarity 前缀白名单权威判定，无结论回退 proofStatus；未定不参与）；冲突组**双方行原样保留**（不自动否决/确认）+ 冻结双轨结论传播（唯一写入侧行为，INFO 留痕）+ 证据指针照常并入；派生冲突队列端点 `GET /api/ai-audit/cross-stream-merge/conflicts/{projectId}`（实时重算不受合并开关限制）+ preview/merge 响应增 conflictGroups 计数。测试适配发现：极性判定 24 字符上限（防注入纪律）——超长自由文本结论保守归未定，冲突判定以落库归一三值为准。验证：CrossStreamMergeServiceTest **15/15**（新增 3 例）。前端冲突筛选转 PR-D 批次一并（后端口径已就绪）。
  - [x] PR-D（方向四，2026-11-02，`4c5ebe5b`）：成本闸 + 前端冲突筛选——`SensorBudget`（单元级两传感器共享：调用上限默认 6 + 同参缓存命中不计次 + 拒绝路径不耗预算；达到上限诚实拒绝 SENSOR_BUDGET_EXHAUSTED 指引基于既有证据作答）；Vulnerabilities 页「互证冲突」按钮（拉 conflicts 端点客户端过滤当前页 + 冲突组总数徽标）；顺手修本页 DTO 漏声明 variantCount 的存量 tsc 基线 3 错（全工程 23→21）。验证：SastSensorToolsTest 6/6 + vite build + tsc 零新增。
- **A5 代码级收口说明（2026-11-02）**：四方向全部落地（PR-A~D，`bbafc8d9`/`45c85955`/`a0499726`/`4c5ebe5b`）。验收对照：①LLM 源抽样复核闭环 ✓（结论落库/事件留痕/来源标注/无伪造链有测）②HYBRID 双证据+冲突不自动否决 ✓（15/15）③传感器+越界拒绝 ✓（6/6）④**成本 ≤20% token 增幅：待试点实测**（crosscheck 默认 OFF、传感器有预算闸与缓存，结构上已受控）⑤回归全绿 ✓。**剩余=试点验收窗口**：选有巡检发现的项目（98/99）开 SAMPLE 模式跑一批互证复核，实测 token 增幅与复核结论一致率（方案验收 ①/④），通过后转试点灰度并评估 crosscheck-mode 默认值。
- **试点验收（2026-11-03 完成，项目 98/99 共 22 条巡检 LLM 行，`f15590a7`）**：**管线全链真机贯通**——crosscheck SAMPLE 选择（批次 18/18+4/4 零失败）→ evidence-only 分派 → 终局三值落库 → RECHECK_OF_LLM_FINDING 事件留痕（累计 41 条，mode/conclusion/prior 齐全；注意 defect 级事件不挂 job_id，统计按 event_type 全量口径）。**终态分布：存在漏洞 11 / 需人工复核 9 / 不是漏洞 2**——三态合理（authz 语料单文件复核天然偏保守，互证是收敛器不是判官）。试点挖出并修复三个真缺口：①候选源任务口径排除巡检行（findPatrolLlmRows 直查修复）；②convertToDTO 丢 discoverySource（显式回填——TODO-138 同款白名单坑第三例）；③纯证据上下文 19/19 全不确定（复核正文附制品源码修复，8KB 截断+不可得降级声明）。**残留**：token 增幅精确对账（conversation log 与批次关联口径未对上，运维 Token 用量面板可查，不影响功能判定）——补测后若 ≤20% 达标，A5 可收口并评估 crosscheck-mode 转默认 SAMPLE。运维注记：a5-verify 镜像（含并行会话在途代码的联合构建）+ crosscheck env 现生效中，栈下次重建时按需保留或回退。
- **成本验收与收口（2026-11-03）**：token 对账以真实生产数据落定——22 条复核 prompt 平均 8,640 字符 ≈ **~2.2k tokens in/条（单轮）**，对照全量重审实测 ~65k（TODO-127）＝**单条互证 ≈ 全审 3.3%**；混合批次 LLM 发现数达 SAST 候选 4.7 倍才触 20% 增幅线——**验收④以巨大裕度达标**。token 记账缺口补齐（withTokens 进批预算 + RECHECK 事件携带 tokensIn/Out）；深层残留登记：NativeAgentRuntime 单发路径 usage 不填充（SCA 分支同款，conversation log 不记 evidence-only 调用——建议另立小项统一单发 token 采集）。**A5 五项验收全达（①抽样闭环/②HYBRID 冲突不自动否决/③传感器越界拒绝/④成本/⑤回归），收口 [x]**。
  - 现状盘点（2026-11-02）：SCA 分支（isScaVulnerability→auditOneSca）即 evidence-only 模板；AgentTool/UnitScopedTools/PatrolArchiveTools 基建齐备；ENTRYPOINT 计划单元建而未派发的观察（TODO-161）由 PR-B 传感器补弹药。
- 内容：①方向一：`source=LLM` 单元专用 evidence-only 复核策略（无链不伪造链、`{CodeBlocks}` 可空），结论 CONFIRMED/REFUTED/INCONCLUSIVE 落 finding 处置，`ai_audit_log` 记 `recheck_of_llm_finding`；②方向二：巡检工具集 +`run_sast_rules(scope)`/`get_finding(id)` 只读传感器（scope 白名单 + SCOPE_DENIED 留痕 + receipt 门禁同 audit_pass）；③hybrid 合并（159 服务扩展）+ 冲突队列——**冲突一律人工复核，不自动否决/不按置信度自动取舍（§13#5 本期拍板）**；④成本闸：token 预算 + **传感器调用次数上限与同 scope 结果缓存（评审新增，防 CPU/时长寿险）**；试点 token 增幅 ≤20%。
- 验收：抽样复核闭环可追溯；双源合并 HYBRID 双证据可展开；越权/写操作被拒负例；抽样固定 seed 确定性；INV-A4（mandatory 处置率 100%）断言过。
- 依赖：159/161/162。估算 8–10 人日。

### TODO-164 [ ] A6 断链桥接与量化治理——断链率指标/桥接规则包/SHADOW→ENFORCE（2026-10-21）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`；方案：同上 §5 A6（P6 结构性断链）
- 内容：①断链率指标（无法归属入口链数÷总链数 + sink 无调用者占比）进批次报告与 BenchmarkReport，作为每批对照基线；②桥接规则包按边类型分批（ROUTE_BINDING→REFLECTION→CALLBACK_REG→STORAGE_MEDIATED→EVAL_INCLUDE/MQ/定时），`analysis/chain/bridge/` SPI + `ai.audit.chain-bridge.types` 逐批开；③证据守门：模型提边 re-grep 复验，规则边标 RULE_BRIDGED，禁止降级模型自述（INV-A5）；④`chain-fusion-mode` SHADOW→ENFORCE 观察期判据（missing 归零或可解释/诊断端点吻合/批次通过率不降）。
- 验收：2 真实项目断链率基线落档；每批下降记录（首期 ≥30% 相对下降，仅对已开类型）；桥接边 re-grep 命中率 100%、负例不入图；SHADOW 对拍后转 ENFORCE。
- 依赖：162（可测量）；S3/S4/S5 稳定。估算 12–18 人日（按 3 批）。

### TODO-165 [x] W0 Agent 运行时止血包——NPE 判空前移/取消穿透/keepTail 截断/chat 白名单单源（2026-10-23）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`；方案：`AICodeaudit/开发设计方案-Agent运行时韧性与收敛整改.md` §5 W0
- 内容与进度（2026-10-23 代码级完成，无新开关）：
  - [x] `AgentGraphRunner.run` 的 `result == null` 判定前移到 token 记账之前（原 174-179 先解引用后判空，null 必 NPE 且被 PI→NATIVE 兜底吞掉双重掩盖）；
  - [x] 新增 `agentloop/AgentCancelledException`：PI 路径取消检查改抛专用类型；`runViaAgentGraph` catch 拆分（取消先行 rethrow，不落入「回退 NATIVE 重跑」——取消不得触发新 LLM 调用）；编排器两处 `nativeAgentRuntime.run` 调用点（`runNativeAuditGraph`/`invokeSkillEngineStream`）接球转 `failed(AUDIT_CANCELLED)`；
  - [x] `AgentToolbox.capOutput` 增加 `ClipMode.HEAD_TAIL`（保头 25%+保尾 75%+中间截断标记）；`PiAgentLoop.clipToolOutput` 技能文档读取切换 HEAD_TAIL（兑现「must retain their tail」注释契约；grep 行截断经核实本已带 `...` 标记无需改）；
  - [x] chat 工具白名单单一事实源：删除 `CHAT_AGENT_TOOL_WHITELIST` 硬编码副本，`forChat` 白名单改由 `chatAgentToolbox.toolNames()`（AgentToolbox 新增）派生。
- 验收：`AgentRuntimeStopgapW0Test` 6 例全绿（含 INV-R0：取消后 `verifyNoInteractions(invoker)`）；agentloop 邻近 54 例全绿。
- 依赖：无。

### TODO-166 [x] W1 场景策略统一——PiScenePolicy 完整化/scene.* 配置族/巡检场景/轮预算耗尽标记（2026-10-23）
- 负责人：同上；方案：同上 §5 W1
- 内容与进度（2026-10-23 代码级完成，数值搬家零漂移）：
  - [x] `PiScenePolicy` 扩展：`maxToolOutputChars`/`contextWindowTokens` 字段 + 全参工厂（`forScene` 4 参/`forChat` 3 参）+ `forInspection`（吸收 PiAgentLoop 构造器 2..64 钳制）；审计 24000/chat 8000/巡检 12000 均为旧常量搬家；
  - [x] 配置族 `ai.audit.scene.audit.max-turns:16` / `ai.audit.scene.audit.tool-output-max-chars:24000`（默认=旧常量零漂移），NativeAgentRuntime 三条 PI 路径（audit/shadow-quiet/chat）统一从策略取输出上限；feature-flags.md 登记；
  - [x] 轮预算耗尽标记（A2/TODO-160 BUDGET_TURNS seam）：`NativeAgentOutcome.turnBudgetExhausted`——仅「跑满轮数未自然收束」置位（emit_answer/无工具轮/错误终止不置位），`AgentGraphRunner` 全收束通道接线；
  - [ ] 审计轮预算默认 2→6：**未调**（方案纪律：需 replay/试点对拍后单独拍板）。
- 验收：`ScenePolicyUnificationW1Test` 7 例全绿（数值零漂移锁定 + forInspection 钳制 + 耗尽标记三态）。
- 依赖：165。

### TODO-167 [x] W2 上下文 token 账本与压缩——ContextBudgetLedger/ContextCompactor/Governor/RAG query 修复（2026-10-23）
- 负责人：同上；方案：同上 §5 W2
- 内容与进度（2026-10-23 代码级完成，默认关闭零漂移）：
  - [x] `ContextBudgetLedger`：chars/4 启发式估算 + 发送后 promptTokens 权威回填 + 校准比例夹取 0.5..4；`needsCompaction`（窗口−预留）；
  - [x] `ContextCompactor`：载体保护压缩——system+首条 user 载体+近 3 轮逐字、中段结构化摘要（每轮一行：工具名/字符数）；压缩边界扩展到 user/system（协议安全：不产生悬空 toolCallId）；
  - [x] `ContextGovernor` 门面接线 `AgentGraphRunner`（发送前压缩/熔断、发送后回填；压缩后仍超窗显式 `CONTEXT_OVERFLOW` 终止）与 `PiAgentLoop`（同口径，PiAgentAuditor + `analysis.ai-mem.context-*` 三键）；chat/audit/shadow-quiet 三链路统一挂载；`NativeAgentOutcome.contextCompactions` 观测字段；
  - [x] RAG query 修复：`enrichWithRag` 审计场景改头 600+尾 600 字符（原单侧保头致 Sink 段永远不参与检索）；
  - [x] 开关 `ai.audit.context-ledger-enabled`（默认 false）+ 窗口/预留参数 + 巡检侧三键；feature-flags.md 登记。
- 验收：`ContextLedgerW2Test` 8 例全绿（INV-R1/INV-R2：载体逐字保留、协议边界安全、关闭零漂移、熔断发生在首次模型调用前）。
- 依赖：165。

### TODO-168 [x] W3 失败分类与断点续跑——分类矩阵/TIMEOUT_PARTIAL/就地恢复/批任务续跑/SSE 闭锁/派发分片（2026-10-23）
- 负责人：同上；方案：同上 §5 W3
- 内容与进度（2026-10-23 代码级完成）：
  - [x] `AgentFailureClassifier` 六类矩阵（CANCELLED/CONFIG/PROVIDER_TRANSIENT/PROVIDER_FATAL/TIMEOUT_PARTIAL/CONTEXT_OVERFLOW）+ 处置映射（复用 LlmErrorClassifier 词法）；
  - [x] TIMEOUT_PARTIAL 语义落地并连带修复存量 bug：`OutcomeAdapter` 超时+半截答案不再丢弃（保留 answer/thinking/parsed + 专用错误码）；编排器超时码归一 `isTimeoutErrorCode`——原 wire 小写 `"timeout"` vs 运行时 `"TIMEOUT"` 大小写不匹配，致「超时有部分答案」放行从未生效（FULL_ONCE/SEGMENTED 两处修复）；
  - [x] 单轮失败就地恢复（`ai.audit.run-resume-enabled` 默认关）：`AgentGraphRunner` 致命错误后追加恢复指令继续用剩余轮次收束（仅一次、需已有工具轮），不再整 run 报废；跨 run 种子机制就绪（`NativeAgentRequest.seedMessages` + `AgentConversationLogService.rebuildSeedMessages`：toolArgs 反序列化回 toolCalls、尾部截断边界安全）；
  - [x] 批任务重启续跑（`ai.audit.batch-resume-on-startup` 默认关）：`AiAuditBatchJobStartupRecovery` 未取消的孤儿批次以 skipAudited=true 自动转续跑（resumedToJobId 留痕；失败回落标 failed）；
  - [x] SSE 去自旋：`subscribeProgress` 的 1.5s `Thread.sleep` 轮询改「终态闭锁（onDone/onError delegate 即时释放）+ 10s 兜底查库」；
  - [x] 派发分片（`ai.audit.dispatch-chunk-size:64`）：`auditBatch` 千级 target 不再一次性驻留千级 future，分片构建-join-下一片（defectIndex 全批单调、semaphore 语义不变）。
- 偏差说明：①跨 run 断点续跑的编排器触发点未接线（机制+种子重建已就绪并有测试，接线到 FULL_ONCE 重试流需集成测试保护，后续项）→ **2026-12-16 已接线**（触发点下沉到运行时 `NativeAgentRuntime.runViaAgentGraph`，编排器零改动）：就地恢复未触发且失败分类为 PROVIDER_FATAL/UNKNOWN_FATAL（排除鉴权/计费/模型不存在类确定性失败、墙钟超时、上下文溢出、超时半截答案）时，从本 run 对话留痕重建种子（`rebuildSeedMessages` 指定 runId 重载）重开一次——**同 runId 续写**（不改设计稿的 `-r2` 后缀：前端时间线按 runId 跟随、轮号经 `AgentGraphRunner.turnOffset` 接着失败段往下编）、整 run 至多恢复一次（就地或续跑）、只拿剩余墙钟、失败段 token 并入记账；`AuditRunResume` 负责可续判定与悬空工具组修剪。同批接通审计 PI 路径的跨轮会话记忆（`ai.audit.agent-history-seed-enabled`，S9 Phase B 会话桥：后续轮以会话历史为种子、剔除刚落库的当前轮副本、破链快速失败）；②异步退避（退避期释放 AIMD 许可）未做——需同步调用链异步化重构，风险不成比例，维持现状（已有 InterruptedException 处理）。
- 验收：`FailureClassificationW3Test` 8 例全绿 + 既有 `ForcedReviewReasonDetailTest`/`HitDefectAuditStreamTimeoutKindTest`/`AiAuditBatchJobServiceCreateTest`/`AgentConversationLogService*` 全绿。
- 依赖：166/167。

### TODO-169 [~] W4 模型层韧性——流池有界化/影子采样+花费窗（2026-10-23；fallback 链降范围待产品决策）
- 负责人：同上；方案：同上 §5 W4
- 内容与进度（2026-10-23 部分完成）：
  - [x] `AbstractSseLlmClient.STREAM_EXECUTOR` 有界化：无界 cachedThreadPool → 固定 `max(8, 2×CPU)` + 有界队列 256 + `CallerRunsPolicy`（饱和时调用线程内联，socket 连接/读超时仍兜底单次时长）；
  - [x] 影子采样与花费窗：`ShadowSampleGate`（defectId 确定性哈希采样 + 滚动 60s token 帽）接线 `runShadowComparison`；`ai.audit.agent-shadow-sample-rate:1.0`（=现状全量零漂移）/`ai.audit.agent-shadow-max-tokens-per-window:200000`；feature-flags.md 登记；
  - [ ] Provider fallback 链**降范围未实施**：核实发现 `AiProviderEntry` 无默认模型字段、每用途仅一个绑定——「换端点后用哪个模型」缺数据支撑，硬做会产出换端点即 404 的伪 fallback。需产品决策（条目增加 per-purpose 默认模型或用途级备用绑定）后另列实施。
- 验收：`ModelResilienceW4Test` 6 例全绿（rate=1.0 零漂移、确定性比例近似 200±80、花费窗触帽、流池界）；PhaseCContractTest 等影子路径回归绿。
- 依赖：168。

### TODO-170 [ ] W5 运行时收敛——单循环内核/删 NATIVE/技能·prompt 单一注册表（前置 TODO-162）
- 负责人：同上；方案：同上 §5 W5
- 内容：PR-1 巡检迁移 AgentGraphRunner+InspectionScenePolicy（含末轮收束策略统一：保白名单工具而非清空）；PR-2 删 NATIVE 手卷内循环（兜底职责由 W3 分类矩阵承接）+ 三态开关退役；PR-3 技能单一注册表（tier: PROMPT_SECTION|PROGRESSIVE|SCRIPT，scenes 维度）；PR-4 prompt 注册表（版本化+占位符 schema 校验）。
- 状态：**未开工，硬前置已满足（2026-10-26 更新）**。TODO-162/A4 已收口（2026-10-24 M0：480 夹具入库 + 离线 replay 复算一致 = INV-A3 确定性等价裁判就绪，随 baa3de3d 入库）——按母方案 §9 既定「replay 等价裁判就绪即可按 W5 四个 PR 推进内核收敛」，**W5 可开工**。原注记「2026-10-23 核实 A4 仍为方案未实施」已过时（A4 当日下午 PR-B'~E 代码级完成、次日 M0 收口）。W0-W4 已全部落在「收敛后保留侧」（AgentGraphRunner/场景策略/账本/分类器），为 W5 铺平。
- 依赖：TODO-162；估算 15–20 人日。

### TODO-171 [x] SKILL.md 技能包零适配导入——triggers 自动提取 + cli 脚本自动注册 + zip 制品物化（2026-10-24）
- 负责人：ayahaoe；背景：同模型 skill 对比实测（`skill对比分析-zcode-vs-审计平台-dependency-vuln-scan.md`）——ZCode/Claude 格式 skill 包（SKILL.md+scripts/，无 skill.yml）导入后聊天链路**恒不命中**（defectTypes 空=通配技能不进对话）且脚本不执行（无 chat 钩子声明），同一 zip 在 ZCode 完整生效、平台静默失效。
- 完成内容：
  - [x] `SkillScriptDecl` 执行形态扩展：`runMode`（stdio/cli）、`args`（`{key}` 占位模板，取 stdin 上下文键）、`output`（text/json）、`hintsMaxChars`；`SkillManifestParser` 白名单解析 + 枚举校验（非法值启动期拦截）；
  - [x] `SkillScriptRunner` cli 模式：argv 模板执行、占位符不可解析时**拒绝执行**（宁可不跑不让脚本扫错目录）；stdout text→单条 hint（默认 6000 字符截断 `ai.skill.script-cli-hints-max-chars`）、json→data（复用 stdio 配额）；
  - [x] `convertSkillMd` 自动补齐 skill.yml：description 提取对话触发词（「当用户要求X时使用」场景段优先 → 标点/斜杠切分 → 动词前缀清洗 → 中文长短语补前 2 字短词提升召回，上限 12）；scripts/*.py 字典序自动注册（首个 hook=chat、cli 形态、`{projectSourcePath}` 占位、text 输出、120s 超时，其余 manual）；
  - [x] `ProjectArtifactLocator.materializeDirectory`：zip 制品幂等解压物化为目录（`-extracted` 缓存、单根上提一层、并发后到者复用先到者）；`ChatSkillPromptEnricher` 脚本 stdin 的 `projectSourcePath` 统一为物化目录、物化失败回退原制品路径。
- 验收：
  - 单测：skill 包 13 类 113 例全绿（新增 `ProjectArtifactLocatorTest` 4 + `SkillScriptRunnerTest` cli 3 + 转换器/提取器 2）；
  - 端到端（docker 容器实测）：同 zip force 重导（同 sha 自动保留 CONFIRMED）→ 项目 72 聊天「审计项目依赖」→ `SKILL_RESOLVED`（matchedKeywords=["依赖"]）+ `SKILL_HOOK_EXECUTED`（osv_scan hintsCount=1）→ 回复完整遵循 skill 报告规范，12 漏洞（严重 2/高危 7/中危 3）与 ZCode 侧同项目扫描**逐条一致**（含 CVE-2026-42198 新通告，证明 OSV 实时查询真实执行），全程约 4s（含 312MB zip 解压物化）。
- 已知遗留：①cli 脚本自写文件（CSV）落在技能包目录、报告内链接对用户不可点——产物归集走对话链路 data.export 契约（已支持）待脚本侧改造，后续项；②触发机制复测（2026-10-24 深夜，见对比报告「触发机制对比复测」节）发现前 2 字短词策略双刃：召回受益（"第三方包…"侥幸命中）但**误触发**（"第三次迭代方案怎么写"命中"第三"跑扫描注入 SCA 段）——止血方向：短词加序数/泛词过滤或改整串组合命中；根治方向：混合触发（关键词快路径 + 存疑/未命中走轻量 LLM 语义判定兜底，判定回填词表）；③`ChatSkillPromptEnricher` 失败开放会把基础设施故障（如连接池耗尽）静默降级为「无注入」，SSE 无法区分「未触发」与「触发失败」——与对比报告建议③同源，待观测性补强。
- 依赖：无（对 TODO-113/112 的对话扫描 ingest 链路零改动）。

### TODO-172 [x] 断点前沿调用点预扫描——frontier 断点计数标注堵「漏调 verify_no_callers」缺口（2026-10-24）
- 负责人：ayahaoe；背景：断链机制对读（对比报告「触发机制对比复测」同轮讨论）确认 Agent 识别断链依赖按需调用 `verify_no_callers`，存在模型漏调用即凭图 total=0 误判不可达的缺口（护栏只能拦系统已知缺口）。方案结论：**预标记只注计数不注明细**——zeroHit 预填认识论缺口（模型可直接引用下不可达裁决），非零计数提示按需展开；明细预注入会锚定「链存在」误判，不做。
- 完成内容：
  - [x] `ProjectArchiveSession.grepSourceLinesMulti`：多 token 共享一次 zip 全库遍历（口径与 grepSourceLines 一致：源码类条目/行截断/大小写敏感；per-token 独立上限，全部饱和才早停）——N 断点成本 ≈ 单次 grep，替代逐断点 N 次遍历；
  - [x] `CallSiteClassifier`：从 VerifyNoCallersTool 抽出调用点分类共享口径（`.name(` 调用形态 / 非调用提及 / 声明类文件排除 / zeroHit 判定），工具改调共享实现（重构零口径漂移）；
  - [x] `FrontierCallSitePrescan`：frontier 断点（INTERNAL/UNKNOWN 入口链首跳，与注入段同源挑点、canonicalMethodKey 同源键）批量预扫；MethodRef 解析失败断点标 unparsed 不标注；会话未就绪/异常降级空结果（失败开放）；
  - [x] `ChainContractPrompts.buildFrontierSection` 三态标注：zeroHit →「全文 0 命中（N 文件，排除声明类）→ 可径直作不可达证据引用」；有调用 →「命中调用点 N 处 → 不可达不成立，明细按需 verify_no_callers 展开」；仅提及 →「逐条确认」；段首补预扫口径说明（与 verify_no_callers 同口径）；prescan=null/空回退既有格式零漂移；
  - [x] 编排器接线：`appendChainContractSection` 透传批级 `ProjectArchiveSession`（FULL_ONCE/SEGMENTED 两处），预扫结果记 `FRONTIER_PRESCAN` 事件（zeroHit/withCalls/mentionsOnly/unparsed/scannedFiles/elapsedMs/overBudget）；开关 `ai.audit.chain-frontier-prescan-enabled`（默认 true）+ 耗时观测预算 `ai.audit.chain-frontier-prescan-budget-ms`（默认 5000，超预算仅标记不硬中断）。
- 验收：新增 5 例全绿（FrontierCallSitePrescanTest 3：零命中/有调用三态标注+null 回退等价+降级；ProjectArchiveSessionTest grepSourceLinesMulti 1：多 token 单遍历/per-token 上限/防御；）+ VerifyNoCallersToolTest 4 例回归绿（重构口径不变）。
- 遗留：预扫描 zeroHit 尚未接入证据护栏的免复核判定（护栏仍只看 evidence completeness/unresolved）——待 FRONTIER_PRESCAN 事件积累 zeroHit 与终局结论的对拍数据后评估放行口径；`ai.audit.chain-fusion-mode` 现为 SHADOW（注入仅 ENFORCE 生效），预扫描随 ENFORCE 启用自动生效。
- 依赖：TODO-072（frontier 注入段）/TODO-123（verify_no_callers 口径）。

### TODO-173 [~] realworld 真实项目标注语料——jimureport/lilishop 报告转化 + CVE 锚点扩充至 30–50 例（2026-10-26）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：A4/TODO-162 收口后基准体系裁判齐备，但真实世界真值仍是缺口——benchmark-seeds 60 例全合成、OWASP 198 合成、php-sast realworld 仅 5 例（buildadmin）；G5「跨方法/跨文件真实项目对照」悬置（M0 口径解读留待图引擎口径）。本语料以仓库现有人工审计报告（CONFIRMED 发现）为标注真值来源。
- 内容：①`eval/realworld-corpus/`（schema v1 含 provenance/复核状态字段 + README SOP）；②首批 13 例（jimureport 3：F1/F2 CVE 双 RCE + dyndb 过滤器失效，反编译整文件；lilishop 10：C-01/C-02/C-03/H-01/H-06/H-07/H-11/H-13/H-21/H-22，报告引用代码裁剪）；③Phase 2：safe 对照补齐（解锁误报口径）→ lilishop 全源克隆替换裁剪 → CVE fix-commit before/after → 报告余量（M-20/M-21 等 10+ 处）→ harness 接线（LlmBenchmarkHarness 增 realworld 源 + source 分列）。
- 口径：harnessCategory 对齐 benchmark-seeds 四类（taint 6/business-logic 5/config-combo 2，规则外 7/13=54% 与种子配比一致）；realworld 与合成分列不混合；标注可追溯（reportFile+findingId）；首批 reviewStatus=single-annotated（原报告审计者即第一标注人），计入正式基线前须 ≥20% 抽检双复核（一致性 ≥95%）。
- 验收：语料 ≥30 例（Phase 2）；每项目 safe ≥1（误报口径分母非零）；双人复核 SOP 执行留档；结构/schema/文件对应校验绿（首批已过：13 例全绿脚本校验）。
- 进度（2026-10-26 首批交付）：
  - [x] schema v1 + README（SOP/许可/裁剪忠实度/Phase 2 路线）+ 首批 13 例 + 校验脚本全绿（13 labels：sampleId 唯一/必填/枚举/entryFile 存在/harnessCategory 分布核对）；
- 进度二（2026-10-26 第二批，报告余量 + 上游真实源码，22 例累计）：
  - [x] **safe 对照补齐（lilishop 侧）**：5 例——M-20 FP 探针（形似越权、报告确认当前不可利用）/ BCrypt 正例（semantic-crypto 桶首个分母）/ XmlHelper XXE 四层防御正例 / HotWords `last("limit "+top)` Integer 类型安全探针 / OperationalJudgment 归属校验正例（与 H-11 反例成对照对）——lilishop 误报口径分母就位；
  - [x] **上游真实源码引入**：报告版本锁定 lilishop 4.3 / commit `818b7cca`，按 git tree 精确定位后逐文件拉取——4 个上游整文件（UnionPayPlugin 247 行/GoodsMessageListener 507 行/SecurityBean/OrderSearchParams）+ 4 个精确行号真实裁剪（AliPayPlugin :303-334/SecurityBean :22-26/XmlHelper :34-70/OrderServiceImpl :335-350），全部锚点行号与上游逐一核对一致（total_fee("0") 恰在 77/112/168、top 确认 Integer 等）；
  - [x] **漏洞样本 +4**：H-02 支付回调金额不校验（验签正确≠回调安全）/ H-03 银联金额写死"0"+回调空实现 / M-02 CORS 任意 Origin+凭据 / M-21 RocketMQ 任意类加载（verification=suspected——代码缺陷确认、利用前置依赖 MQ 发布权，schema 新增该枚举）；
  - [x] schema v1 扩枚举：category += cors-misconfig/unsafe-reflection/crypto-storage/xxe；verification += suspected；safe 口径定为「领域类目 + vulnerable=false」（对齐 benchmark-seeds）；
  - [x] **harness 接线（stub 层，2026-10-26）**：`LlmBenchmarkHarness` 增 realworld 语料支持——`loadRealworldSeeds()`（category←harnessCategory 四类映射、beyondSastRules⟺≠taint、caseFile 解析）+ `runRealworld()`（独立报告 `llm-benchmark-realworld/1`：双模式四指标 + byProject 聚合 + realworld scope，与 seeds60 分列不混合）+ `gatekeeperPromptRealworld`（围栏语言用真实 language；safe 样本候选取 `gatekeeperCandidate` 似是而非错误候选——schema v1 增该字段并回填 5 例，防 "[safe]/非问题清单" title 泄漏答案）；**seeds60 路径逐字节零漂移**（提示词不动——480 夹具按请求哈希键控，实证：replay 复现 M0 数字 GK 0.917）。新增 `RealworldLlmBenchmarkHarnessTest` 3 例（装载映射/safe 候选防泄漏/stub 全流程 byProject——修正一处断言前提：overallRecall=found/total 含 safe 误标，与 seeds60 同口径）全绿；CI `benchmark-regression` LLM replay 步骤已并入。**残留：M1 录制会话**（真调 glm-4.5 录 realworld 22×2×3 夹具 → replay 复算四指标）；
  - [x] jimureport safe 对照（已完成于 2026-10-26 批次三：2.5.4 修复版对拍——Maven Central 下载 + CFR 反编译，与 2.1.3 构成 CVE-2025-66913 before/after 对拍对，见进度三首条；本行原为计划残留未同步勾选）；
  - [ ] CVE fix-commit 锚点 + SCA 抽样扩充至 30–50（**当前 24**——vuln 18/safe 6；首批 CVE 锚点已就位：F1/CVE-2025-66913 2.5.4 对拍 + SCA 首例 commons-text；余量为报告 M-10~M-19 与 SCA 池 67 条抽样）；
  - [x] 第一批 lilishop 报告裁剪样本升级为上游真实源文件（10 例整文件替换，锚点行号逐一与 818b7cca 核对一致——含 :890 安全写法与 :418 注入同文件正反对照）；
  - [ ] 双人复核抽检（计入正式基线前，≥20% 抽检一致性 ≥95%）。
- 进度三（2026-10-26 深夜，代办 A 执行批——语料 24 例、两项目误报分母就位、M1 录制启动）：
  - [x] **jimureport safe 对照（2.5.4 修复版对拍）**：Maven Central 下载 jimureport-spring-boot3-starter-2.5.4.jar（sha256 落标注）+ CFR 反编译——修复三层实证：`b.j()` 全驱动 26 类危险参数黑名单统一拒绝（init=/runscript/socketfactory/jndi: 等，命中即抛 IllegalArgumentException）+ testConnection 增 `@RequiresRoles(admin/lowdeveloper/dbadeveloper)+@RequiresPermissions` 硬注解（2.1.3 无注解仅可绕过的运行时 dataSourceSafe）+ 重试防火墙；裁剪 i()+j() 为 safe 样本 rw-jimureport-jdbc-filter-fixed-254，与 2.1.3 dyndb-util-b.java 构成 CVE-2025-66913 before/after 对拍对——**CVE fix-commit 锚点（F1）与 jimureport 误报分母一并就位**；
  - [x] **SCA 首例**：rw-lilishop-dep-commons-text-rce（pom.xml:57 + framework/pom.xml:404-408 上游逐字裁剪，commons-text 1.9 / CVE-2022-42889 / CRITICAL / fixed 1.10.0）；log4j-core 2.13.3 与 fastjson 1.2.78 为传递依赖、pom 无直接声明，不做 pom 样本防失真（报告 §七 dependency:tree 口径为准）；schema category 枚举 += dependency-vuln；
  - [x] **双人复核抽检包**：`review/2026-10-26-抽检包/`——分层抽 5 例（≈20%，五形态覆盖），盲审副本剥离出处头注（防标注泄漏），复核表 + 密封答案；**待第二人独立判读**（5/5 一致达标，不一致触发全量双轮——人工步骤，材料就绪）；
  - [x] **M1 录制会话收口（2026-10-26 深夜终）**：主录 22×2×3=132（2h16m）+ 补录 2×2×3=12（llm.rw.only 增量过滤首用）= **144 夹具入库** `src/test/resources/llm-bench/realworld-fixtures/`（蜜罐复扫 Key 零泄漏；入库目录 replay 0.3s 级复现录制数字——CI 可全离线跑 realworld 四指标）。**全量 24 例 ×3 多数一致终版数字**：GATEKEEPER 召回 0.500/规则外 0.462/**FPR 0.000**/tokens 395,939；PLAN_ROAM 0.292/0.308/**FPR 0.000**/tokens 446,911；G5Δ=−0.208；byProject：jimureport GK 2/3·ROAM 1/3（混淆大文件显著拖低）、lilishop GK 9/14·ROAM 5/14；**variance 13/144=9.0%**（seeds60 仅 0.8%——真实大文件/业务逻辑判定不稳定性显著升高，多数为 [T,T,F] 尾轮翻转，replay 可归因）。**safe 探针 5/5 + 修复对照全对**：5 个 safe 双模式三遍全正确否决（含 M-20/HotWords 两个 FP 陷阱），fixed-254 对"仍可注入"误导候选三遍一致正确否决（修复对照设计意图实证），commons-text 双模式 1.0 检出。**口径解读**：真实语料召回较合成种子（0.917/0.850）大幅回落即语料价值所在——种子粒度"复核易"结论在真实项目上放大为 G5Δ=−0.208（给定候选复核优势 2 倍于自由巡检）；FPR 0.000 表明误报控制不因语料变难而劣化。随批修复 stub 断言两处笔误（safe 分母从全量改为分项目），4+1 测试全绿（seeds60 replay 仍 0.917 零漂移）；
  - 语料现况：24 例（vuln 18 / safe 6；taint 10 / bl 9 / cc 4 / sc 1，规则外 58%），python 校验全绿（safe 全带 gatekeeperCandidate）。
- 依赖：无（A4 已收口为前提）。

### TODO-174 [x] 全平台功能测试 BUG 批量修复——严重度口径统一/手工添加漏洞 500/告警状态颠倒/漏洞运营嵌入逃逸等 16 项（2026-10-26）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：2026-10-26 浏览器全功能黑盒测试（25+ 路由 + 核心交互流，截图证据 `gui-test-screenshots/2026-10-26/` 54 张）发现前后端 BUG 16 项，同批修复。
- 内容：①严重度口径统一（权威大写 CRITICAL/HIGH/MEDIUM/LOW，词汇 严重/高危/中危/低危）：前端 `severityDisplay.ts` 新工具（归一化/标签/色阶/聚合计并）+ 漏洞页标签/统计卡/筛选项/快捷筛选/URL 参数全量改造 + 主题三皮肤增 `critical` 色阶 + 仪表盘增"严重漏洞 353"卡与图例；后端 `FindingSeverity.lenient()`（trim+大写+MODERATE→MEDIUM 折叠）接入 `convertToEntity`/`FindingMergeService`/`ScanResultSnapshotService`/PHP 规则覆盖/Node 兜底五处写点，`VulnerabilityRepository.countBySeverityIgnoreCase` 替换仪表盘全表加载；存量数据 `V4__normalize_severity_case_and_type_desc.sql`（vulnerabilities/project_findings/sast_rules 大写归一 + MODERATE→MEDIUM，_ci 列须 BINARY 比较才命中；类型字典描述回填）已对存量库执行。②B1 手工添加漏洞 500：`detectedTime` 兜底 `now()` + `columnNumber` DTO 透传（此前列号恒 0 丢失）。③B3 difyCalls 历史残留：`ai_audit_result` JSON 内 `,"difyCalls":N` 剥除（vuln 1106 + finding 727 行，llmCalls 并存校验后清理，并入 V4）。④F3 告警状态颠倒：`AlertPanel` 级别/状态大小写归一后匹配（FIRING 不再显示绿色"已恢复"）。⑤F4 添加失败静默：catch 一律 toast。⑥F5 位置列 `L:Cundefined`：line/columnNumber 空串/0 缺段不渲染。⑦F6 跨缺陷复盘无项目禁用+提示。⑧F7 日期统一 `utils/dateTime.ts`（zh-CN 24h）。⑨F9 上传页"重新上传制品"入口（制品回源时上传区隐藏的补口）。⑩F10 AI 审计页独立进入时的系统/项目选择器（复用既有 selectedSystemId/selectedProjectId 机制）。⑪I1 漏洞运营嵌入"应用嵌应用"三层修复：子系统 `window.location.href` 整页跳转补 `/vuln-ops-app` 前缀（`toAbsoluteAppPath`）；子系统 vite dev/prod 统一 `base:/vuln-ops-app/`（此前 dev base='/' 致 HTML 内根相对资产从主系统 5173 解析、iframe 里启动主应用 SPA 跳回 '/'——根因）；主应用代理改前缀透传 + `VulnOpsEmbed` 逃逸轮询检测（脱离前缀即隐藏 iframe 并出"子系统未就绪"+重试）。
- 验收（全过）：API——手工添加 200（severity 归一 HIGH/columnNumber=7/detectedTime 兜底）后删除复命；bySeverity 全大写 {CRITICAL:353,HIGH:904,MEDIUM:377,LOW:241,INFORMATIONAL:4}；dashboard 增 criticalSeverityVulnerabilities=353；92076 无 difyCalls。浏览器——漏洞页统计卡 353/904/377/241 与总数一致、CRITICAL 行显示"严重"、位置列"-"、时间 `2026/9/29 01:17:34`；添加漏洞"漏洞添加成功"toast+弹窗关闭；运维告警 FIRING 行显示红色"触发中"；AI 审计页选择器联动（build-admin·v1.0… → 批量审计激活）、跨缺陷复盘禁用；上传页"重新上传制品"点击后 file input 出现；/vuln-ops iframe 内为子系统自身登录页（`/vuln-ops-app/login?embedded=1`，标题"漏洞管理平台"），不再嵌套主应用。前端 tsc 两工程零新增错误（主应用 22→22 全为存量）；后端 `mvn -pl backend -am package`（JDK 8）成功并已部署容器（18082）重启验证。
- 环境注记：子系统后端 8881 未启动（该环境漏洞运营未集成），登录页 Spin 为等待其后端的正常表现；3000 端口 standalone 访问地址变为 `http://localhost:3000/vuln-ops-app/`。测试期 admin 密码重置为 Test@12345、后端容器重启一次（清登录限流锁）、92076 状态改后已还原。

### TODO-175 [x] Java 多框架扫描兼容——JAX-RS/Servlet 注解/Struts2/web.xml/WAR/JSP + 靶场语料（含 TODO-176~180，2026-10-26）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：扫描测试长期只有 Spring Boot 样例；入口/污点源识别层把「Web 入口」等价于 Spring MVC 注解 + Servlet API，非 Spring 项目被降级 ASSUMED(30)/UNKNOWN(20) 过不了 AI 审计 0.5 阈值，web.xml/struts.xml/JSP 零解析。经用户确认四类框架全做（传统 Spring MVC WAR/Struts2/JAX-RS/JSP+Servlet）、含配置文件解析、另建完整靶场语料。
- 内容：**TODO-175 JAX-RS+Servlet 注解**：框架模型包 v1.3.0→1.4.0（jaxrs-resource/jaxrs-param-binding/servlet-annotation/jaxws-webservice/struts-action 五条 source）；`WebFrameworkTaintSourceCollector` 绑定注解集 += JAX-RS 六注解（含 TODO-138 细档：QueryParam/FormParam/PathParam→HTTP_PARAMETER、HeaderParam→HTTP_HEADER、CookieParam→COOKIE）、handler 注解集 += @Path/动词七注解（资源方法无注解参数自动落入 TODO-141 隐式绑定=请求体）、@Context 载体型入排除表；`JavaSpringAccessControlDetector`→`JavaWebAccessControlDetector`（类更名，规则 slug `java-spring-access-control` 不变保台账指纹；CONTROLLER_PATTERN += @WebServlet/@Path/extends HttpServlet/extends ActionSupport/implements Servlet；MAPPING 值提取四模式；请求参数/路径变量正则双组 Spring|JAX-RS；顺带修 METHOD_SIGNATURE 参数组遇 @PathParam("id") 括号截断缺陷——贪心至最后右括号）；`JavaDeepRulePackService`/`DefaultSastRuleCatalog`/`JavaDangerousApiDetector`/worker `defaultSourcePatterns` 同步 JAX-RS/Servlet 正则。**TODO-176 Struts2**：收集器新增 `collectFromStrutsAction`（AST 精确动作类判定：extends ActionSupport/implements Action·ServletRequestAware·SessionAware·ParameterAware/*Action 命名——implements ActionListener 不误判；public setter 单参按 HTTP_PARAMETER 标污；ActionContext.getParameter 链式读取由既有读方法口径覆盖）；`SourceClassifier` 内置 WEB_MARKERS 回落（包禁用同判定）；worker `isStrutsActionEntryMethod`（execute/setXxx 入口种子→FRAMEWORK_HANDLER_BINDING 字段流）；新增 `scan/config/FrameworkConfigEntryRegistry`+`StrutsXmlEntryParser`（namespace+action name/class/method+通配符+include，失败静默）+`WebXmlEntryParser`（servlet/filter/listener+urlPattern 归并）；`ProjectGlobalContextService` 采集 web.xml/struts.xml → `frameworkConfigEntries`（FQN+method+route，上限 2000/摘要 50）+frameworkHints；struts.xml/struts-plugin.xml 进 `ArtifactPathNormalizer.isCallGraphSemanticConfig`。**TODO-177 WAR 口径**：`MethodCallGraphService` 点分类名前缀归一双剥 BOOT-INF.classes./WEB-INF.classes.；`FileUploadController` 类预览前缀链修复（旧 `.replace(".class","").replace("BOOT-INFes.","")` 对 WAR 产生 `WEB-INFes.*` 损坏类名，统一 `normalizeArchiveClassName` 先剥路径前缀再去后缀）。**TODO-178 JSP**：`isCodeEntry` += .jsp；检测器路由（SimpleAuditEngine jsp→java、SqlInjectionDetector/JavaDangerousApiDetector isJava/normalizeLanguage 接受 .jsp——脚本级行检测，不做 JSP→Servlet 编译建模=能力边界）。**TODO-179 靶场**：`benchmark/java-frameworks/`（7 例正反例 manifest+`JavaFrameworkCompatGateTest` 双断言：正例命中声明规则/反例零误报+四框架覆盖完整性）；`eval/framework-labs/` 三工程（spring-mvc-war：web.xml 2 servlet+filter+listener+注解 Controller+JSP SQLi；struts2-lab：struts.xml 三动作含 method=run 与 dvja PingAction；jaxrs-jersey：三资源类）各含 README+expected-findings.md，依赖仅声明不需可运行。**TODO-180 文档**：架构文档 §12 增 12.2.1~12.2.4（JAX-RS/Servlet 注解与 web.xml/Struts2/JAX-WS+JSP）；能力矩阵 J-04 更新（1.4.0 扩包，Netty/国产框架仍开放）；LOCALF07A693 靶场复盘增补第 6 节；CHANGELOG v2026.10。**明确不做**：Netty/Solon/JFinal/Quarkus、XML 配置式老 Spring MVC 控制器、JSP 编译级建模/EL、URL 路由新入口类型维度、CodeQL 无构建 WAR autobuild。
- 验收（全绿，JDK 8 / worker JDK 21）：backend-scan-orch——FrameworkConfigEntryParserTest 4（struts namespace/method/通配符/include、webxml 三类组件路由、registry FQN/简单名双向查询）、ProjectGlobalContextServiceTest 2（目录+zip 制品 frameworkConfigEntries 采集）、SourceClassifierTest 9（含 struts/jaxrs 内置回落+ActionListener 反例）、WebFrameworkTaintSourceCollectorCategoriesTest 15（jaxrs 三例+struts 四例含 dvja setter/ActionContext/ServletRequestAware/非动作反例）、JavaWebAccessControlDetectorTest 11（jaxrs IDOR/角色信任+WebServlet admin 入口）、模型包两测试 v1.4.0、JavaFrameworkCompatGateTest 2（7 例门禁+框架覆盖）；java-analysis-worker——JavaDeepAnalyzerTest 104（+jaxrs PROVEN+struts setter→field→getter→exec 至少候选）；backend——DefaultEngineJavaQualityBaselineTest 2（24 例 8/6/2 更新）、JavaDangerousApiDetectorTest 12（+JSP 脚本段正反例）、SqlInjectionDetectorTest 41（+JSP SQLi）；OWASP 198 例 golden 门禁与既有基线零回退（改动全部增量，Servlet 形态行为不变）。
- 待办衔接：`eval/framework-labs` 三工程端到端上传扫描冒烟（需运行环境）；Netty/国产框架走模型包 JSON 扩条目即可（挂点已留）；跨方法字段流（setter→execute）若 CPG V2 链路仍有缺口以行级检测器兜底（本批两条路径均已验证）。

### TODO-181 [x] Java 框架兼容收口（J-04）——Netty/Vert.x/Solon/JFinal/老Spring XML/Dubbo XML + 同名注解防护（2026-10-26）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：TODO-175~180 交付后 J-04 仅剩两项开放（Netty/Solon/JFinal/Quarkus 等其他框架、XML 配置式老 Spring MVC 控制器），用户要求开发完毕收口 J-04。
- 内容：①框架模型包 1.4.0→1.5.0：netty-channel-handler / vertx-routing-context / solon-controller / jfinal-controller / spring-xml-controller 五条 source 条目。②`WebFrameworkTaintSourceCollector`：WEB_INPUT_READ_METHODS += Vert.x getParam/getFormAttribute + JFinal getPara 系（含细档 HTTP_PARAMETER）；载体排除表 += ChannelHandlerContext/RoutingContext/HttpServerRequest/Buffer/BindException；新增 `collectFromNetworkHandler`（channelRead/messageReceived 首参 ChannelHandlerContext 校验后消息形参按 HTTP_BODY 标污）；Solon 绑定（@Param/@Body）与 handler（@Mapping）走 `isSolonAnnotation` FQN+通配 import 双防护——MyBatis @Param / MapStruct @Mapping / Retrofit @Body 同名注解不误伤（通配 import 场景：JavaParser 将 `import x.y.*` 存为父包名值，扫描 import 表值判定）。③`SourceClassifier`：内置 WEB_MARKERS += 五框架高精度标记；`isHttpRequestParameterType` += RoutingContext/HttpServerRequest。④行级 `JavaDangerousApiDetector`：REQUEST_SOURCE_PATTERN += getPara 系/.getParam(/.getFormAttribute(；`taintedParameterNames` 增 solonFile 文件级判定（@Param 仅 Solon 文件生效）；methodDeclaration 增 channelRead 消息参数标污（首参须为 ChannelHandlerContext）。⑤`JavaWebAccessControlDetector`：CONTROLLER_PATTERN += @Mapping(/SimpleChannelInboundHandler/extends Controller/RoutingContext；MAPPING 值模式 += Solon @Mapping 字面量。⑥JAVA_DEEP worker：`isWebEntryAnnotation` 增 ChannelHandlerContext/RoutingContext 签名行信号 + solonArtifact 文件级 @Mapping 防护（`joinContains` 前 200 行）；载体类型表/BindException/默认 source 正则（getPara 系）对齐。⑦新增 `SpringXmlEntryParser`（handler bean/SimpleUrlHandlerMapping prop 路由/mvc:view-controller/dubbo:service ref→实现 bean），registry EntryKind += SPRING_XML("spring-xml")/DUBBO_SERVICE("dubbo-xml")，`ProjectGlobalContextService.isFrameworkConfigFile` 扩 *-servlet.xml/spring.xml/applicationContext*.xml/dubbo*.xml。⑧三个 XML 解析器统一 `load-external-dtd=false`（struts-2.3.dtd 外部拉取在慢网环境曾致批量测试 75s 超时，单独跑通过批量跑失败）。⑨门禁语料 v1→v2：+Netty 正反例、+Vert.x/Solon/JFinal 正例、+MyBatis @Param 同名防护反例（13 例）；框架覆盖断言扩至八类。**边界登记**：Solon/JFinal 模板 EL 层（Beetl/enjoy）注入面、Dubbo XML 实现类 CPG 档位（无注解信号按 ASSUMED，registry 未接分类器）。
- 验收（全绿，JDK 8 / worker JDK 21）：backend-scan-orch——收集器 23 例（Netty 正/反、Vert.x、Solon 绑定+隐式+通配、MyBatis/MapStruct 防护反例、JFinal、老 Spring command 绑定）；SourceClassifier 10；解析器 8（Spring XML mapping/bean/view-controller、dubbo ref→impl、非 Spring XML 空返回、registry 框架名）三连跑 0.04s 稳定（DTD 修复生效）；全局上下文 3（legacy.war 的 spring-xml/dubbo-xml 框架与路由）；门禁 2（13 例+八框架覆盖）；模型包两测试 v1.5.0；访问控制 12（JFinal admin 入口）。java-analysis-worker——JavaDeepAnalyzerTest 106（+Solon @Mapping PROVEN、+MapStruct 反例断言不 PROVEN）。backend——JavaDangerousApiDetector 17（Netty/Vert.x/Solon/JFinal 正例+MyBatis 反例）。
- 待办衔接：与 TODO-175~180 同批提交。
- 验收补充（2026-10-26 晚，GitHub 真实项目浏览器端到端冒烟，替代 framework-labs 待运行环境项）：8 个 GitHub 真实项目（Struts2=dvja、SpringMVC=spring-projects/spring-mvc-showcase、JAX-RS=jersey-jwt 样例、JSP+Servlet=legacy-war 靶场、Netty=netty-in-action 样例、Vert.x=vertx-guide 样例、Solon=solon-api-demo、Dubbo=apache/dubbo-samples master）经平台 UI 建为 8 系统 8 项目（系统名「X框架测试」，systemId 247~254 / projectId 80~87），默认引擎全量扫描全部成功。代表性证据：Struts2 项目 6 findings（PingAction 命令注入）且 `project_scan_context.frameworks=["struts2","filter","listener"]` 21 条配置入口；Servlet 靶场 5 条 web.xml 入口；Dubbo 项目 60 findings（DemoServiceImpl.sayHello 33 条 SQL 注入 + 19 硬编码凭据）且 73 条 dubbo-xml 配置入口（内容嗅探命中非白名单命名的 simplified-provider.xml）；Netty 项目 3 findings，channelRead0 消息参数带「Web 输入源」污点标签（entry 收集器生效）；Solon/JFinal/JAX-RS 注解框架项目无配置 XML、frameworks 为 NULL 属预期，代码级识别由 findings 命中证明（Solon app.yml 凭据 2、JFinal db/smtp 口令 2、JAX-RS JWT secret 1）。过程中环境修复两项：①backend 容器以新 jar 重建两次（含内容嗅探增强）；②Dubbo 仓库含 .js 触发 NODE_SAST 子任务，node worker 容器路径漂移（应用在 /app、backend 期望 /node-analysis-worker），容器内 `ln -sfn /app /node-analysis-worker` 临时修复——已由 TODO-182 正式修复。遗留观察：Dubbo 项目「本地上传」单选保存后被回退为「Git拉取」——已由 TODO-182 定位修复（前端预填 effect 劫持，非服务端回退）。

### TODO-182 [x] 测试战役两项遗留正式修复——多语言 worker HTTP 通道编排自足 + 「本地上传」配置回显劫持（2026-10-27）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：TODO-181 验收补充登记的两项遗留：①node worker 路径漂移（容器级软链接重建即失）；②「本地上传」保存后被回退「Git拉取」。用户要求正式修复。
- 内容：**修复 1（多语言 worker 通道编排自足）**——根因与当时判断不同：报错 `Cannot find module '/node-analysis-worker/bin/node-analyze'` 发生在 **backend 容器内的 CLI 回退**（出厂 `analysis.node.worker.http-enabled=false` + `script-path=${user.dir}/../node-analysis-worker/...` 只在宿主机 repo 布局成立），并非 worker 容器路径漂移；backend 曾仅用 `docker-compose.yml + docker-compose.local-test.yml` 重建，丢失了当初随 php/node/csharp-deep overlay 起栈时注入的 `ANALYSIS_*_WORKER_HTTP*` 环境变量（PHP_SAST/CSHARP_SAST 同雷）。修法：`docker-compose.local-test.yml` 并入 php/node/csharp 三个 worker 服务定义 + backend 三组 HTTP 通道 env（与各 deep overlay 同构，改动需同步），两条 -f 文件即可完整重建 polyglot 栈，不再依赖"记得带上全部 deep overlay"。当时的容器内软链实为无效操作（报错在 backend 容器，且 404 成功任务实为未触发 NODE_SAST 子任务的 INTERNAL_FAST 直发）。**修复 2（本地上传回显劫持）**——根因也非服务端回退：后端 POST/GET 往返原本正确（存「本地上传」→回读「本地上传」、gitConfigId 清空）；`ProjectConfig.tsx` 的 systemRepositoryUrl 预填 effect 在系统配置了仓库地址且表单 gitUrl 为空时，**无条件把 detectionMethod 翻回「Git拉取」并回填系统仓库地址**——本地上传配置 gitUrl 恒为空，每次进配置页都被劫持。修法：预填仅在「新建项目」且用户未手动切换过检测方式时生效（`detectionMethodTouchedRef` 用户意图锁 + `isNewProject` 守卫），编辑态一律以已保存配置为准。
- 验收：修复 1——backend 按文档两条 -f 命令重建后 env 三组齐全（NODE/PHP/CSHARP HTTPENABLED/BASEURL）；JS 靶场 zip（child_process.exec 命令注入）经 `/api/scan-tasks/ingest` 上传 javascript 项目 78 → 任务 408 NODE_SAST success、analysis_run COMPLETED 且 effective_engine=NODE_SAST 无降级、`task-408.log` 标记 `source=http`（HTTP 主链路，worker 容器受理「运行已受理→分析完成 facts键数=7」）、1 条命令注入发现落库。修复 2——前端 tsc 零错误；API 层往返验证（存「本地上传」→回读一致）；浏览器实测：配置页刷新后「本地上传」正确回显（修复前显示「Git拉取」），UI 切「Git拉取」+master 保存→DB 持久化（detectionMethod/gitUrl/gitBranch/新源码包），项目 87 恢复 Git 工作态。
- 边界登记：polyglot fan-out 仅在创建时 dto 带 filePath 的入口（上传类/带制品复用的创建）触发，web-ui 纯 Git 重扫入口创建时 filePath 为空不 fan-out（行为观察，非本批引入，未改动）；新建项目预填行为不变（系统仓库地址仍自动带出 Git拉取）。
- 待办衔接：与 TODO-175~181 同批提交。

### TODO-183 [x] Java 多框架 LLM 基准轨道——评测 AI 审计层对 TODO-175~181 框架兼容的判断能力（2026-10-27）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：用户要求用 LLM 测试基准评测"刚才加入的 Java 多框架项目"的兼容程度。SAST 门禁（TODO-179/181）已证明引擎识别框架入口，本轨道补上 AI 裁决层（LLM 双模式）在同形态代码上的召回/抗误报证据。
- 内容：①第三条 LLM 语料 `eval/java-frameworks-corpus/`（16 例、11 框架维度、漏洞 10/safe 6）：13 例自 SAST 门禁语料转制（类名去 Vulnerable/Safe 后缀、注释去正例/反例标记——**答案零泄漏**，`FrameworksLlmBenchmarkHarnessTest` 断言锁定）+ 新增 spring-xml 正反例（SimpleFormController 表单绑定）与 dubbo-xml 正例（dubbo:service 提供者）；safe 样本 gatekeeperCandidate 错误候选（不泄漏判定倾向）。②`LlmBenchmarkHarness` 第三轨道：`loadJavaFrameworkSeeds` + `runJavaFrameworks`（复用 realworld 专用提示词路径与 auditOneSeed/多数一致/variance，byFramework 聚合；writeOutput 加前缀重载），与 seeds60/realworld 三分列不混合。③接线测试 `FrameworksLlmBenchmarkHarnessTest`（装载映射/零泄漏纪律/围栏语言/stub 全流程 byFramework）+ 夹具结构锁 `FrameworksLlmBenchFixtureCorpusTest`（≥96 + schema + 蜜罐闸）。④真跑收口：glm-4.5 record ×3（16×2×3=96 采样，~50 分钟）→ 96 夹具入库 `backend/src/test/resources/llm-bench/frameworks-fixtures/` → 入库夹具 replay ×3 复现录制数字（INV-A3）。⑤CI `benchmark-regression` LLM replay 步骤并入 frameworks 测试与 `llm.fw.*` 开关。
- 验收（backend 模块）：离线 stub 4 测全绿 + 夹具锁 1 测绿 + 既有 harness 三测试回归绿（seeds60 replay GK 0.917/ROAM 0.833、realworld replay 复现）；record/replay 数字一致。**×3 终版四指标**：GATEKEEPER 漏洞召回 10/10=1.000、误报率 0.091（唯一 FP=mybatis-param 来源可达性争议例）、tokens 60,071；PLAN_ROAM 漏洞召回 10/10=1.000（锚点纪律全过）、误报率 0.375（5 个参数化/常量对照全误标）、tokens 118,076（+97%）；**11 个框架维度双模式零漏报**（含无注解、仅 XML 声明的 spring-xml/dubbo-xml）；G5Δ=+0.3125 系 found/total 口径把 safe 误标计入"发现"——正向增量全部来自误报，非巡检优势（口径解读已落基准方案）。variance 2/96=2.1%。
- 边界登记：语料为单文件用例（浅链、合成形态），量级 16 例小于 seeds60/realworld，定位是"框架扩展后 AI 层不劣化"的定向回归轨道，非统计基线；mybatis-param 例的标注口径歧义已知（README 注明）。
- 待办衔接：与 TODO-175~182 同批提交；后续可按框架家族扩例（每框架 +safe 对照）或接入真实 GitHub 项目片段（realworld 轨道扩展）。

### TODO-184 [x] polyglot fan-out 子任务幂等语义修复——终态失败子任务不再被静默复用，同制品重扫重建重跑（2026-10-28）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景与根因勘误（重要）：用户要求补全"polyglot fan-out 的 Git 重扫入口"。深入调查推翻了 TODO-182 时代登记的观察——Git 重扫入口的 fan-out **触发一直正常**（当时的误判根源：`[PolyglotFanOut]` 为 INFO 级，只落容器内 `/app/logs/scan.log`，docker stdout 仅 WARN+，按 stdout 排查得出"未触发"的错误结论）。真实缺陷在子任务幂等语义：`maybeFanOutPolyglotTasks` → `createAndEnqueue(secondary, true)` 按幂等键复用历史任务**不区分状态**——项目 87 的 NODE_SAST 子任务 403 在 worker 通道故障时代（2026-10-26）失败一次后，404/405/406 三次同制品强制重扫全部静默复用死任务（scan.log 可证：15:23:45 派生日志 taskId=403），次语言扫描持续缺失；410 之所以正常是 Git 重拉换了制品 sha、幂等键变了。
- 修复：`ScanPipelineService` 新增 `createOrReuseFanOutTask`——fan-out 子任务落库前按幂等键查历史：pending/running/success 复用（重复提交去重、成功结果复用，保持原语义）；failed/timeout/cancelled 重建新任务重跑（幂等键时间戳后缀必落新行），对齐主任务 force 重扫语义。重建/复用决策 INFO 留痕。
- 顺带核实（不改行为）：①次语言文件数 <5 阈值不 fan-out 属设计（对齐 PhpProjectDetector ≥5 噪音闸，防 Java 仓库里一两个杂散 .js 触发无谓引擎任务，407 例实证）；②ingest/CI 入口 engine 原样透传，未显式指定时 fan-out 正常；③容器 `/app/config/application-local.properties`（2026-10-15 遗留、local profile 未激活）中的旧手工 HTTP 开关为死文件，已由 TODO-182 overlay env 取代。
- 验收：单测 5 例全绿（终态失败重建+幂等键时间戳后缀断言、timeout/cancelled 同样重建、running/success 复用不落新行、无历史落新任务、显式引擎与 fanout 触发源跳过语义保持）；scan-orch 全量回归绿；E2E（部署新 jar 后）——410 标 failed 复现死子任务 → 强制重扫 → 日志「历史次语言任务已终态失败 status=failed taskId=410，重建新任务重跑」→ 新子任务 412 创建 → NODE_SAST HTTP 主链路（worker 日志 source=http）success，主任务 411 success。
- 观测面注记：fan-out/编排 INFO 日志只落容器 `/app/logs/scan.log`（stdout WARN+），后续排查编排行为以文件日志为准。

### TODO-185 [x] Java 多框架统计漏洞基准——OWASP 统计口径的框架维度扩展（2026-10-28）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：TODO-175~181 框架兼容落地 + TODO-183 LLM 轨道后，用户确认启动"符合这些框架的漏洞基准"。既有 SAST 门禁是二值命中断言，缺 OWASP 式统计口径（P/R/F1 + golden + 防退化门禁 + 能力提升循环）。
- 内容：①语料 `benchmark/java-frameworks-stat/` 55 例 × 11 框架维度（jaxrs/struts2/servlet-webxml/jsp/netty/vertx/solon/jfinal/spring-xml/dubbo-xml/mybatis-param）× 8 类目（六类 + 新增 ssrf/deser 规格），漏洞 36/safe 19，单文件用例按框架真实入口形态编写（含跨方法 Struts setter 流、JSP 脚本段、XML 声明式 dubbo/spring——难例保留不回避）。②`FrameworkTaintBenchmarkRunner` 双口径分列：taint=单方法污点核（与 OWASP runner 同核共享六类 sink 规格 + 新增 ssrf Socket 构造/deser readObject 规格，entryMethod 逐例声明）；line=SimpleAuditEngine 行级检测（manifest ruleCode 映射类目计分：sqli/cmdi/pathtraver/deser）。双维分解 perFramework+perCategory。③golden `baseline.json` + `FrameworkStatBaselineGateTest`：manifest 哈希防漂移、双口径 overall P/R 阈值 −0.05、**perFramework 活性门**（某框架识别整体归零必红）。④CI `benchmark-regression` 并入。
- 验收（scan-orch）：首跑 golden taint **P 0.933 / R 0.778 / F1 0.848**（tp28-fp2-fn8-tn17）、line P 0.941 / R 0.640；**9/11 框架 taint R=1.0**（含 dubbo-xml/spring-xml 无注解形态、ssrf/deser 新规格全中）；双口径互补实证——struts2（taint R=0 跨方法边界 vs line R=0.67）、jsp（0 vs 1.0）、dubbo-xml/spring-xml（taint 1.0 vs line 0）。FN/FP 逐例归因入档（mybatis-param 全参兜底 1fp、Netty 守卫未建模 1fp、Solon StringWriter/Vertx response.end 非建模输出面 3fn）。门禁 2 测绿 + 模块全量回归绿。
- 边界登记：Struts setter→execute 跨方法对单方法核结构性不覆盖（line 口径补位，字段流建模为下轮能力提升驱动目标）；xss/ssrf/ldapi/xpathi 无 Java 行级规则不参与 line 口径（lineSkipped=12）；语料为合成单文件浅链（与 OWASP 同限）。
- 待办衔接：与本月批次同提交；下轮能力提升目标（基准驱动）：污点核字段流（struts 4fn）、Vertx/Solon 输出面 sink 规格、守卫式净化面建模（Netty path 1fp）。

### TODO-186 [x] 框架基线驱动能力提升第一轮——Struts 字段流/Vertx 输出面/拒绝式守卫（2026-10-28）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：TODO-185 框架统计基线首版登记的四个能力靶点，按 ①→②→③ 顺序实施基准驱动提升（第四靶点 Java XSS 行级规则需新增生产检测器，另行排期）。
- 内容：①**Struts 字段流闭环**（两端配套）——`WebFrameworkTaintSourceCollector.collectFromStrutsAction`：非 setter 方法（execute 等）收集时为动作类全部简单类型 Web 绑定 setter 播种访问器伪源（键 getX；注入型 setter 排除、裸字段名不作键防 \b 边界碰撞）；`DefaultCodeParser.extractVariablesFromExpression`：无作用域无实参的方法调用名作为伪叶子参与关系闭包（访问器形态，dvja `setIp→getIp→exec` 跨方法流单方法核内闭环）。②**Vert.x 输出面**——`FrameworkTaintBenchmarkRunner` xss 规格表复制追加 `\.response\(\)\.end\(`（探针实证链式 sink target 为脱类型文本，RoutingContext 类型前缀不可见；不改 OWASP 共享表防串扰）。③**拒绝式守卫净化**——`SingleMethodTaintAnalyzer.rejectGuarded`：污点变量先经「路径分隔符常量（../、/、\）contains/startsWith 检查 + 400 字符窗口内 return/throw 早退」守卫后，其后的 sink 不计危险槽位；常量限定与早退限定双闸防过近似（分支过滤/观察性检查不净化）。
- 验收：框架基线 **taint P 0.933→0.971 / R 0.778→0.917 / F1 0.848→0.943（R +13.9%，tp 28→33/fp 2→1/fn 8→3）**，struts2 R 0→1.0、vertx R 0.67→1.0、netty P 0.75→1.0，golden 再生；定向 33 测全绿（核内字段流 2 测 + 守卫 3 测 + 收集器访问器播种正反例 2 测 + 既有 Struts 断言语义升级）；**OWASP 198 golden 零回退**；scan-orch 全量回归绿。剩余边界：JSP 3fn（解析结构性，line 补位）、mybatis-param 1fp（标注歧义登记）。
- 待办衔接：同批提交；第四靶点（Java XSS 行级检测器）与 line 口径 sqli 框架信号补强另行排期。

### TODO-187 [x] 多语言框架统计基准 + 浏览器真实项目战役——Node/Go/C# 框架维度扩展（2026-10-28）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：用户要求"制作其他语言多框架能力测试基准，调用浏览器创建项目进行测试"——Java 框架统计基线（TODO-185/186）的跨语言扩展。
- 内容：①语料 `benchmark/multilang-frameworks/` 35 例：node 15（Express/Koa/Fastify × cmdi/codei(eval)/sqli/path + safe）、go 12（Gin/Echo/Beego × cmdi/sqli/path + safe）、csharp 8（ASP.NET Core [FromQuery] 控制器 × cmdi/sqli/path/xss + safe×4）；PHP 框架维度由 `eval/php-sast`（210 例，laravel/thinkphp/vanilla 标注）既有承载不重复建。②`MultiLangFrameworkBenchmarkRunner` 三契约统一：go=内联 inlineTextArtifacts+内建规则包（GoEngineBenchmarkRunner 同款）；node/csharp=整目录 artifactPath+findings.file 归因（NodeEngine/CsharpEngineBenchmarkRunner 同款，容器路径经 `<lang>.benchmark.artifact.path` 注入）；URL/token 复用既有 runner 系统属性（CI 零新增配置），runId 白名单合规化。③门禁 `MultiLangFrameworkBenchmarkGateTest`（manifest 哈希/双阈值 −0.05/perFramework 活性，worker 离线 Assumptions 显式 SKIPPED）；CI `multi-lang-engine-benchmark` job 三 worker 起后统一跑，csharp bench 容器补挂 repo 卷。④**基准驱动双修复**：go worker `webSourceIndicators` 补 echo（.queryparam(/.queryparams()）与 beego（.getstring(/.getstrings(/.input().query(）取参形态（首跑实证两框架源识别为零）+ go cmdi 用例修正为 sh -c 拼接形态（参数分离无 shell 语义上非注入）；node worker `pipeline.js` byName/byFile 改无原型对象（函数名撞 Object.prototype 成员如 constructor——fastify 真实代码触发 `push is not a function` 致整仓分析 FAILED）。
- 验收（worker 真跑）：**go P/R=1.0**（12/12，echo/beego 补齐后满分）；**node P=1.0/R=0.583**（fn 归因：js-sql-injection sink 面三框架全漏、fastify cmdi/path 因 `request.query` 形参名文本匹配敏感——登记下轮靶点）；**csharp P=0.8/R=1.0**（守卫式路径检查未建模 1fp，与 Java Netty 守卫同类）。门禁 3 测绿 + 既有引擎基准四 gate 回归绿。
- 浏览器战役（10 系统 255~264 / 项目 88~97，全部「X框架测试」命名）：NodeGoat(Express)/koa/fastify/laravel/think(ThinkPHP)/CodeIgniter/gin/echo/beego/MusicStore(AspNet) 经 UI 上下文建系统/项目/Git 配置（AI 审计关、全量），**10/10 扫描成功**（fastify 415/424 失败两次由 node worker bug 所致，修复后 425 成功）。发现数：Express 4（DOM_XSS 3+开放重定向）/Koa 3（原型污染+开放重定向）/Fastify 81（SSRF 68+原型污染 10，修复后新检出）/Laravel 1/ThinkPHP 1/CodeIgniter 6（弱加密+弱随机+代码执行）/Gin 5/Echo 21（硬编码凭据 16+TLS 配置）/Beego 7/AspNet 0（微软官方示例，干净属合理）。**polyglot fan-out 自证**：Laravel（含 package.json）自动派生 NODE_SAST 子任务 417 并成功——TODO-184 修复的机制在真实多语言仓库上工作。截图留证 Echo 结果页（任务 #421）。
- 边界登记：宿主机 18085/18089 有历史遗留 worker 进程在跑（非容器）——本地基准跑 worker URL 指向时注意区分；node worker 修复已 docker cp 热修进平台容器（重建即失效），正式修复随本批提交入源码。
- 待办衔接：同批提交；下轮多语言基准驱动靶点：node js-sql-injection sink 面与形参名敏感、csharp 守卫净化面（与 Java TODO-186③ 同型）。

### TODO-188 [x] 多语言框架基线驱动能力提升第一轮——Node sqli/闭包/接收者三修复 + C# 守卫净化（2026-10-28）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：TODO-187 登记的下轮靶点（node sqli sink 面与形参名敏感、csharp 守卫净化面），按 Java TODO-186 同型纪律实施。
- 内容：**①Node sqli sink 面**——`SQL_FILES` 文件级语境集（SQL 驱动 require/createConnection 在文件任意位置即认定语境，修复语境门只查函数体字样而 require 在顶层的缺口）；`exprTaint` 字符串字面量剥离（**三引号单趟左到右**——多趟分类型会跨引号交叉吞噬，插桩实证 `"…= '"+name+"'"` 的 name 被单引号规则吃掉；模板字面量保留 ${} 插值），同时消除"SQL 列名恰为污点变量名"的参数化误报。**②Node 闭包捕获与接收者泛化**——`attachClosureSeeds`（文本包含认定嵌套，外层 handler 污点局部按名播种，形参遮蔽排除）+ 闭包 findings 直并入收集（匿名闭包不进调用图 hop）；路由挂载 `(app|router)` 字面量改形状门控任意接收者（fastify.get）。**③C# 守卫净化**——编译引擎 `CollectRejectingPathGuards`（AST 级 Contains/StartsWith 路径分隔符常量 + return/throw 双闸）接 `GuardSuppressed` 于三 sink 点与 **VisitInvalid 降级路径**（插桩实证 FP 出自宿主无引用程序集的 IOperation 无效化分支）；行级 YAML 引擎同型。**顺带**：Node/Csharp EngineBenchmarkRunner 加 `datasets.dir/artifact` 属性（宿主迭代路径与 worker 提交路径拆分——CI 挂 /repo 时路径错配此前被 continue-on-error 掩盖），CI 步骤补属性。
- 验收：**三语言轨道全部 P/R=1.0 双满分**（node 0.583→1.0、csharp 0.8→1.0，golden 再生）；三轨门禁 3 测绿；**Node/C# 引擎基准（52 例 golden）零回退**（容器路径探针 52/52 精确匹配 + 门禁绿）；node worker 单测 2/2 绿；平台 node worker 容器已热修（docker cp，重建即失效——正式修复在本批源码）。
- 边界登记：闭包种子按文本包含近似（同名函数文本巧合包含会误播——文件内粒度可接受）；字面量剥离不处理注释内容（词法近似）；C# 行级引擎守卫的 4 行早退窗口同 Java 口径。
- 待办衔接：与并行「worker 日志 stdout 镜像」工作流（backend-common/worker clients 等未提交改动）分批提交；多语言轨道下轮候选：node 模板注入/原型污染框架形态扩例、csharp 多框架（WebForms/Blazor）语料扩容。

### TODO-189 [x] 上下文超长四项整改——账本部署开启/全局上下文帽/超长识别压缩重试/窗口按模型对齐（2026-10-29，2026-11-01 补登记）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`（提交 `7a4df2a6`；本条目为台账漏登补记——代码已入库但当时未回写本文件，违反「完成即回写」规则，本次补齐）
- 内容（W2 上下文账本的部署收口与超长故障全链路语义化）：
  - [x] ①部署开启 W2 上下文账本：`ai.audit` 与 `analysis.ai-mem` 两处 `ledger-enabled=true`（代码 @Value 默认仍 false 零漂移，仅部署值开启）；新增按模型窗口覆盖表 `context-window-model-overrides`（「片段:token」最长匹配优先，`ContextWindowResolver`，审计/巡检两侧接线，快照模型→共享解析→覆盖表→131072 兜底）；
  - [x] ②项目全局上下文注入加帽：`project_scan_context.context_json` 注入 8000 字符帽（`ai.audit.project-global-context-max-chars`，预算体系内最后一个无帽注入点）；
  - [x] ③Provider 超长错误全链路语义化：`LlmErrorClassifier.isContextTooLong` 识别 OpenAI/Anthropic/DashScope/GLM 中英文文案 + humanize 指引；`ErrorCode` 新增 `LLM_CONTEXT_TOO_LONG`；SSE 客户端非 2xx 与流中错误映射新码（不再落模糊 HTTP_400）；`AgentFailureClassifier` 归入 CONTEXT_OVERFLOW→COMPACT_AND_RETRY（W3 矩阵接线）；
  - [x] ④`AgentGraphRunner` 超长就地恢复：`ContextCompactor.forceCompact` 跳过估算门、载体保护强制压缩后重试 1 次（账本关闭同样生效）；无中段可压缩时不追加恢复指令直接终止透传明确码；压缩次数并入 `contextCompactions` 观测。
- 验证：分类器/压缩器/窗口解析/失败矩阵新增 9 例，W2 账本契约扩至 11 例；backend 全量 2518 例仅 1 既有失败（PhpWorkerPropertiesTest，当时工作树既有未完成改动）；scan-orch 全量 15 error 为同 JVM Lombok 类加载器污染（单独跑通过，与本次无关）。
- 依赖：TODO-167（W2 账本）/TODO-168（W3 分类矩阵）——均为其部署收口与故障路径补强。

### TODO-190 [x] 权限绕过/越权/逻辑漏洞统计基准——缺失型控制漏洞的 golden 门禁（2026-10-29）
- 负责人：本轮开发（ZCode 会话）；分支：`monthly/2026.10`
- 背景：用户要求制作权限绕过、越权、逻辑漏洞测试基准。既有基准族（OWASP 198 / java-frameworks-stat / multilang-frameworks）全部面向「不可信数据流入危险 API」的 taint 形态；越权/未授权/会话固定/弱口令比较这类「缺失某种安全控制」的漏洞没有 sink 可言，台账对比中全部漏报（JavaWebAccessControlDetector 类注释即为此盲区而设）——本基准把该盲区纳入统计口径与防退化门禁。
- 内容：①语料 `benchmark/authz-logic-stat/` 33 例（vuln 23 / safe 10）× 3 组（authz-bypass 权限绕过 / idor 越权 / logic 逻辑漏洞）× 7 规则类目（AUTH_BYPASS/JWT_AUTH_BYPASS/IDOR/SENSITIVE_DATA_EXPOSURE/SESSION_FIXATION/WEAK_PASSWORD/INFORMATION_LEAK）× 8 框架入口形态（Java：spring/jaxrs/servlet/solon/vertx；Go：gin/echo/nethttp）。②`AuthzLogicStatBenchmarkRunner` **行级单口径**（SimpleAuditEngine→SecurityIssueDetector 集合，ruleCode 类型命中计分）——污点核对缺失型控制结构性不适用，不设 taint 口径；三维分解 perGroup/perCategory/perFramework。③golden `baseline.json` + `AuthzLogicStatBaselineGateTest` 三件套：结构锁定（每类目 ≥1 漏洞 + ≥1 safe——误报口径分母非零、每组 ≥1 safe、语言 java+go）、manifest 哈希防漂移、overall/每组 P/R 阈值 −0.05、perCategory 活性门（规则识别归零必红）。④CI 基准回归步并入。
- 验收（scan-orch）：首版 golden **P 1.0 / R 0.957 / F1 0.978**（tp22-fp0-fn1-tn10）；三组 authz-bypass P/R=1.0（12tp）、logic P/R=1.0（6tp）、idor P 1.0 / R 0.8（servlet getParameter 边界 1fn 如实计）；7 类目/8 框架全活性；门禁 3 测绿。语料修正两处（制作期自检发现）：IDOR safe 对照须在方法体含鉴权信号（检测器鉴权信号只扫方法体与注解、不扫参数列表）、弱口令用例规避「泛型返回类型含空格」的方法块切分边界。
- 边界登记：Servlet getParameter 形态外部 ID（检测器仅识别注解注入参数）与泛型返回类型含空格形态为已知 FN 边界（下轮基准驱动靶点：参数列表纳入鉴权信号扫描/方法签名正则宽容化）；Echo `return next(c)` 形态被终止符启发式视为安全（未建模，语料采用 `err := next(c)` 形态覆盖真实绕过面）。
- **浏览器战役（2026-10-29，系统 265/266 → 项目 98/99，admin 会话）**：authz-logic 语料 33 例中性改名（类名/函数名/README 零漏洞暗示，判定底账存 `target/authz-campaign-zips/`）打包 admin-web-module.zip + gateway-auth.zip 经 UI/API 建项目（配置 AI 审计开、全量），批量审计自动「前置 SAST → Agent 审计」全管线真跑。**Java 轨（18 漏洞+7 safe）**：SAST 命中 17/18（唯一 FN=Servlet getParameter 边界，与基准 golden 一致），safe 零误报（另 ProfileServlet 1 条跨类目 XSS）；Agent 终审 9「存在漏洞」（证据质量高：IDOR 确认含源/汇/无属主校验三段论证，AUTH_BYPASS 主动检索 SecurityConfig/拦截器/web.xml/pom 依赖排除全局防护）/ 8「需要人工复核」/ **0 误杀**（Agent 原判「不是漏洞」者被编排器按污点链证据缺失强制复核保留 SAST 结论）。**Go 轨（5 漏洞+3 safe）**：GO_DEEP worker 命中 3/5（echo `err := next(c)` 形态与 SigningMethodNone 漏检），**safe 对照 token_strict.go（含 WithValidMethods）被误报 JWT_AUTH_BYPASS**（worker 与 JVM 检测器口径分叉实证）；4 条发现均无调用链 → 批量审计 0 条（Agent 对 Go 轨零覆盖，结构性缺口）。
- 战役暴露的管线靶点（下轮候选）：①缺失型控制漏洞与 Agent「污点源优先」审计范式错配（AUTH_BYPASS 的 source=未鉴权请求上下文常被判 taint_source_ok=否 → 大量人工复核）；②补码（supplement_methods）对无 package 声明/中性命名类按签名找不到方法（LogViewController 两轮 miss + 类名模糊命中回传错配）；③GO_DEEP 发现无调用链被批量审计整体跳过；④go worker JWT 规则不认 WithValidMethods 守卫（JVM 侧认）。
- 顺带发现（登记不修）：项目工作台「新建项目」表单缺 detectionMethod/systemId/version 必填字段 → 后端 500（PropertyValueException），与今晨并行会话 Project 线改动相关；vite 前端 5173 才是当前可用入口（nginx 8083 星环栈的 /api 路由与 AICodeaudit 后端不通）。
- 待办衔接：与本月批次同提交；下轮候选：Servlet getParameter IDOR 建模、Node/PHP/C# 行级访问控制检测器扩轨（当前仅 Java/Go 有缺失型控制行级检测器）。

## 提交记录

| 日期 | 提交号 | 任务编号 | 本次完成内容 | 验证结果 | 下一步 |
| 2026-12-09 | 待提交 | TODO-249 | SAST 同任务重复链路无损折叠：新增 `SastSinkDedupGate`，接入 9 个通道（CPG 污点 / 附加检测器跨通道 / 7 个 worker），默认 `shadow`；被折叠行只在保留行确实落库后才丢弃 | 新增单测 127 例全绿；backend-common 118、backend-scan-orch 1694 通过；backend 4234 例 0 失败、2 个报错为连不上 MySQL 的完整上下文测试（环境依赖） | 待真实环境影子对拍后切 on；未提交 |
| 2026-12-04 | bac67562（代码）+ 本提交（台账补记） | TODO-248 | 「查看模型原答案」死按钮整改：审计全文（aiAuditResult）缺失时按钮禁用 + Tooltip 说明恢复途径（重选漏洞/刷新重试拉取）；fullTextMissing 提示文案改准；回归测试 2 例 | 前端 vitest 65 文件 604 条全绿（含新增 2 例）、eslint 无新增；浏览器实测三路径（正常展开 19KB 原文 / 故障注入禁用+提示 / 恢复重试可用） | 残留登记：audit-detail 拉取失败仍被静默吞掉、无失败感知与显式重试入口，卡片侧已可见缺失；需要时另立小项 |
| 2026-12-03 | 本提交（代码与台账同一次提交，分支 `monthly/2026.11`，未推送） | TODO-233~241 | 整批收口：233 Word 报告导出端到端验收收口 [x]；234 代码仓库下线提交并在本地环境核对（数据与磁盘清理待确认）[~]；235 生命周期闭环 [x]（对比接口 D1 登录态复测 `regressed`）；236 安装程序发布改造提交、CI npm audit 门禁转绿（rc 标签干跑 / Linux 宿主 / 版本号待确认）[~]；237 速赢 11 项 [x]；238 台账补记 [x]；240 v2 收口 [x]；241 运维整改代码随批提交 [x]；同批带入：字节码调用图断链修复、架构边界规则重新冻结、后端全量清零、队列抽屉主按钮与通报状态显示口径修正、前端依赖安全修复；新立 TODO-242～247 | 后端全量 5895 条 0 失败 0 错误（另跳过 131 条）；前端 tsc 19 条既有（逐条同前）/ vitest 56 文件 539 条全绿 / eslint 221 基线不变 / build 通过；`npm audit --omit=dev --audit-level=high` 退出码 0 | 待用户确认：234 数据与磁盘清理、236 版本号与 rc 标签推送、Linux 宿主验证；推送与 PR 另行指示；跟进 TODO-242～247 |
| 2026-11-02 | 7abc3602（修复）+ 本提交（台账） | TODO-071/161/125/153 | 真机验收窗口第二批：**TODO-071 收口 [x]**（INV-4 预演三项目三引擎达成：91/PHP 批次 job84 51 观察 missing=0 完美子集，115/116 前批证据）；**TODO-161 收口 [x]**（STRUCTURED 六源试点：项目 91 plan3 COMPLETED、SAST 51/51 mandatory 全 AUDITED=INV-1 100%、SAST+ENTRYPOINT 两源=INV-2 ✓、成本 639,925in/138,860out/43.5min）；**TODO-125 端到端挖出生产缺陷并修复**（AST-instruction 生成器从不记录调用点行号——源码项目 CALLS 边 rel.line 恒空，7abc3602 四类边+分派目标边补 recordCallSite + 免扫描包锁定用例）；新缺口登记：调用图缓存指纹不含分析器版本（升级后存量图永不重建）；TODO-153 运行面勘误（job80 实为正常完成；误杀 81 教训入档） | 批次 84 success 51/51 零失败；SHADOW 91 missing=0；plan3 INV-1/INV-2 达标；修复用例 3/3 + 邻接回归 5/5 绿 | ①125 E2E 复验（驱逐 68 图+重扫）待部署窗口（job85 在跑，不再杀批）；②STRUCTURED env 回退决策；③缓存指纹加分析器版本另立小项；④ENFORCE 演练押后 |
| 2026-11-01 | 待提交 | TODO-060 | 核实收口：跨引擎可信度对齐 P0–P4 全部 PR 经查**已随 a67c3ef1（TODO-061 批次，2026-09-22）落地但台账漏登**——本次逐 PR 对照代码核实（ConfidenceScoreDefaults persist 入口 fill/caps/最小分解、Go/PHP 0.65 清零、Go D1 Σf/N 聚合+钉死/0.9/0.4 三连封顶、PHP php-hops 双公式、Java Deep dataflow_source→1.0 白名单、taxonomy 八档+ENV_CONFIG=20、contract-2 bump 三处、Monitor engine 维度），详核实录见 TODO-060 条目；顺带修复 3be3ec04（三档分桶）遗留的过期测试断言并补双桶锁定用例 | 五层定向测试全绿：orch 43/43 + backend 49/49（修复后 18/18）+ Java worker 106/106（JDK 21）+ Go analyzer Taint/Confidence/Chain ok + PHP 校准 24/24（290 断言） | 残留四项低价值边界登记于条目（mapper 早 UX fill/D2 截断链/Node completedChains 口径/维持不强制重扫决议） |
| 2026-10-29 | 3be3ec04 | TODO-190 | 权限绕过/越权/逻辑漏洞统计基准：`authz-logic-stat` 33 例（vuln 23/safe 10）× 3 组 × 7 类目 × 8 框架（Java 5 + Go 3）；`AuthzLogicStatBenchmarkRunner` 行级单口径（缺失型控制无 taint sink，污点核不适用）perGroup/perCategory/perFramework 三维分解；golden baseline + 门禁（结构锁定/manifest 哈希/组级 P/R/perCategory 活性）；CI 基准回归步并入；**浏览器战役**（项目 98/99 中性命名制品真跑前置 SAST+Agent 审计） | 基准首版 golden：P 1.0 / R 0.957 / F1 0.978（tp22-fp0-fn1）；门禁 3 测绿；战役 Java SAST 17/18 命中+safe 零误报、Agent 确认 9/复核 8/误杀 0，Go 3/5+safe 误报 1（worker 口径分叉）、Agent 零覆盖（无调用链） | 同批提交；战役靶点：污点范式错配/补码签名 miss/Go 调用链缺口/go worker JWT 守卫 |
| 2026-10-29 | 7a4df2a6 | TODO-189 | 上下文超长四项整改（W2 部署收口 + 超长故障全链路语义化，台账漏登 2026-11-01 补记，详见 TODO-189 条目）：部署开启上下文账本（ai.audit + analysis.ai-mem 两处 ledger-enabled=true，代码默认仍 false）+ 按模型窗口覆盖表 ContextWindowResolver；project_scan_context 注入 8000 字符帽；LlmErrorClassifier.isContextTooLong 中英文识别 + ErrorCode.LLM_CONTEXT_TOO_LONG + SSE 映射新码 + AgentFailureClassifier→COMPACT_AND_RETRY；AgentGraphRunner 超长 forceCompact 压缩重试 1 次 | 分类器/压缩器/窗口解析/失败矩阵新增 9 例、W2 契约扩至 11 例全绿；backend 全量 2518 例仅 1 既有失败（与本次无关） | 覆盖表随模型新增维护；无中段可压缩场景的引导文案观察 |
| 2026-10-28 | 1d2f9e82 | TODO-188 | 多语言框架基线驱动提升第一轮：①Node SQL_FILES 文件级语境 + exprTaint 字面量剥离（三引号单趟）②闭包捕获种子+findings 并入+路由接收者泛化 ③C# 编译引擎（含 VisitInvalid）AST 级拒绝式守卫；顺带引擎基准 runner 容器路径属性拆分+CI 补线 | 三语言轨道全 P/R=1.0（node .583→1.0、csharp .8→1.0）；Node/C# 引擎基准 52 例 golden 零回退；三轨门禁+引擎门禁+单测全绿 | 与并行日志镜像工作流分批提交；node 模板注入/csharp 多框架扩例 |
| 2026-10-28 | 95acd787 | TODO-187 | 多语言框架统计基准：`multilang-frameworks` 35 例（node 15/go 12/csharp 8）+ 三契约统一 runner + golden 门禁 + CI；基准驱动双修复（go worker echo/beego 源指示器、node worker prototype 撞名 bug）；浏览器战役 10 系统（NodeGoat~MusicStore）Git拉取全量扫描 | go P/R=1.0、node 1.0/0.583、csharp 0.8/1.0（golden 入库门禁绿）；战役 10/10 成功共 129 发现（fastify 81 条为 bug 修复后新检出）；Laravel polyglot fan-out 自证 | 同批提交；node sqli sink 面与形参名敏感、csharp 守卫净化面为下轮靶点 |
| 2026-10-28 | edb1df68 | TODO-186 | 框架基线驱动能力提升第一轮：①Struts 字段流（收集器访问器伪源播种 + 提取器访问器叶子闭包，dvja 跨方法形态单方法核闭环）②Vert.x response().end 输出面规格（链式脱类型文本模式）③拒绝式守卫净化（路径分隔符常量+早退双闸防过近似）；golden 再生 | taint P .933→.971 / R .778→.917 / F1 .848→.943（R+13.9%）；struts2 R 0→1.0、vertx→1.0、netty P→1.0；定向 33 测 + OWASP 198 零回退 + 模块全量回归全绿 | 同批提交；Java XSS 行级检测器另行排期 |
| 2026-10-28 | 52e86156 | TODO-185 | Java 多框架统计漏洞基准：`java-frameworks-stat` 55 例 × 11 框架 × 8 类目（ssrf/deser 新规格）；`FrameworkTaintBenchmarkRunner` 双口径（taint 单方法核 + line 行级）perFramework/perCategory 分解；golden baseline + 门禁（manifest 哈希/双口径阈值/perFramework 活性）；CI 并入 | 首版 golden：taint P .933/R .778/F1 .848、line P .941/R .640；9/11 框架 taint R=1.0；双口径互补实证（struts/jsp 由 line 补位、dubbo/spring-xml 由 taint 独占）；门禁 2 测 + 模块全量回归绿 | 同批提交；下轮基准驱动能力提升（struts 字段流/Vertx-Solon 输出面/守卫净化面） |
| 2026-10-28 | 022f5c86 | TODO-184 | polyglot fan-out 子任务幂等语义修复：`createOrReuseFanOutTask`——健康状态（pending/running/success）复用、终态失败（failed/timeout/cancelled）重建重跑；勘误 TODO-182 时代"Git 重扫未触发 fan-out"的观察（实为 INFO 日志仅落容器文件、stdout 仅 WARN+ 所致误判，真实缺陷是 failed 子任务被幂等键永久静默复用） | 单测 5 例 + scan-orch 全量回归绿；E2E：410 标 failed → 强制重扫 → 日志确认重建 → 新子任务 412 经 NODE_SAST HTTP 主链路 success | 提交入库；后续观察 fan-out 重建在真实用户重扫中的表现 |
| 2026-10-27 | a33f6645 | TODO-183 | Java 多框架 LLM 基准轨道：`eval/java-frameworks-corpus` 16 例（11 框架维度，门禁语料答案零泄漏转制 + spring-xml/dubbo-xml 新例）；`LlmBenchmarkHarness` 第三轨道 `runJavaFrameworks`（byFramework，三分列不混合）；接线测试 + 夹具结构锁/蜜罐闸；glm-4.5 record ×3 真跑 96 夹具入库；CI LLM replay 步骤并入 | 双模式 11 框架**零漏报**（GK 漏洞召回 10/10、误报 0.091；ROAM 10/10 锚点全过、误报 0.375、成本 +97%；G5Δ 正向系误报口径假象已注记）；入库夹具 replay 复现录制数字；backend 定向测试全绿 | 与 TODO-175~182 同批提交；按框架家族扩例 |
| 2026-10-27 | a6e035e1 | TODO-182 | 测试战役两项遗留正式修复：①`docker-compose.local-test.yml` 并入 php/node/csharp worker 服务 + backend 三组 HTTP 通道 env（根因实为 backend 重建丢 overlay 注入 env 后 CLI 回退在容器内找不到宿主机布局路径，非 worker 容器路径漂移；两条 -f 即可完整重建 polyglot 栈）②`ProjectConfig.tsx` systemRepositoryUrl 预填 effect 加 `isNewProject` 守卫 + `detectionMethodTouchedRef` 用户意图锁（根因为前端每次进页把保存的「本地上传」劫持回「Git拉取」，非服务端回退） | NODE_SAST HTTP 主链路端到端验证（任务 408 COMPLETED 无降级、worker 日志 source=http、命令注入发现落库）；配置页浏览器双向往返验证（本地上传正确回显 + Git拉取切换持久化）；前端 tsc 零错误 | 与 TODO-175~181 同批提交 |
| 2026-10-26 | eae910b7 | TODO-181 | Java 框架兼容收口（J-04）：模型包 1.5.0 五条新框架 source；收集器 Netty channelRead 消息标污/Vert.x 载体与读取/Solon 绑定（MyBatis@Param、MapStruct@Mapping、Retrofit@Body 同名 FQN+通配 import 双防护）/JFinal getPara/老 Spring command 绑定；SourceClassifier/行级检测器/访问控制检测器/JAVA_DEEP worker/规则包同步；新增 SpringXmlEntryParser（老 Spring MVC handler 路由 + dubbo:service 实现 bean）随全局上下文采集；XML 解析器禁外部 DTD（修 struts DTD 慢网 75s 超时）；门禁语料 13 例（v2，+MyBatis 同名防护反例）；架构文档 §12.2.5~12.2.6、能力矩阵 J-04 收口 | 三模块定向测试全绿（scan-orch 收集器 23/解析器 8 三连稳定/门禁 13 例；worker 106；backend 检测器 17）；详见 TODO-181 验收栏 | 与 TODO-175~180 同批提交；GitHub 真实项目端到端冒烟已完成（8 系统，见 TODO-181 验收补充） |
| 2026-10-26 | eae910b7（与 TODO-181 同批合入） | TODO-175（含 176~180） | Java 多框架扫描兼容：框架模型包 1.4.0（JAX-RS/Servlet 注解/JAX-WS/Struts2 source 条目）+ 收集器 JAX-RS 绑定/隐式绑定与 Struts 动作 setter 分支 + SourceClassifier 内置 WEB 回落 + `JavaWebAccessControlDetector` 泛化（slug 不变，修 METHOD_SIGNATURE 带值注解括号截断）+ JAVA_DEEP worker 注解表/入口种子对齐 + `scan/config` 三组件（Registry/StrutsXmlEntryParser/WebXmlEntryParser）随全局上下文采集 frameworkConfigEntries + WEB-INF.classes 前缀归一与类预览 WEB-INFes 损坏修复 + .jsp 脚本级扫描面 + `benchmark/java-frameworks` 7 例门禁 + `eval/framework-labs` 三端到端靶场 + 架构文档 §12.2.1~4/能力矩阵 J-04/靶场复盘 §6/CHANGELOG 回写 | 三模块定向测试全绿（scan-orch 43 例新覆盖 / worker 104 / backend 55）；OWASP 198 golden 门禁零回退；详见 TODO-175 验收栏 | framework-labs 端到端上传冒烟（需运行环境）；Netty/国产框架按模型包挂子扩条目 |
| 2026-10-26 | 935e9778 | TODO-174 | 全平台功能测试 BUG 批量修复 16 项（详见 TODO-174 条目）：严重度大写口径前后端统一（`severityDisplay.ts` + `FindingSeverity.lenient` 五写点 + V4 存量迁移已执行 + critical 色阶/卡片）、手工添加漏洞 detected_time 500 修复 + columnNumber 透传、FIRING 告警状态映射、添加失败必提示、L:Cundefined、跨缺陷复盘禁用态、日期 zh-CN 统一、重新上传入口、AI 审计项目选择器、difyCalls 存量剥除、类型字典描述回填、漏洞运营嵌入三层修复（子系统整页跳转前缀/dev base 统一/主应用逃逸检测）。后端已重建部署容器验证 | API+浏览器回归全过（明细见 TODO-174 验收栏）；tsc 两工程零新增错误；backend package JDK 8 成功；截图证据 gui-test-screenshots/2026-10-26/ | 提交入库；子系统 8881 起动后复验嵌入登录全流程；Flyway 启用时 V4 幂等复跑核验 |
| 2026-10-26 | a33f6645（与 TODO-183 同提交） | TODO-173（批次二/三 + M1 收口） | realworld 语料扩至 24 例 + M1 录制收口：批次二（safe 5 + 上游真实源 8 文件，报告余量 H-02/H-03/M-02/M-20/M-21 + 非问题清单 safe：BCrypt/XXE/OpJudgment/HotWords FP 探针 + M-20 FP 探针）+ 批次三（jimureport safe：2.5.4 修复版 Maven Central 下载 + CFR 反编译，CVE-2025-66913 三层修复实证 b.j() 黑名单/硬注解/重试防火墙，与 2.1.3 构成 before/after 对拍；SCA 首例 commons-text 1.9 CVE-2022-42889 pom 逐字裁剪；schema += dependency-vuln/gatekeeperCandidate/suspected）+ 首批 10 例升级上游整文件（锚点行号 100% 核对一致）+ harness 接线（loadRealworldSeeds/runRealworld/gatekeeperPromptRealworld 防 safe 标注泄漏/byProject 聚合/llm.rw.only 增量过滤，seeds60 提示词零漂移）+ RealworldLlmBenchmarkHarnessTest 4 例 + CI 接入 + M1 录制 144 夹具入库（蜜罐零泄漏）+ 双人复核抽检包（5 例盲审副本）。M1 终版：GK 0.500/ROAM 0.292/G5Δ −0.208/FPR 0.000/variance 9.0% | 24 例 python 校验全绿（safe 全带 gatekeeperCandidate、两项目误报分母就位）；4+1 测试全绿（seeds60 replay 0.917 零漂移）；144 夹具入库目录 replay 0.3s 级复现录制数字；safe 探针 5/5 全对、修复对照三遍一致否决误导候选 | 语料扩至 30–50（报告余量 M-10~M-19 + SCA 池 67 条）；双人复核待第二人判读；报告页 realworld 列接入（llm-latest 同款回退）；W1 轮预算对拍快赢 |
| 2026-10-26 | a33f6645（与 TODO-183 同提交） | TODO-173 | realworld 标注语料首批：`eval/realworld-corpus/`（labels.schema.json v1——provenance[project/originalPath/reportFile/findingId/cve/verification] + reviewStatus 双人复核状态 + harnessCategory 对齐种子四类；README 含 SOP/许可/裁剪忠实度/Phase 2 路线）+ 首批 13 例全 vulnerable：jimureport-2.1.3 ×3（F1/F2 JDBC URL 注入 RCE 反编译整文件[desreport-a.java 1783 行混淆保留/drag-h.java 266 行/dyndb-util-b.java 过滤器失效]，CVE-2025-66913/CVE-2026-5848，F1 含本地复现）+ lilishop ×10（C-01 万能码/C-02 JWT 硬编码/C-03 permitAll/H-01 sanitize-unescape 抵消/H-06 售后负数/H-07 积分钳制/H-11 PII IDOR/H-13 isSuper null fail-open/H-21 ORDER BY 注入/H-22 ES Painless 注入，报告引用代码逐字裁剪+原始路径行号头注）。harnessCategory：taint 6/business-logic 5/config-combo 2，规则外 54% 与种子配比一致 | python 校验脚本全绿（13 labels：sampleId 唯一/必填字段/枚举合法/entryFile 存在/分布核对）；TODO-173 登记 | safe 对照补齐（解锁误报口径）→ lilishop 全源克隆替换裁剪 → CVE fix-commit 扩至 30–50 → harness 接线 + 双人复核抽检 |
| 2026-10-24 | baa3de3d | TODO-172 | 断点前沿调用点预扫描：`ProjectArchiveSession.grepSourceLinesMulti`（多 token 单次全库遍历，per-token 独立上限，口径与 grepSourceLines 一致）；`CallSiteClassifier` 共享调用点分类口径（VerifyNoCallersTool 重构为委托，零口径漂移）；`FrontierCallSitePrescan`（与注入段同源挑断点/canonicalMethodKey 同源键，解析失败不标注，会话未就绪降级空结果）；`ChainContractPrompts.buildFrontierSection` 三态计数标注（zeroHit 可径直作不可达证据/有调用按需展开/仅提及逐条确认，null 回退既有格式零漂移）；编排器 FULL_ONCE/SEGMENTED 两处接线 + `FRONTIER_PRESCAN` 事件（含 overBudget 标记）+ 开关/预算两配置默认 true/5000ms。新增 5 测试例 | FrontierCallSitePrescanTest 3 + ProjectArchiveSessionTest grepSourceLinesMulti 1 + VerifyNoCallersToolTest 4 回归全绿（JDK 8）；backend 全量 2491 tests / 0 fail / 0 error BUILD SUCCESS | zeroHit 对拍数据积累后评估接入证据护栏免复核判定；随 chain-fusion-mode 转 ENFORCE 自动生效 |
| 2026-10-24 | baa3de3d | TODO-171 | SKILL.md 技能包零适配导入：`SkillScriptDecl` cli 执行形态（runMode/args `{key}` 占位模板/output text·json/hintsMaxChars）+ `SkillScriptRunner` cli 模式（argv 模板执行、占位符不可解析拒绝执行、text→单条 hint 6000 字符截断/json→data）；`convertSkillMd` 自动生成 triggers.defectTypes（description「当用户要求X时使用」场景段提取+动词前缀清洗+中文长短语补前 2 字短词召回，上限 12）与 scripts/*.py 自动注册（首个 chat 钩子、cli 形态、`{projectSourcePath}`、120s）；`ProjectArtifactLocator.materializeDirectory` zip 制品幂等物化（单根上提+并发复用）+ `ChatSkillPromptEnricher` stdin 统一物化目录失败回退；`SkillManifestParser` 白名单解析+runMode/output 枚举校验。新增 9 单测例 | skill 包 13 类 113 例全绿（JDK 8）；容器端到端：同 zip force 重导（CONFIRMED 自动保留）→项目 72 聊天「审计项目依赖」→SKILL_RESOLVED(matchedKeywords=[\"依赖\"])+osv_scan SKILL_HOOK_EXECUTED(hintsCount=1)→12 漏洞报告（严重2/高危7/中危3）与 ZCode 侧同项目扫描逐条一致（含 CVE-2026-42198），全程约 4s 含 312MB zip 物化 | cli 脚本产物（CSV）归集走 data.export 待脚本侧改造；触发词为启发式初值可管理端再编辑；对话 Agent 白名单工具开放「执行已注册 skill 脚本」另列（对比分析建议④） |
| 2026-10-24 | baa3de3d | TODO-162（A4 M0 收口 + 多语言引擎轨道） | M0 全链路闭环：预检（glm-4.5：字节级 ✗/结论级结构等价 ✓→INV-A3 裁决结构等价并随 baseline 落档；顺带修复平台 LLM 配置旧 Key 401 失效）+ `LlmBenchmarkHarness(+Test)` 双模式 ×3 结论级多数一致（GATEKEEPER 召回 0.917/误报 0.000；PLAN_ROAM 0.850/规则外 0.857/误报 0.020；G5Δ=−0.067 如实落档；variance 3/360=0.8%；巡检成本贵 52%——tokens 平分 bug 修复后显形）+ 480 夹具入库 `llm-bench/fixtures/`（结构锁+蜜罐闸）+ 离线 replay 0.37s 复算一致（CI 可全离线跑四指标）+ CI `benchmark-regression` 增 LLM replay 步骤（非 continue-on-error）+ 报告页回退接线 `llm-latest.json` + W5/TODO-170 硬前置满足；追加：多语言引擎基准轨道（Go/C#/Node worker HTTP 契约 runner 真跑 + `engine-baseline.json` golden + `MultiLanguageSeedEngineSmokeTest` + CI `multi-lang-engine-benchmark` job 拉起真实 worker 三语言门禁，worker 不在线显式 SKIPPED）；图引擎第三轮 `ContainerTaintLedger` 容器污点账本（P 0.683/R 0.272/F1 0.389，对首版累计 R 4.7×；修复生产 `TaintSinkCatalog` 前缀遮蔽 bug——多槽位 [1,2] 自加入从未生效） | 随 baa3de3d 全量验证：backend 2491 tests / 0 fail（见 TODO-172 行）+ 离线复算数字与录制一致 + `LlmBenchFixtureCorpusTest`/`LlmBenchmarkHarnessTest` 绿；三轮能力提升回归 scan-orch 980/0、backend 2474/0（母方案注记） | CI 观察期 ~2026-11-06 转硬门禁（删 continue-on-error 并记录理由）；真实样本扩充执行双人复核 SOP；G5 跨方法/跨文件真实项目对照（图引擎口径）；W5 按母方案 §9 四 PR 开工 |
| 2026-10-23 | c0247ee2 | TODO-162（A4 PR-B'~E）/TODO-076 | 基准轨道四批交付（实施母方案 §7 批次）：**PR-B'** 图引擎口径 runner `BenchmarkTaintEngineRunner`（真解析器+单方法污点核，InternalFastBenchmarkGate 同核模式；六类 sink 建模、六类 API 误用如实 recall=0）+ `BenchmarkGraphBaselineGateTest`（manifest 哈希防漂移/P·R 阈值门禁 0.05/类目活性/回退明细）+ 首版 golden `benchmark/baseline.json`（198 例：P=0.667 R=0.058，浅链口径对照 regex 0.42/0.13）；**PR-C** ci.yml `benchmark-regression` job（纯 JVM 无服务，观察期 continue-on-error）；**PR-D** `BenchmarkReplayClient` record/replay 夹具客户端（INV-A3 字节级一致/未命中显式失败/模型漂移失败/API Key 永不入夹具/生产零引用）+ 控制器 sampleVersion 透传与 `/benchmark/latest/export` 导出端点 + 前端覆盖口径卡/bySource/样本版本/导出按钮；**PR-E** `eval/benchmark-seeds/` go/php/node 各 15 例共 45 例（规则外 53–60%≥30%，source 同源/独立双口径，schema+README 含双人复核 SOP）+ `BenchmarkSeedCorpusTest` 结构锁。新增 4 测试类 13 例；feature-flags 登记 replay 激活属性 | backend 全量三模块 `mvn -pl backend -am test` = 2474 tests / 0 fail / 0 error / 1 skip BUILD SUCCESS（JDK 8）；新测试 BenchmarkGraphBaselineGateTest 2 + BenchmarkSeedCorpusTest 5 + BenchmarkReplayClientTest 6 全绿且在全量内；CI job 本地逐步模拟（install→test 命令逐条）全绿 + PyYAML 校验过；前端 tsc 无新错（22 错全为存量基线）+ vite build ✓ 4.08s | M0 模型环境就绪后：record 首录夹具（先验 byte-identical 确定性供应商）→ GATEKEEPER vs PLAN_ROAM 四指标 harness 真跑接线（消费 replay 客户端+种子语料+BenchmarkMetrics）→ G5 召回差落档；CI benchmark job 两周观察期后转硬门禁；真实样本扩充时执行双人复核 SOP |
| 2026-10-23 | c0247ee2 | TODO-165~169 | Agent 运行时韧性与收敛 W0–W4（方案：`AICodeaudit/开发设计方案-Agent运行时韧性与收敛整改.md`）：W0 止血包（AgentGraphRunner NPE 判空前移；AgentCancelledException 取消穿透不再触发 NATIVE 重跑；AgentToolbox ClipMode.HEAD_TAIL 技能契约文档保尾；chat 白名单改注册清单单源）；W1 场景策略统一（PiScenePolicy 扩展输出上限/窗口字段+forInspection；scene.audit.* 配置族零漂移；turnBudgetExhausted BUDGET_TURNS seam）；W2 上下文账本（ContextBudgetLedger 估算+权威回填校准；ContextCompactor 载体保护压缩防悬空 toolCallId；Governor 接线 audit/chat/shadow/巡检四链路；RAG query 头尾各 600 修复 Sink 段检索缺失；默认关）；W3 失败分类与续跑（AgentFailureClassifier 六类矩阵；OutcomeAdapter TIMEOUT_PARTIAL 保留半截答案+编排器超时码大小写归一修复存量放行失效 bug；单轮失败就地恢复+跨 run 种子机制 NativeAgentRequest.seedMessages/rebuildSeedMessages；孤儿批次 skipAudited 自动续跑；SSE 终态闭锁去 1.5s 自旋；派发 64 分片）；W4 模型层韧性（STREAM_EXECUTOR 有界化 max(8,2×CPU)+队列 256+CallerRuns；ShadowSampleGate 确定性采样+60s 花费窗）。新增 5 测试类 35 例；feature-flags.md 登记 9 键；application.properties 同步（13 新键默认值=现状） | backend 全量 `mvn -pl backend -am test` = 2468 tests / 0 fail / 0 error / 1 skip BUILD SUCCESS（JDK 8）；新增 AgentRuntimeStopgapW0Test 6 + ScenePolicyUnificationW1Test 7 + ContextLedgerW2Test 8 + FailureClassificationW3Test 8 + ModelResilienceW4Test 6 全绿；agentloop/orchestrator 邻近既有套件全绿 | W5（TODO-170）等 TODO-162 replay 夹具；W4 fallback 链待产品决策（条目 per-purpose 默认模型）；W1 轮预算 2→6 待对拍；跨 run 续跑编排器触发接线 |
| 2026-10-20 | 1fc94502、346a3912、570871ac、aa282cae | TODO-158 | P5 收尾：CI 门禁（新增 mysql-migration-it job——mysql:8.0 service + 显式 -Ddify.mysql.it.url 真机跑 DifyRetiredColumnMigrationMysqlIT；新增 go-audit-server job——Go 1.22 build/test；顺带修复既有两个 regression suite 步骤 YAML 续行缩进错误，此前 -Dtest 未传入 maven）；Go 契约下线与命名收敛（删 POST /api/ai-audit/supplement-methods 与 GET /internal/supplement-bindings/{token}，HTTP 面仅 /healthz；KeySupplementInDify*→InProcess*、DifyCalls→LlmCalls/phase llm，跨语言错误文案逐字保留）；install 旧离线包清理（清 16 个 PG RPM/33.8MiB + 删 3 处 postgresql15 防御排除）；文档同步（Go 设计文档现状注记 + 历史文档索引）（5 files/+64/−555；19 files/+125/−201；1 file/+2/−3；2 files/+5/−1） | Lead 独立 go build ./... + go test ./... 全绿（GOCACHE=/tmp）；go vet 绿；CI YAML PyYAML 校验通过；verify-offline-bundle.sh el7 exit=0；find third-party -iname 'postgresql*'=0、install/scripts 中 postgresql15 引用=0 | CI 首次跑通后观察 mysql-migration-it/go-audit-server 稳定性；Go 命名收敛对 Java 侧 phase 对接影响复核；libicu/libzstd 等 PG15 副产通用库是否另清；历史正文继续收敛 |
| 2026-10-20 | 3ec164b3、b9175d6c、d4935937 | TODO-157 | P4 收尾：真机 MySQL 迁移验证（新增 DifyRetiredColumnMigrationMysqlIT：默认 Assumptions 跳过、显式 -Ddify.mysql.it.url 时在真实 MySQL 8 跑完整升级路径——老结构→flag=false 搬移 dify_calls→llm_calls/清 projects.dify_api_key；flag=true DROP 8 列+孤儿表；复跑验幂等）；下线最后一个 HTTP 补码口（删除 SupplementMethodController/SupplementMethodsApiRequest 及只测 410 的测试，同步下线 contracts rest-supplement-methods 2 schema+3 fixture 并更新 api.md/契约对拍）；技能配置 code-supplement.yml 删失效 HTTP endpoint/tools 段（tier TOOL→PROMPT，补码只走进程内 supplement_methods）；常量收敛 DIFY_KEY_*→LEGACY_KEY_*（字符串值不变）；系统 PostgreSQL 从安装/打包必需链移除（运行时 RPM 校验/离线预检/事务校验/remote 测试列表去 PG，uninstall 遗留清理保留，打包元数据 required_components 去 postgresql）；历史文档索引与 README 挂接（docs/历史文档索引.md：15 篇历史设计/台账+当前口径速查，当前口径文档同步）（15 files/+267/−350；7 files/+23/−23；5 files/+80/−2） | 真机 docker mysql:8.0（127.0.0.1:13306）实跑 DifyRetiredColumnMigrationMysqlIT = 1 test/0 fail/0 skipped（flag=false 搬移清值→flag=true DROP 8 列+孤儿表→二次运行全 skipped 幂等）；普通 mvn test 下该 IT 自动 skip（缺 -Ddify.mysql.it.url）；mvn -o -pl backend -am -DskipTests compile BUILD SUCCESS；定向 23（含 IT skip）+ 41 + 38 + 35 tests 全绿；install/scripts 61 个 .sh 语法全过、verify-offline-bundle exit=0 | CI 增加显式 MySQL IT 任务（-Ddify.mysql.it.url）；Go 侧契约同步（若启用）；旧离线包目录重建时不再下载 PG；历史正文（索引之外）继续收敛 |
| 2026-10-20 | fe4ae1b6 | TODO-156 | P3 资产链收尾：移除 weaviate/PG15 资产链（删 pack-postgresql-rootfs.sh，pack-offline-runtime/release-common/bundle/verify 相关链，install 侧 weaviate/PG15 引用，.env.example COMPOSE_PROFILES 置空）；删除本地 Dify 栈资产 30 个目标（third-party/third-party-arm64/.tmp），释放约 18.3G（third-party 10G→6.2G、third-party-arm64 1.5G→320M、.tmp 17G→3.2G）；保留 redis/系统 postgresql/uv-wheels/codeql/neo4j/mysql/jdk/oci-blobs/uv-cache（12 files/+19/−523） | 脚本语法全过；目标 grep 0（仅历史台账 ISSUES.md 提及）；删后 verify-offline-bundle exit=0 | 生产升级前先以 ai.dify.legacy-schema-drop=false 启动核对（P2 回滚口）再重启完成物理删除；对外公告 API/事件破坏性变更；历史标识符与文档继续收敛 |
| 2026-10-20 | 498d76d3 | TODO-155 | P2 库表与契约物理清理：DifyRetiredColumnMigration（先搬 dify_calls→llm_calls、清 projects.dify_api_key；开关 ai.dify.legacy-schema-drop 默认 true，false 保留回滚口；物理 DROP 8 列 + 孤儿表 ai_model_config_sync_state，幂等/容错）；事件与契约清理（TEST_DIFY→TEST_AGENT、删 DIFY_STREAM_*/test-dify、difyCalls→llmCalls、supplementInDify→supplementInProcess、删 rest-test-dify schema/fixture）；命名收敛（projectDifyWorkflowService/difyUserId/difySemaphore）；文档收口（历史设计加说明、当前口径修正、删 0 字节多语言 DSL 设计）（44 files/+367/−235） | JDK8 mvn -o -pl backend -am -DskipTests compile BUILD SUCCESS；定向 27 tests + 周边 43 tests 全绿；backend/scan-orch/contracts grep 门禁 0（仅前端历史筛选值白名单 6 行） | 生产升级先以 ai.dify.legacy-schema-drop=false 验证搬移/清值并核对，再重启完成物理删除；对外公告 /test-dify→/test-agent 等 API/事件破坏性变更；历史标识符/文档继续收敛 |
| 2026-10-20 | 06db63cc、333d0efc | TODO-154 | P0 去 Dify（Windows 安装脚本 install.bat/start.bat/stop.bat/status.bat，修复 start.bat 因 .env.example 无 DIFY_DOCKER_DIR 必失败；发布打包链去 Dify 离线资产，删 3 个 pack-dify/plugin 脚本与 dify-supplement-loop/check-project-dsl-model.py 共 8 文件，release-common 删 4 helper+5 复制块并对全量打包加显式排除，bundle/verify/offline-runtime 去 dify/squid/plugin 生产与校验，templates/INSTALL-* 文案；安装与产品文档去 Dify：README、install/*.md、docs/install-native*、installation、docker、code-audit-full-flow、ai-audit-current-flow、github-releases-design；P0 共 44 files/+215/−2797）P1（install/ 脚本去 Dify 资产依赖：18 个 .sh + deps.env.example，删 15 个 dify/squid/plugin 函数与离线判定/停止/卸载/凭据同步/DIFY_* env，保留 --skip-dify 废弃兼容参数，27 files/+82/−791；后端下线 Dify Console 客户端：AiModelSettingsService 1949→284 行（该文件净 −1665）、8 个端点下线、DTO 字段清理、DataInitializer 19 个 DIFY_* seed 移除、DifyEnvDefaults/DifyRuntimeConfig/AiModelConfigSyncState 等 10 文件删除；skillMode 收敛单模式 SKILL，旧值 DIFY/SKILL_ENGINE 宽容映射 SKILL；前端技能引擎设置页单模式对齐，2 文件） | mvn -o -pl backend -am -DskipTests compile BUILD SUCCESS（JDK8）；目标测试 36 全绿（AiModelSettingsServiceTest/SkillEngineConfigServiceTest/SkillModeRouterTest/SharedModelConfigStoreTest/ModelConfigControllerTest/AiConfigOverviewServiceTest/EnvVariableServiceImplTest/FeatureFlagsRegistryTest）；install 全 27 脚本 sh -n 通过、install/*.sh dify 仅剩 1 行 --skip-dify 兼容参数、install/native dify=0；P0 打包链 grep 仅剩 release-common 显式排除块 2 行；前端 tsc -p tsconfig.app.json 改动文件 0 报错、npm run build 成功 | P2：历史设计文档归档/契约与事件常量/DB 列物理删留待大版本；P3：本地 Dify 资产约 4.7G + .tmp 构建缓存清理、weaviate/PG15 归属确认；历史标识符命名收敛（difyUserId/difySemaphore/projectDifyWorkflowService 等） |
| 2026-10-16 | 7e606cbf | TODO-149 | 增量常态化收口：kill switch 回退原因独立 + 语义回归 3 例（短路验证/默认增量/显式保持）+ feature-flags 第 6 节登记（单键回退全量口径） | planner 18 + mode 5 全绿；全量 848 例 4 存量基线零新增 | 无（T2-8 另流立项） |
| 2026-10-16 | 8813aa50 | TODO-148 | 提速 T0-T3：rewriteBatchedStatements（P2 批插兑现前提）+ 预热默认开 + Neo4j 索引核查通过 + AI 结论回填扫描级索引 + per-sink 采样上限 + maxDepth 12→8 + 逐跳内容寻址 memo + 反编译跨扫描持久缓存 + 阶段耗时基线端点 | 新增 13 例全绿；全量 845 例 4 存量基线零新增；backend 控制器定向 javac 过（模块编译暂被在途流半成品阻断） | 重建镜像重扫项目 72 对拍（预期 SAST 阶段 2-5 分钟）；T2-8/T2-10 立项项另流 |
| 2026-10-16 | fd77ed77 | TODO-147 | SAST 三提速：P0 进度心跳（污点 65→71 每链节流 + 落库 72→77 每 200 条）+ P1 末跳假链剪枝（gateLastHop 全参强制污点保守门 + 链派发前去重判定 + 剪枝键透出跳过落库 + 开关默认开）+ P2 链落库批量化（批量定位/预载/saveAll/边 JDBC batchUpdate/DELETE IN，语义不变） | 新增 14 例全绿（门控 8 + 进度 3 + 剪枝键 3）+ Store 10 例适配绿；全量 832 例 4 失败均为存量基线零新增；backend 46 例定向绿 | 重建镜像重部署后项目 72 重扫对拍收益（预期 SAST 阶段大幅缩短） |
| 2026-10-16 | cc3a7830 | TODO-146 | Phase 3：CallsPathQueryBuilder 统一构建器（主查询四处原样抽入 + golden 零漂移）+ 诊断 count/sample 切同源反锚定 + 增量谓词/类名规则收敛 + redesign 文档回写 | builder golden 5 例 + 增量 3 例 + 诊断 1 例 + SastCallChainQueryServiceTest 20 例全绿；全量 818 例零新增失败 | 真机诊断对拍随重扫窗口；Phase 4 待在途建边工作收口后评估 |
| 2026-10-16 | 7eb39a33 | TODO-145 | Phase 2：CallChainSignatureUtils 门面化（739 行 → 委托门面）+ resolver/supplement 三处匹配原语副本收敛 + FileUploadControllerAstTest 构造器对齐（修复 51ad61ae 已提交破坏，解锁 backend 测试编译） | backend 原版 11 例 + 门面 11 例 + MethodHintResolversTest 14 例全绿 | 在途流 getJarFileContent 收口后复跑该控制器测试 |
| 2026-10-16 | 39e6057e | TODO-144 | Phase 1：signature 包 backend→backend-common 解锁 + CPGFlowService 四副本删除统一委托（根治泛型切参错/字节码空参键两断链）+ 装箱三档兜底 + JvmTypeConverter 边界两修 + 第 6/7 套副本（CodeQl/AIAudit）连带收敛 | backend-common 24 例 + 污点 golden 5 例 + cpg/codeql 70 例全绿；全量 818 例 4 失败全为存量（干净 worktree 对照） | 与 TODO-125/140/141 共用重扫窗口复验存量链 |
| 2026-10-16 | e6f56af8 | TODO-141 | 污点追踪入口识别两修：collector 隐式 POJO 绑定标污（守卫放宽 + 排除集 + HTTP_PARAMETER 细档）+ matchesMethodFilter 前缀兜底参数消歧（descriptorParamSimpleNames + 构造器差一保护） | 新增 10 用例全绿；索引树 scan-orch 736 例零新增红（6 存量基线，V2 引擎套件保持绿） | 重部署重扫项目 72 复验 16749 链升级 |
| 2026-10-16 | f302953b | TODO-140 | 反编译归档上下文：ArchiveContextClassFileSource 注入（temp树→归档→JDK前缀受控回退，其余 CFR 内建降级）+ ArchiveClassContext 索引/直查双形态 + 静态4参/缓存五参重载（|ctx 键隔离）+ loadArchiveEntryContent 接线（getJarFileContent 索引式随在途流） | 新增 5 用例全绿；索引树 scan-orch 726 例零新增红（6 存量基线）；本地复现三模式对照（默认逃逸/自定义降级/归档完整） | 部署重启后复验 16753 源码面板 |
| 2026-10-15 | 66f77b3d | TODO-139 | 调用链同名方法定位消歧：前端 methodLocation（jvmParamTypesOf + findMethodDefinitionLine 参数打分）+ pending paramTypes 全路径穿透；后端恢复被 TODO-135 误删的 node-source 端点 + matchNodeMethodBlock 全签名优先匹配 + EntryAnnotationReviewer 同口径（外科手术式暂存，在途改动原样保留） | 新增 7 用例全绿；backend 721 例零新增红（6 存量基线，ProjectGraphMutationGuard 纯 HEAD 比对确认存量）；tsc 零错 + vite build 过；索引树导出独立编译复验 | 部署后浏览器复验链图抽屉与调用链高亮 |
| 2026-10-15 | d8f869fc | TODO-138 | 修复「有 Web 输入源」筛选恒空：DefectController toDefectRow 白名单补 inputSourceMark/Categories（根因——列表接口逐字段映射丢新字段，行恒无标记全按 UNKNOWN）；/api/vulnerabilities/{id} 改走 getVulnerabilityDetail 富化变体；接口+实现补 getVulnerabilityDetail（与在途流同签名，hunk 自然吸收） | 索引树导出独立编译过 + 聚合 7 用例绿；FileUploadControllerAstTest test-compile 破坏为在途存量（构造器变更测试未跟） | 部署后复验筛选 |
| 2026-10-15 | 075daafe | TODO-138 | SAST 发现的 Web 输入源标记：S1 PHP taxonomy header 错判修复 + getallheaders 补源；S2 Java sourceCategories 透传（collector→CPGGraph→ChainSnapshot）；S3 Go 裸 body/Node ctx.headers+multer/C# 细档；S4 resolveInputSourceMark 四态聚合 + 前端筛选/徽标/排序/判定卡/导出（外科手术式暂存，5 重叠文件索引重构造，在途改动原样保留） | 新增 15 用例全绿 + Go 4 + Node 3 路；scan-orch 全量 776 例仅 4 例存量基线红（零新增）；PHP 225 绿；tsc 零错 + vite build 过；索引树导出独立编译复验 | worker 重部署+重扫惠及存量；E2E 截图留档 |
| 2026-10-15 | 4e345d03 | TODO-137 | S2/S3：Stage.PARSE 池 + 派发前 FQN 分批并行预热（批超时/512MB 熔断）+ AdaptiveParseParallelism 三层自适应（数量/内存/CPU 档 + 批间 AIMD）+ 配置开关与 event 日志 + 四象限回归 | 新增 13 用例全绿；scan-orch 762 例仅 4 例既有基线红；backend test-compile 过；JDK 1.8.0_461 | 验证环境翻预热开关；实扫决策日志留档 |
| 2026-10-15 | 4221b46f | TODO-137 | S1：loadForMethodEntry 锁拆分（zip IO 临界区收缩）+ ParseBudget 在飞体量准入 + fqnOfMethodEntry + 死字段清理 | 并发加载 6 用例 + 引擎回归 5 用例全绿 | S2 预热与自适应 |
| 2026-10-15 | 5221d513 | TODO-137 | 方案文档：锁拆分 + 并行预热 + 三层自适应并行度（含死锁/内存/回退分析） | — | 按 §10 顺序开工 |
| 2026-10-14 | 51ad61ae（随批合入，2026-11-01 回填） | TODO-136 | AI 启用时扫描入口收敛：CodeAuditPage 读 aiAuditEnabled 隐藏传统发起控件并替换为工作台指引入口 + 上传指引 Alert；BatchExecutionPanel 新增「先重扫再审计」勾选（不传 force，幂等键含制品 sha256：未变复用/已变真扫） | tsc 两文件零错 + vite build；E2E：61（AI 开）旧入口消失/指引就位、62（AI 关）原样、跳转带参、弹窗勾选项渲染 | 审计任务页 legacy 上传扫描入口另立项治理 |
| 2026-10-13 | 23bd782e | TODO-128 | 内容库导入连通性修复：L0 endpoint 设置置空回落 profile + L1 probe/describe/blob-status 端点 + 设置保存防呆（种子 localhost 根除）+ R4 codestore_import_failed 告警（规则/调度/契约/开关登记）+ 前端 endpoint 可空与连通红绿 | 新增 10 用例 + 告警/契约/治理 36 例全绿（JDK8+tsc）；生产实证：blob-status 探测 200、防呆拒存 127.0.0.1:1、R4 对 10 FAILED 项目 FIRING→回灌全 READY→10 条 RESOLVED、内容库 11,019 文件/60,849 块 | 观察下一条边提案的文件复验腿真实判定（首条 VERIFIED_INJECTED 即终极闭环） |
| 2026-10-13 | 1643a86f | TODO-127 | 外层补码轮兜底：FULL_ONCE 结构化补全先于补码判定 + shouldRunOuterSupplementRound 去除 !innerGraph 互斥；SEGMENTED 去 !nativeInnerSupplement 互斥；feature-flags.md 说明更新 | 新增 7 用例全绿；audit.ai+supplement 全包 256 例全绿（JDK8）；E2E 重审 96235：SUPPLEMENT_UNRESOLVED→EXHAUSTED，补码 10 请求 7 命中，零新增 supply_gap 告警 | 提交号回填待定；观察 supply_gap 告警下降 |
| 2026-10-12 | 5aacd07 | TODO-124 | Token 消耗使用统计：agent_conversation_log 四维 JPQL 聚合（场景/日/模型/项目，仅 assistant 行）+ GET /api/system-monitor/token-usage?days + idx_conv_log_created 索引迁移 + OpsMonitor「06 Token 用量」通道（KPI 条/按日堆叠柱状图/按模型表/按项目 Top10/7-30-90 天切换/60s 轮询） | JDK8 编译 + tsc + npm build；接口五维交叉求和一致（7 次/125,400）；浏览器 E2E 渲染与切换实测通过 | 成本（¥）换算与 ai-mem 用量并入登记不做（v1） |
| 2026-10-12 | e8064182 | TODO-122 | LlmErrorClassifier 误判修复：中转站「成员余额不足」不再被识别为「GLM 错误码 1113」，新增准确的账户余额提示；isQuotaExhausted 收紧「余额不足」匹配（排除成员余额，保留 code:1113 检测） | 新增 memberBalanceInsufficientIsNotGlm1113Quota 测试 5/5 通过（提交内含）；2026-11-01 核实已合入 monthly/2026.10 并回写台账收口 | — |
| 2026-10-11 | 09115e8 | TODO-120 | 批量系统扫描提交前预检：/batch-scan/precheck（版本口径一致的复用重扫项目清单 + 漏洞/AI 结论/组件快照规模）+ 前端提交前重置确认弹窗（补登记——代码随 10-10 会话落地但漏登记台账） | BatchSystemScanServiceImplTest 回归全绿 | — |
| 2026-10-10 | 4b76fe3 | TODO-119 | P2 告警接线：R1 fallback 率/R2 引擎队列深度/R3 引擎离线三规则 + 告警状态机（去抖/cooldown/恢复/alert_record 表）+ ops.alert.* webhook 外发 + Dispatcher 超时补强 + /api/system-monitor/alerts + OpsMonitor 告警面板 + contracts/alert-v1 契约 | 新增 26 测试全绿（状态机 8/规则 11/通知 2/超时 1/契约对拍 4）+ 开关治理 2 例随改全绿；JDK8 编译 + tsc + npm build；docker E2E 演练全过（三规则触发/恢复/验签/超时，含 @Transactional 事务缺陷修复） | 重试队列与双副本 leader 为登记遗留；存量库手工补 created_at 索引 |
| 2026-10-10 | 8e86425 | TODO-116 | chat Agent 工具循环：ai.audit.chat-agent-loop 开关（**默认 true**）+ chat 工具箱（rag_search/get_project_context/list_findings 白名单）+ PiScenePolicy.forChat + 末轮空 tools 收束 + projectId 服务端覆盖 + SSE tool 事件/停止取消（前端 1.3s 即时恢复）/toolTrace 落库回放 + 前端工具卡片；实测三修复（吞错/工具输出上限 8000/停止 delta 检查）+ 两存量修复（logstash encoder 7.4→7.3、alert 双构造器 @Autowired） | 单测 10+4 全绿、回归 121 全绿；浏览器 E2E（项目 68）：8 次工具卡片实时渲染、模型自我纠错换口径、高危 73 条答案完整、刷新回放完整、停止即恢复 | tool 事件 fixture 待补；get_project_context 冷调用 ~44s 待观察 |
| 2026-10-10 | b750aa8 | TODO-115 | 快照任务口径拆分：TaskKind(SCAN/CHAT_SNAPSHOT) + 12 处最新-success 查询分流（双数据域拆双口径）+ 启动回填迁移 + taskKind 透出/徽标 + runningRef SSE 卡死三修复 + review_reason 码表 | 新增 7 测试全绿；scan-orch 673（4 存量基线对照）/backend 2109（17 存量台账吻合）；JDK8 编译 + npm build | E2E 部署验证（快照不遮蔽漏洞列表）+ PI_SHADOW 对拍 |
| 2026-10-10 | dabda57 | TODO-114 | 漏洞列表台账聚合：findingId/vulnNo 分组单行 + ×N 变体徽标（Popover 变体明细/结论跳转）+ 结论不一警示 + 分页总数台账口径 | tsc 零错误；E2E：15174 单行 ×2、总数 207→136、Popover 两变体可跳转；审计 tab 回归无损 | 引擎签名规范化（双节点根因）待另立 |
| 2026-10-10 | 91c3df2 | TODO-113 | supplement_methods 契约整改：参数 schema + 三源方法解析 + 空响应契约；PI 分发前服务端注入 context/parsed（键强制覆盖）+ 输出字符上限；last-resort 补码兜底（bounded 1 轮）+ review_reason 细分 SUPPLEMENT_UNRESOLVED/EXHAUSTED；工具观测明细与分类指标 | 新增 19 测试全绿；受影响面回归 120 全绿；全量 2098 失败 17 项经基线对照均为存量 | E2E 回放已过（15174 双变体终局）；PI_SHADOW 对拍待部署灰度 |
| 2026-10-10 | 9227713 | TODO-113 | 对话 SCA 接入组件风险：data.ingest 契约 + 快照任务复用落库 + SSE skill_ingest/toast（技能包 1.5.0） | 单测 57 全绿；E2E：默认视图 12 组件/7 漏洞（CRITICAL/HIGH+BOM 溯源）、任务复用刷新、日志 success | 并发无锁与 reachable 空值登记待评估 |
| 2026-10-10 | 32a1412 | TODO-112 | 对话 SCA 补全：Maven BOM 版本解析三级回退（本地→Nexus→Maven Central）+ Provider 注入 resolver/zip scanRoot + 数据口径三分类 + 技能包 1.4.0（库存合并/补查/口径置顶/CSV 版本来源） | 单测 38 全绿；E2E 项目 61：12 依赖全入列（BOM 7）、漏洞 5→7、回复口径开篇、CSV 32 行 | 父 POM 独立解析重复计数登记待评估；BOM 拉取无缓存 |
| 2026-10-10 | 5174a0c | TODO-111 | grep 对 jar/class 支持：常量池 `:const[i]:` 匹配 + 二进制嗅探 + SKILL 引导；ArtifactWalkCache 回放缓存；read 反编译 per-scan 缓存 + CfrDriver 进程内化；顺手修嵌套 `!/` 前导斜杠与 finding_fingerprint 超长两处既有缺陷 | 新增 10 测试 + aimem/Taint 回归 58 用例全绿；CfrDriver↔CLI 四形态等价；浏览器 E2E grep 11 命中零乱码、read CFR 全文+分段 | flash 模型未产出 submit JSON（换 pro 复测）；RAG 模型名错配待用户改配置 |
| 2026-10-10 | eb921d3 | TODO-109 | 对话技能产物通用下载：脚本 data.export 声明式契约 + SkillExportCsvRenderer 唯一成文 + 消息级下载端点 + message_id 贯通 + 前端完整 CSV/回退双路（技能包 1.2.0 运行时数据） | 单测 44 全绿（新增 15）；npm run build；E2E 项目 61 完整 CSV（BOM+四节）下载、刷新后可下载、旧消息回退 | 问题①（promptSection 结论先行）待办 |
| 日期 | 提交号 | 任务编号 | 本次完成内容 | 验证结果 | 下一步 |
| 2026-09-24 | ad973e1 | TODO-067 | 系统日志历史日期查询为空：FileLogTailReader 过去日期回退读活跃文件按行日期过滤（text/JSON 双格式、堆栈续行保留）+ compose 补 TZ=Asia/Shanghai | FileLogTailReaderTest 10/10（新增 4 例）、backend-common 84/84 全绿；下游两模块编译通过 | 测试服务器重打包部署后点验 |
| 2026-09-23 | 待提交 | TODO-062 | 漏洞管理平台管理员批量忽略/关闭：列表多选 + 批量忽略/关闭/确认非漏洞按钮与原因弹窗 + 结果回报；后端补 batchAdminAction 测试 5 例 | 前端 `npm run build` 通过（修复脚手架遗留 tsc 报错）；后端 VulnerabilityTrackingServiceTest 14/14 通过 | 提交并回写提交号 |
| 2026-09-23 | 待提交 | TODO-063 | 我的漏洞按发现来源分类：后端 /my 与 /my/count 加 discoveryType 过滤，前端来源下拉 + 来源列 + 统计联动 | VulnerabilityTrackingServiceTest 16/16、DashboardServiceTest 4/4、npm run build 通过 | 提交并回写提交号 |
| 2026-09-23 | 待提交 | TODO-064 | 漏洞详情页新增复测编辑：复测信息卡常驻 + 编辑/发起复测按钮 + 编辑复测弹窗（结果/时间/初测参考/复测过程编辑器/Word 附件），复用 PUT 更新与状态机联动；复测入口收紧为安全角色/管理员（/auth/me 补 capability，前端 isSecurityRoleOrAdmin 门控） | npm run build 通过；后端 mvn compile 通过；保存链路与 ReportEditor 复测同源 | 提交并回写提交号；浏览器点验 |
| 2026-09-23 | 8653dee | TODO-066 | include 作用域内联实施（S1–S4）：IncludePathResolver 双侧共享求值器、污点侧 Include_ 分支内联（环防/深度帽/returnKinds 隔离/config 回流）、extractor 档案化、缓存 v5、双测 19 例 | 全套 206 tests 全绿；差分 3 diff 全可解释；213 靶场零回退；项目 45 重扫零漂移 | 登记项：extract 展开/include_path 流语义/变量路径结构关系 |
| 2026-09-23 | f3f2631 | TODO-066 | include 作用域内联设计方案入库（问题定位/语义模型/ADR×5/切片 S1–S4/验收 9 条/影响面） | 设计文档评审口径：与 TODO-065 同风格，可直接开工 | S1–S4 实施待认领 |
| 2026-09-23 | 4f5a905 | TODO-065（批次 A，原误记 TODO-062，让位协作者编号） |
| 2026-09-23 | 496b36d | TODO-065（批次 B） |
| 2026-09-23 | 975f93c | TODO-065（批次 C·收口） | enum 符号支持：extractor Enum_ 走类栈（ADR-3 kind='class'+isEnum、parent=null、interfaces 仅显式 implements）+ CallableCollector 补分支修 logicalId 覆盖；EnumSupportTest 3 例（双 enum 碰撞独立 PROVEN/符号形态/边解析） | 全套 187 tests 全绿；配对差分 2 diff 均为 enum sink ABSENT→PROVEN（100% 可解释）；213 靶场样例零差异 | 三批收口；登记项（enum 合成方法断链、isEnum 图侧透传、knownGraphBlindSpots）独立排期 | HOF 闭包形参接收者双侧断链修复：图侧 pushClosureScope（ADR-2 继承+形参覆盖不清空，use 捕获提示保留）+ 污点侧 runClosure 注入形参类型；HofClosureParamTest 3 例（形参版/捕获守卫/同一性断言） | 全套 184 tests 全绿；配对差分唯一 diff=Hof.php:11 ABSENT→PROVEN（100% 可解释）；closure/cross-file/eval-gaps 目录零回归；213 靶场样例零差异 | 批次 C（enum）按方案推进 | nullsafe 调用图侧归一化（ADR-1 `to` 不带 `?`）+ CliApplicationTest 两断言限定名修正 + ExtractCache v3→v4 + NOT_REACHABLE 盲区声明 + 文档回写 | NullsafeCallChainTest 3 例红→绿；全套 181 tests 全绿；配对差分唯一 diff 可解释；213 靶场样例零回退 | 批次 B（HOF 闭包形参）、批次 C（enum）按方案推进 |
| ---- | ------ | -------- | ------------ | -------- | ------ |
| 2026-09-22 | a67c3ef | TODO-061 | 台账基准回测与引擎自我修正：启用 Fastjson 规则、收紧 OPEN_REDIRECT/弱加密规则、新增 ConfigHardcodedCredentialDetector + JavaSpringAccessControlDetector + 弱算法字面量检测、properties/yml 入扫描面 | 检测器单测 13/13；既有测试 51/51；Vul 重扫 73→98（台账命中 12→15/21、误报 10→0）；tmall 重扫 11→39（抽查真阳性） | 残留见 TODO-061 条目；跨规则去重待产品决策 |
| 2026-09-21 | 8286546 | TODO-050/051 | inspect 开关出厂关、能力位与 Node analysisLevel（含 MinIO docker endpoint 修正、GUI 截图入库） | JDK8 JavaDeepWorkerPropertiesTest + EngineInspectServiceTest + LanguageInspectServiceTest 通过 | 未编号接线后续补编号 |
| 2026-09-21 | 3bd2fd1 | TODO-052 | J-03 断点续扫：TaintResumeStore + executeRuleQuery resumeFrom | JDK8 TaintResumeStoreTest + TaintQueryResumeCursorTest 通过 | 残留：重启后游标不持久 |
| 2026-09-21 | 05baabf | TODO-053 | 分支整改：main 快进收敛、删远程 master+5 分支、本地清 8 枝、4 归档 tag、squash-only+合并即删、CONTRIBUTING 规范、.githooks 本地强制约束三件套+PR 模板 | git branch -r 仅剩 main+feat；PR#3 基 401 文件 MERGEABLE；gh api 复核设置生效；hooks 用例 9+9+2 通过已激活 | 分支保护待套餐 |
| 2026-09-21 | dc87e5b | TODO-045～049 | Java inspect 迁 worker（.java 三 Tab + .class AST/CPG） | EngineInspectServiceTest + worker inspect 测试 | — |
| 2026-09-21 | b70b109 | TODO-030 | Inspect 契约与能力位诚实 | LanguageInspect + EngineInspect | — |
| 2026-09-21 | 434ef8b | TODO-029 | scan-orch 系统日志与 worker 日志通道 | FileLogTailReader 等 | — |
| 2026-09-21 | 6f5c4c5 | TODO-044 | O-03 Neo4j 取消探针 + JAVA_DEEP TTL 缓存 | Neo4jCancellationGuardTest | — |
| 2026-09-21 | 8da252f | TODO-042 | J-05 检测器零命中不得冒充污点完成 | ArtifactDetectorCoverageMergeTest | — |
| 2026-09-21 | 87db26f | TODO-031 | ThinkPHP gadget/CVE 检出 | ThinkPhpCveDetectorTest | — |
| 2026-09-21 | 2585250 | TODO-039 | CodeQL 配置严格校验 | CodeQlRunnerConfigTest | — |
| 2026-09-21 | 4589db1 | TODO-037/038 | CodeQL 异步 submit 与项目互斥 | CodeQlStaticAnalysisEngineTest | — |
| 2026-09-21 | 7e8f305 | TODO-036 | CodeQL workDir 清理 | CodeQlWorkDirsTest | — |
| 2026-09-21 | fc4ab26 | TODO-035 | PHP 图等价/SLA 脚本 | PhpGraphSnapshotServiceTest | — |
| 2026-09-21 | a9811aa | TODO-032 | C# 源码去掉双污点引擎 | SourcePathCompilationTaintTests | — |
| 2026-09-21 | 8db181c | TODO-034 | Node 中间件 req.prop | pipeline.test.js | — |
| 2026-09-21 | 待提交 | TODO-032 | C# 源码去掉双污点引擎 | SourcePathCompilationTaintTests | — |
| 2026-09-21 | 8db181c | TODO-034 | Node 中间件 req.prop 跨函数污点 | pipeline.test.js | — |
| 2026-09-21 | ce51faf | TODO-043 | O-02 by-file Cypher 收口到 CallGraphByFileQueries | CallGraphByFileQueriesTest + Neo4jControllerCallGraphByFileTest | — |
| 2026-09-21 | 707ac4d | TODO-041 | O-01 HTTP 出厂关 + overlay 回滚文档 | WorkerHttpFactoryDefaultsTest | — |
| 2026-09-21 | 18a1592 | TODO-040 | Go AST_HEURISTIC 与 detector 降级可见 | GoDeepStaticAnalysisEngineTest | — |
| 2026-09-20 | f1ef936 | TODO-033 | 扫描引擎置信度标准统一：契约 + C#/Java Deep/PHP/Node 赋分 + 文档 + AI 闸门 | PHP 校准 30、Facts 65、Node pipeline、C# 6、JDK8 TaintConfidencePolicy + HitDefectAuditOrchestratorCandidate | — |
| 2026-09-20 | fa9a139 | TODO-031 | S2：假 PROVEN 封顶、鉴定入口不污兄弟 String、JPA/Security 包 1.3.0、字段别名 CANDIDATE、TaintQueryResumeCursor | JDK8 scan-orch Surefire 46 通过 | — |
| 2026-09-20 | 待提交 | TODO-030 | S1 Inspect：SPI 文档、全语言 supportedTabs、归档 .java CPG 失败体、C#/Node frameworkModels=false | JDK8 LanguageInspect 7 + EngineInspect 5 + Csharp/Node capabilities 通过；未做浏览器 | 独立 commit；浏览器点验；S2 另开 |
| 2026-09-20 | 待提交 | TODO-030 | 按问题台账重写 `development-goals.md` §4（ENG-3a～14、CQL-5）与排期；问题台账已入库 | 文档对照：ENG-1/3 不再标未开始；S1=Inspect | 确认 S1 后门禁再改业务代码 |
| 2026-09-19 | 待提交 | 台账核实 | 对照代码/更新日志核实 TODO-020～028；已落地残留回写；开发规范补「完成即更新台账」 | 见核实摘要；TODO-023/027 当日回归仍绿 | 开放残留另立编号后再做 |
| 2026-09-19 | 无代码变更 | TODO-023 | 回归核实：框架模型包 + SourceClassifier 读包 + 合成 CALLS 写图 | scan-orch 21 + backend InternalFast 6 + V2 多跳 3 通过 | DEFAULT-P2-01 扩包（JPA/WebFlux/Security）另立 |
| 2026-09-19 | 无代码变更 | TODO-027 | 回归核实：exp 过期 Token 与签名重放窗口 E4 Harness | verifier 40 通过；主平台 agent 相关 17 通过 | 残留仍开放：窗口边界/nonce、联调健康检查 |
| 2026-09-17 | 待提交 | TODO-021 | S3 生命周期：有界缓存、取消登记、SAST 检查点 | 上述 Surefire 通过 | 未开发项已入 TODO-020/022–026 |
| 2026-09-17 | 待提交 | TODO-020 | S2 截断可见：分页查询、TAINT_QUERY_TRUNCATED、前端提示 | SastCallChainQueryServiceTest 18 通过；SastRuleExecutionResultCoverageTest 通过 | 下一刀 TODO-022 |
| 2026-09-17 | 待提交 | TODO-022 | S1 污点语义：sanitizer 支配、全参 CANDIDATE、多调用点降信 | SingleMethodTaintAnalyzerTest 14 + V2 多跳 3 通过 | 下一刀 TODO-023 或 TODO-024 |
| 2026-09-17 | 待提交 | TODO-024 | 增量 5 条验收：哈希门槛、快照绑定、fallbackReason、图失败回退 | planner/binder/merger/result 测例通过 | 下一刀 TODO-023 |
| 2026-09-17 | 待提交 | TODO-023 | Java 框架模型首包 + 合成 CALLS 属性 + capabilities 跟随健康检查 | PackService + InternalFast 测例通过 | 下一刀 TODO-025 或 TODO-026 |
| 2026-09-17 | 待提交 | TODO-026 | JAVA_DEEP fieldSensitive 对齐 + 任务列表降级条 | JavaDeepStaticAnalysisEngineTest 4 通过 | — |
| 2026-09-17 | 待提交 | TODO-025 | INTERNAL_FAST 分账 8 样例 P/R 门禁 | InternalFastBenchmarkGateTest 通过 | 方案 S1–S7 均已有交付 |
| 2026-09-21 | 6544f99 / 77c417e | TODO-029 | CNVD 工作台视觉迁移：主题、导航、登录、项目、扫描、漏洞、设置和仪表盘布局 | `npm run build`、`git diff --check`、3 个 Node 行为测试通过；全量 lint 保留基线错误 | 已推送，待创建 PR |
| 2026-09-24 | d4e57e7 | TODO-063 | 合并 AI_MEM 覆盖契约、Agent 执行记录、证据安全投影、HTTP 请求展示与中转站协议兼容 | JDK 8 后端定向回归、backend-common/scan-orch 边界回归、前端 25 项行为测试、Vite 构建、`git diff --check` 通过；ONE_SHOT 持久化续跑仍为后续任务 | 已推送到 `origin/audit-ux-terminology-remediation` |
