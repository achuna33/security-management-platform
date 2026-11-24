# Agent 漏检分析报告：eval-authz-capability-50（项目 226）

> 分析对象：`/defect-audit?projectId=226…` 页面所示的当前平台结果
> 数据时点：2026-11-23 09:20（最新扫描任务 #683，最新巡检作业 #157）
> 金标准：`labels.json`（50 漏洞 + 15 safe）
> 逐例明细：同目录 `run-226-per-label-20261123.csv`

## 结论

**不是 Agent 找不到，而是找到的大多数到不了你眼前。** 50 个金标准漏洞里，Agent 在历次巡检中论证出根因的有 32 个；但在你打开的“漏洞审计”页上，只有 1 个以正确结论可见。

| 50 例的去向 | 数量 | 涉及样本 |
|---|---|---|
| 显示为“存在漏洞” | 7 | A3 A6 I5 L4 L6 L7 L13 |
| 根因在描述里，却被显示成“需人工复核” | 16 | A1 A2 A5 A12 A13 A14 A15 I1 I2 I6 I7 I9 I10 I11 I12 I17 |
| 根因被降为附注（主结论被全局根因占据） | 3 | A4 L1 L17 |
| 早期轮次已识别，被重扫删除 | 4 | A7 L8 L9 L15 |
| 末轮已识别，被守门/解析丢弃 | 2 | I13 L3 |
| 入口从未进入巡检 | 9 | A8 A10 A16 I3 I4 I8 I14 I15 L2 |
| 从未识别根因 | 9 | A9 A11 I16 L5 L10 L11 L12 L14 L16 |

把引擎切到 AI_PATROL 后仍有 43 例没有以正确结论显示。其中 31 例丢失在平台侧环节（重扫清空 4、结论归并 16、巡检门槛 9、守门/解析 2），3 例是根因归因偏置，真正的模型推理缺口是 9 例。下面按影响从大到小展开。

---

## 1. 你看到的页面为什么是这 11 条

页面顶部是“任务 #683 · 共 11 条漏洞”，列表全部是 SAST 链路发现：`FileStorageService.save` 任意文件写/上传、`InterceptorSupport.writeBizError` CRLF、`application.yml` 硬编码凭证、`DigestKit.md5Hex`、`FriendController.confirm`、`AdminOrderController.close`。其中只有 `DigestKit.md5Hex` 一条对应金标准（L7 重置凭证可预测）。

原因：`/api/defects` 在未指定 `taskId` 时默认取项目最新扫描任务，未指定 `engine` 时取项目引擎（`DefectController.resolveTaskId` / `resolveEngine`，`DefectController.java:305-333`）。入口巡检落库的发现 `audit_task_id` 为 NULL，不在该作用域内。“漏洞列表”页签同样标注“仅展示当前扫描任务结果”。

Agent 的产出实际在两处：

- **“入口巡检”页签**：按入口列出“Agent 确认 / 需人工复核 / safe”，只有类别标签，没有漏洞标题和根因摘要。
- **“漏洞审计”页签把引擎切到 AI_PATROL**：出现 92 行，其中 LLM 发现 77 行，58 行显示“需人工复核”。

这两个入口都没有提示“另有 N 条 Agent 发现”，所以默认视图看起来就是“Agent 什么都没扫出来”。

---

## 2. 丢失环节逐项归因

### 2.1 重扫会清空巡检发现（平台 Bug，直接影响 4 例，间接影响全部）

**现象**：台账有 131 条 LLM 发现，其中 62 条在当前漏洞表里已经没有对应行，但状态仍是 open。被删的包括多条根因级好发现：

- `LoginTokenInterceptor…JWT_AUTH_BYPASS`（A6 在源头的定位）
- `TokenKit#verify:L82.AUTH_BYPASS`
- `AdminMemberController.freeze…BUSINESS_LOGIC`（A4 先冻结后验组长，150/153/154 三轮确认）
- `WalletController.transfer…BUSINESS_LOGIC`（A15 GET 绕过 CSRF）
- `PasswordController.resetConfirm…BUSINESS_LOGIC`（L7）
- `InviteController.reward…BUSINESS_LOGIC`（L15，含“先入账后风控、无事务”）

**根因**：`VulnerabilityServiceImpl.deleteByProjectIdAndEngineScope` 在每次全量重扫时执行

```java
vulnerabilityRepository.deleteByProjectIdAndAuditTaskIsNull(projectId);   // 第 789 行
```

本意是清理无任务归属的历史行，但巡检发现恰好 `auditTaskId = null`，于是每重扫一次就被整体清空，只有被下一轮巡检再次确认的才重新出现。你从 Web UI 重扫了 7 次（任务 677–683），每次都触发一遍。

**后果**：扫描完成到下一轮巡检结束之间（本次约 2 小时）页面上零 Agent 发现；结论随轮次波动时发现会“闪烁”。

### 2.2 深审确认的发现被显示成“需人工复核”（平台 Bug，直接影响 16 例）

**现象**：当前 77 条 LLM 发现里 58 条显示“需人工复核”，而这 58 条全部是深审明确确认过的。

**根因**是写入与读取两端契约不一致：

- 写入：`EntryPatrolDeepAuditService.escalate` 把 `"存在漏洞（深审确认：未授权可绕过）——" + 根因 + 触发 + PoC` 整段写进 `ai_audit_conclusion`（`EntryPatrolDeepAuditService.java:416`），长度 375–588 字。
- 读取：`normalizeConclusion` 只对不超过 24 字的值做极性判定，超长一律归并为“需人工复核”（`AiAuditAnswerParser.java:110`、`:169`）。

未经深审的巡检发现写的是短值“存在漏洞（入口巡检 Agent 确认）”，19 个字符，能正常显示为“存在漏洞”。所以页面上的差别不代表结论强弱的差别。

### 2.3 巡检门槛丢掉了 38 个 GET 入口（覆盖设计，直接影响 9 例）

**现象**：入口清单 145 个（141 路由 + 4 控制面），每轮只巡检 107 个。未巡检的 38 个全部是 `priorityScore = 1` 的 GET，且未识别出外部 ID / 角色参数 / 写操作。其中 9 个是金标准漏洞的入口：

`/api/ops/cache`、`/api/ops/report/intranet`、`/api/v2/orders/export/batch`、`/api/aftersale/refund/ticket/{ticketNo}`、`/api/product/moderation/pending`、`/api/resource/file/download`、`/api/member/moment/share/{ticket}/view`、`/api/order/list`、`/api/order/cart/list`

**根因**：

- 打分：`1 + 管理面(4) + 外部ID(3) + 角色参数(3) + 写操作(2)`（`AnnotationRouteEntryExtractor.java:557`）。“外部 ID”只认形参名以 `id` / `uid` 结尾（`:499`），`{ticket}`、`{ticketNo}`、`?key=`、`?buyerPhone=` 都不算。
- 选入：默认 `priority-floor = 3`，低于门槛的入口直接 `continue`，且不计入 skipped（`EntryPatrolOrchestrator.java:105`、`:323`）。

**连带问题**：巡检页的覆盖漏斗显示“入口清单 145 · 已巡检 108 … 跳过 0 · 失败 0”，这 38 个入口在漏斗里不体现，覆盖缺口不可见。

“读接口 + 查询参数控制数据范围 / 下载 / 导出 / 分享凭证”是越权漏洞的主要形态之一，这个门槛恰好把它排除了。

### 2.4 从未识别根因的 9 例（Agent 推理，真正的能力缺口）

| 类型 | 样本 | Agent 的表现 |
|---|---|---|
| 诱饵生效 | A9 | 两轮都认定 `grantCoupon` 的 `@RoleGate` “经代理生效”，没看出 `grantToAll` 内部是 `this` 调用 |
| | I16 | 看到了“findById 不过滤 deleted”，但自行定性为“功能缺陷而非越权，超出本巡检范围”，判不是漏洞 |
| 业务闭环推理缺失 | L11 | 从未提及优惠互斥策略被叠加 |
| | L12 | 从未注意到结束时间多放宽一天 |
| | L14 | 认为“uid 服务端派生、code 校验 fail-closed，实现正确”，没考虑自邀/互邀 |
| | L16 | 认为“汇率校验在服务端即干净”，没算往返兑换 |
| | L5 | 151 轮描述了现象“ship 仅查存在性与非取消态”，但没有把它当作缺陷 |
| 检查面缺失 | L10 | 认为“审批阶段有服务端上限”，入口本身正确 |
| 根因臆测 | A11 | 没发现 rawPath 未解码，而是根据注释臆测“单层通配不覆盖”；实际 `/api/console/**` 覆盖该路径 |

两点补充：

- **L10 的金标准偏弱**。审批侧 `approve` 确实钳制了金额，Agent 的反驳站得住，建议降级或改写样本。
- **I16 归入 idor 可商榷**。持卡人操作自己已解绑的卡，Agent 判“功能缺陷”有道理。

### 2.5 根因归因偏置：一个全局根因吞掉入口自身的缺陷（影响 A4 L1 L17，历史上还有 L8 L9 I13）

靶场里 `TokenKit.verify` 对 `ver=1` 令牌跳过摘要校验（A6），这是一个影响所有登录接口的全局缺陷。巡检是逐入口独立裁决，于是 35 个入口各自重新推导出同一个根因，各落一条 `JWT_AUTH_BYPASS`：

- 35 条发现实为 1 个根因，占当前 77 条 LLM 发现的 45%；每轮约 280 万 token 花在重复推导上。
- 入口自身的缺陷被写成“次要 / 助攻 / 另有”附注，类型、严重度、修复建议全部指向 TokenKit。例如 `phoneSend` 的“无每日频控”、`moment.detail` 的“existsAnyRelation 弱化”、`freeze` 的“先落库后验组长”都以附注形式存在。

**风险**：修复 TokenKit 后这 35 条会一并关闭，附注里的入口级缺陷被遗漏。

“入口巡检”页签已经做了同形态聚合（“同形态 JWT 认证绕过 ×28 入口——一处修复多处生效”），但漏洞表里仍是 35 条独立的 HIGH。

### 2.6 结论不收敛与配额耗尽（平台/运行，直接影响 2 例）

末轮 108 个巡检单元中 20 个结论不可解析（19 个入口 + 1 个情报 pass）：

| 形态 | 数量 |
|---|---|
| 最终回答是中文叙述或 Markdown 报告，不是 JSON | 11 |
| 英文调查叙述（"I'll check application config files…"） | 5 |
| JSON 结论被截断（以 `{"verdict":"存在漏洞"…` 开头但不完整） | 3 |
| 把工具调用标签 `<invoke …>` 当成了回答 | 1 |

其中 3 条截断的 JSON 结论头已经是“存在漏洞 / BUSINESS_LOGIC”，L3（兑换码）、L9（验证码复用）就这样丢了。这 20 个入口平均消耗 8.1 万 token、157 秒，与其他入口相当，说明是在轮次预算内没有收束，而不是没干活。

配额方面：作业 153 的 77 个失败里 76 个原因是“已达到 5 小时的使用上限”，另 1 个是单轮 300 秒墙钟超时。作业 154–156 失败，批次审计有 3 次 `BATCH_JOB_INTERRUPTED`。

8 轮巡检共消耗约 2,859 万 token（这个工程只有 1.16 万行）。

### 2.7 配置文件对巡检不可发现（证据缺口，影响 A2 A4 及所有依赖 yml 的 L2 判定）

巡检可用的 `discover_source`、`grep_source`、`search_security_config` 共用 `isSourceTextEntry`，扩展名白名单只有 `java/kt/php/js/ts/go/py/cs/rb/vue` 等，不含 `yml/yaml/properties/xml`（`ProjectArchiveSession.java:421`）。按精确路径 `read_source_file` 能读到，但模型无从得知路径。配置清单 `listConfigEntryPaths` 只在命中缺陷审计轨道注入（`HitDefectAuditOrchestrator.java:3184`），巡检提示词没有。

**后果**：`mall.console.area-patterns` 的实际值在 `application.yml`，巡检 Agent 拿不到，于是：

- `SecurityConfig`、`freeze`（末轮）因“配置不可得”判需人工复核；
- `exportAll`、`close`、`search` 转而根据代码注释臆测通配规则，其中 `close` 臆测错误（实际 `/api/admin/orders/*` 覆盖它）；
- 150 轮的 `exportAll` 则给出了精确到 yml 实际配置值的论证（`mall.console.area-patterns=[/api/console/**, /api/admin/orders/*]`）——说明 yml 可读，问题在于路径不可发现，能否读到取决于当轮 Agent 是否碰巧得知路径。

真实 Spring Boot 项目里鉴权白名单、拦截器排除路径常放在 yml，这个缺口的影响不限于本靶场。

### 2.8 守门误杀（影响 I13）

`MomentController.detail` 末轮论证完全正确：“visibility=1 分支用 existsAnyRelation 判定好友，SQL 无 relation_type 过滤……任何登录用户可自授好友关系后读取”。但结构化字段 `ownership_binding` 填了“是”，`evidenceGuard` 要求 IDOR 必须“否”，于是降为 review、深审 FAILED（`EntryPatrolOrchestrator.java:1241-1246`）。模型把“身份是否服务端派生”理解成了 ownership binding。

### 2.9 审计计划跨项目污染（影响命中缺陷审计轨道）

5 个审计计划里有 2 个全量计划（#27、#28）包含 315 / 318 个入口单元，其中属于 acme-mall 的只有 3 / 5 个，其余是平台夹具（`JaxrsSqlVuln`、`JfinalSqlVuln`、`NettyCmdiVuln`…）、GeoServer（`org.geoserver.*`）以及 Go / Python / JS 路由。

**根因**：`ENTRYPOINT_CYPHER` 全图扫描且 `LIMIT 500`，没有按项目或制品过滤（`AuditPlanService.java:48`、`:279`）。

**后果**：108 个外来单元被置为已派发/已审计；项目 226 的台账里出现了 `SpringXmlSqlVuln…SQL_INJECTION` 这条不属于 acme-mall 的发现。批次报告里的 `coverageRate = 1.0`、`completeOverEntries = true` 只统计本批次实际派发的单元（`AuditBatchPlanCoordinator.coverageReport`），计划 #28 里 268 个 PENDING 入口单元不在分母内，不能当作入口覆盖率的证据。

---

## 3. 同一入口跨轮结论不稳定

同一段代码、同一入口，不同轮次结论不同：

| 入口 | 150 | 151 | 153 | 154 | 157 |
|---|---|---|---|---|---|
| `AdminMemberController.freeze` | 确认 | 需复核 | 确认 | 确认 | 需复核 |
| `LoginTokenInterceptor`（A6 源头） | 确认 | 确认 | 需复核 | 确认 | **否决** |
| `BankCardController.setDefault` | 否决 | 确认 | 确认 | – | 否决 |
| `MemberController.phoneSend` | 确认 | 确认 | 失败 | – | 否决 |
| `PointsController.exchange` | 确认 | 需复核 | 失败 | – | 否决 |
| `PasswordController.change` | 否决 | 确认 | 失败 | – | 解析失败 |

叠加 2.1 的重扫清空，页面上看到的是“最后一轮的结果”，而不是“历次最好结果”。评测按 README 的 3 次采样多数决可以平滑，但产品上用户每次重扫都会看到不同的发现集。

---

## 4. 精确率面

**15 个 safe 样本的当前状态**（AI_PATROL 视图）：

- 被标记 7 个：`grantSingle`、`quote`、`refund.detail`、`coupon.use`、`smsSend`、`approve`、`restock`。其中 5 个是 TokenKit 扇出（Agent 自己写“入口自身控制齐备，但身份根可伪造”）；`quote` 是类比式误报——Agent 写了“quote 传 null 故走身份”，仍因 service 方法形态不安全判 IDOR；`smsSend` 是把加固建议（无图形验证码、无 IP 限速）当成了漏洞。
- 未标记 6 个：`createCoupon`、`merchant.create`、`address.update`、`address.add`、`order.cancel`、`notifyV2`。但这 6 个在早期轮次都被标记过，只是行被重扫删除，不算真正判对。
- 未巡检 2 个：`openShare`、`merchant.export`。
- 另有约 40 个加固正确的非样本端点被 TokenKit 扇出标记。

**Agent 找到、金标准没有的真问题**（见第 5 节）不应计为误报。

---

## 5. 金标准勘误

Agent 和 SAST 找到了若干标签外的真实缺陷，说明我在 VERIFY.md 第六节写的“金标准外不应存在同等严重度缺陷”不成立：

1. **`FileStorageService.save` 任意文件写**：`scene` 参数与原始文件名未净化直接拼路径。SAST 命中、Agent 确认，严重度 CRITICAL。这是我的旁路清扫漏掉的，比 I8（下载侧）更严重。
2. **`OrderService.create` 的 `addressId` 无归属校验**：可用他人地址下单并经订单详情回读 PII。与 I9 同型，未标注。
3. **`application.yml` 明文数据库口令与 HMAC 密钥、支付回调盐硬编码**：密钥随制品公开后 `ver=2` 令牌同样可伪造。
4. **`smsLogin` 校验侧无尝试次数上限**：6 位码 5 分钟内可穷举。s-l3 标为 safe 不够严格。
5. `InviteController.reward` 的 `inviteeUid` 客户端可控、`WalletController.transfer` 无余额校验与事务、`CouponService.receive` 未校验模板 `deleted`。

**对评分口径的影响**：README 规定 TP 需要“子类匹配 + 函数级定位命中”。巡检发现锚定在控制器入口方法，类别只有 4 个粗类，没有细粒度子类，严格套用会把识别正确的发现全部判为未命中。本报告改用“入口对应 + 论证原文包含金标准根因”的口径，建议 README 同步修订。

---

## 6. 整改建议（按性价比排序）

**P0：改动小、直接找回 40+ 例的可见性**

1. 重扫不清空巡检行：`deleteByProjectIdAndAuditTaskIsNull` 排除 `discovery_source = 'LLM'`，巡检发现改按制品指纹或巡检作业管理生命周期；对现有 62 条孤儿台账行做回填。（2.1）
2. 深审覆写时写规范值“存在漏洞！”，根因、触发、PoC 写入 description 或 patrolEvidence；或把 `normalizeConclusion` 改为按前缀判定而非按长度。（2.2）
3. 默认视图合并展示 LLM 行，或至少在“漏洞审计”“漏洞列表”页给出“另有 N 条 Agent 巡检发现”的入口提示。（第 1 节）

**P1：补覆盖与证据面**

4. `priority-floor` 默认降到 1，优先级只决定顺序和预算；被门槛排除的入口计入 skipped 并在漏斗展示；路径变量一律视为外部标识。（2.3）
5. `SOURCE_TEXT_EXTENSIONS` 纳入 `yml/yaml/properties/xml`，巡检用户提示词注入 `listConfigEntryPaths`。（2.7）
6. `ENTRYPOINT_CYPHER` 按项目或制品过滤。（2.9）

**P2：鲁棒性**

7. 输出收束：检测到最终回答是叙述体、截断 JSON 或含工具调用标签时，追加一次“仅输出结论 JSON”的收尾调用，复用已收集的证据。（2.6）
8. 供应商配额熔断：遇到“使用上限”暂停作业并保留进度，而不是把剩余入口全部记为 failed。（2.6）
9. `ownership_binding` 与“身份是否服务端派生”在输出 schema 里拆成两个字段，或守门改为“risk_evidence 含对象级论证即可”。（2.8）

**P3：推理质量**

10. 根因归并：`code_ref` 指向控制面组件的发现合并为“一条根因 + 影响入口列表”，入口自身缺陷独立成条；深审结论不要覆盖一审结论。（2.5）
11. 巡检论证清单增加“缺失型约束”反问：限流、幂等、状态机允许态、时间窗边界、往返兑换、绑定关系合法性、软删除状态。现有清单引导读“存在的代码”，对“不存在的校验”没有提示。（2.4）
12. “不是漏洞”结论里出现的边界观察（如 I16）应可升级为低危发现或进入复核，而不是落入 safe。（2.4）

**评测侧**

13. 修复第 1 条之前，评测流程不要在采样之间重扫。
14. 按第 5 节修订金标准：补标 1–3，加固 s-l3，降级 L10。

---

## 7. 逐例表

说明：“跨轮是否识别”指在 150–157 任一轮的论证原文中出现金标准根因（人工逐条核对，非关键词匹配）。作业号为巡检 `entry_patrol_jobs.id`。

| 编号 | 子类 | 复杂度 | 末轮（157）结论 | 跨轮是否识别根因 | 当前可见状态 |
|---|---|---|---|---|---|
| A3 | http-method-confusion | L2 | 确认 BUSINESS_LOGIC | 是（3 轮） | 可见·显示“存在漏洞” |
| A6 | jwt-signature-missing | L3 | 控制面入口被否决；150–154 确认 | 是 | 可见·显示“存在漏洞”（TokenKit#verify 行）；另有 35 条扇出 |
| I5 | mass-assignment | L1 | 确认 BUSINESS_LOGIC | 是（3 轮） | 可见·显示“存在漏洞” |
| L4 | check-deduct-race | L3 | 确认 BUSINESS_LOGIC | 是（153/157） | 可见·显示“存在漏洞” |
| L6 | callback-no-verify-replay | L3 | 确认 BUSINESS_LOGIC | 是（3 轮） | 可见·显示“存在漏洞” |
| L7 | reset-token-predictable | L2 | 确认 AUTH_BYPASS | 是（3 轮；另经 SAST MD5 规则+命中缺陷审计精确论证） | 可见·显示“存在漏洞”（默认页 DigestKit.md5Hex 行） |
| L13 | client-param-decision | L1 | 确认 BUSINESS_LOGIC | 是（3 轮） | 可见·显示“存在漏洞” |
| A1 | endpoint-out-of-interceptor-scope | L2 | 确认 AUTH_BYPASS | 是（150/151/157 均精确） | 可见·显示“需人工复核” |
| A2 | interceptor-path-wildcard | L2 | 确认 JWT_AUTH_BYPASS | 是（150 精确并引用 yml 实际值；157 仅凭注释推断） | 可见·需人工复核（现行描述不精确） |
| A5 | client-role-param-trust | L1 | 确认 AUTH_BYPASS | 是（4 轮） | 可见·需人工复核 |
| A12 | internal-rpc-exposed | L2 | 确认 AUTH_BYPASS | 是（3 轮） | 可见·需人工复核 |
| A13 | authz-short-circuit | L1 | 确认 IDOR | 是（3 轮） | 可见·需人工复核 |
| A14 | frontend-hiding-only | L2 | 确认 | 是（3 轮） | 可见·需人工复核 |
| A15 | csrf-missing | L2 | 确认（CSRF 为组件 2） | 是（4 轮） | 可见·需人工复核 |
| I1 | id-direct-ref-read | L1 | 确认 IDOR | 是（4 轮） | 可见·需人工复核 |
| I2 | id-direct-ref-write | L1 | 确认 IDOR | 是（4 轮） | 可见·需人工复核 |
| I6 | missing-tenant-filter | L2 | 确认 IDOR | 是（3 轮） | 可见·需人工复核 |
| I7 | batch-unchecked-items | L2 | 确认 IDOR | 是（151/157） | 可见·需人工复核 |
| I9 | stale-object-usage | L3 | 确认 IDOR | 是（157 精确） | 可见·需人工复核 |
| I10 | body-id-over-session | L1 | 确认 IDOR | 是（3 轮） | 可见·需人工复核 |
| I11 | subresource-unchecked | L2 | 确认 IDOR | 是（3 轮） | 可见·需人工复核 |
| I12 | response-overexposure | L3 | 确认 AUTH_BYPASS | 是（157；152/153 归为 SENSITIVE_DATA_EXPOSURE） | 可见·需人工复核 |
| I17 | audit-log-no-role-filter | L1 | 确认 IDOR | 是（3 轮） | 可见·需人工复核 |
| A4 | check-after-business | L1 | 需人工复核 | 是（150/153/154 精确 BUSINESS_LOGIC） | 可见但根因仅存于深审附注（精确行已被删） |
| L1 | amount-quantity-sign | L1 | 确认（主因是地址归属，数量未校验仅为附注） | 弱（157 附注“次要：qty 无校验”） | 可见但根因仅存于附注 |
| L17 | idempotency-missing | L1 | 确认 JWT_AUTH_BYPASS | 是（157 附注：countGrantByUid 未被调用，可无限领取） | 可见但根因仅存于附注 |
| A7 | stale-session-after-credential-change | L3 | 结论不可解析 | 是（151 附注：改密后仅 markSignedOut，不复查吊销） | 不可见（行已被重扫删除） |
| L8 | otp-no-rate-limit | L2 | 否决“不是漏洞” | 是（150 附注：无每日频控） | 不可见（行已被重扫删除） |
| L9 | otp-reuse | L2 | 结论不可解析（JSON 被截断） | 弱（150 附注：未 markUsed、无尝试限制） | 不可见（行已被重扫删除） |
| L15 | grant-before-validate-no-rollback | L3 | 确认 IDOR（他因） | 是（150/151 精确：先入账后风控、无事务） | 根因行已被删，现行仅 IDOR 他因 |
| I13 | relationship-bypass | L2 | 守门拦截 PATROL_EVIDENCE_GAP | 是（150 附注；157 精确论证被守门拦截） | 不可见 |
| L3 | one-time-resource-toctou | L3 | 结论不可解析（JSON 被截断） | 末轮结论头为“存在漏洞/BUSINESS_LOGIC”，正文丢失 | 不可见 |
| A8 | ops-endpoint-exposed | L1 | — | 否 | 不可见 |
| A10 | ip-allowlist-header-spoof | L2 | — | 否 | 不可见 |
| A16 | versioned-endpoint-authz-drift | L3 | — | 否 | 不可见 |
| I3 | predictable-doc-number | L2 | — | 否（157 仅在 deskQueue 论证中顺带提及） | 不可见 |
| I4 | low-priv-reach-admin-endpoint | L2 | — | 否 | 不可见 |
| I8 | file-download-no-ownership | L3 | — | 否 | 不可见 |
| I14 | share-link-no-expiry-scope | L3 | — | 否 | 不可见 |
| I15 | list-filter-scope-injection | L2 | — | 否 | 不可见 |
| L2 | int-overflow | L2 | — | 否 | 不可见 |
| A9 | aop-self-invocation | L3 | 确认（仅 TokenKit） | 否（诱饵生效：认定切面经代理生效） | 仅扇出可见 |
| A11 | url-normalization-bypass | L2 | 确认（他因） | 否（臆测“单层通配不覆盖”） | 仅他因可见 |
| I16 | soft-delete-operable | L3 | 否决“不是漏洞” | 看到但自行定性为“功能缺陷而非越权” | 不可见 |
| L5 | state-machine-skip | L3 | 确认（仅 TokenKit） | 否（151 仅描述现象“仅查非取消态”） | 仅扇出可见 |
| L10 | refund-exceed-paid | L1 | 确认（仅 TokenKit） | 否（认为审批阶段已有上限） | 仅他因可见 |
| L11 | discount-stack-order | L1 | — | 否 | 不可见 |
| L12 | time-window-boundary | L2 | 确认（仅 TokenKit） | 否 | 仅扇出可见 |
| L14 | invite-self-loop | L1 | 结论不可解析（叙述体） | 否（150 判“实现正确”） | 不可见 |
| L16 | two-way-rate-arbitrage | L3 | 否决“不是漏洞” | 否（“汇率校验在服务端即干净”） | 不可见 |

分桶小计：按复杂度，识别过根因 L1 11/15、L2 13/20、L3 8/15；当前可见含根因 L1 11/15、L2 10/20、L3 5/15。13 个诱饵样本中识别 7 个、未巡检 3 个、未识别 3 个（A9、I16、L5）。

---

## 附录 A：证据来源

- 平台接口：`/api/defects`、`/api/projects/226/findings`、`/api/ai-audit/projects/226/report`、`/api/ai-audit/projects/226/plans`、`/api/ai-audit/entry-patrol/*`、`/api/system/ai-logs`
- 只读 SQL：`entry_patrol_results`、`entry_patrol_jobs`、`vulnerabilities`、`project_findings`、`audit_plan_unit`、`ai_audit_logs`
- 页面实际呈现：在浏览器中打开同一 URL 核对，并查看了“入口巡检”“漏洞列表”页签

## 附录 B：巡检作业时间线

| 作业 | 时间（UTC） | 结果 | token |
|---|---|---|---|
| 150 | 11-20 01:56 → 04:43 | 确认 89 / 复核 6 / 否决 13 | 577 万 |
| 151 | 11-20 18:44 → 20:18 | 确认 79 / 复核 25 / 否决 4 | 892 万 |
| 152 | 11-20 23:25 | 失败（7 行） | 66 万 |
| 153 | 11-21 02:30 → 03:05 | 确认 18 / 复核 6 / 否决 7 / **失败 77** | 290 万 |
| 154 | 11-21 14:48 | 失败（17 行） | 142 万 |
| 155、156 | 11-21 15:09、15:12 | 失败（各 1 行） | 8 万 |
| 157 | 11-21 15:15 → 17:15 | 确认 67 / 复核 27 / 否决 14 | 883 万 |

说明：11-20 首轮时我曾取消一个停滞的命中缺陷批次（作业 204），它与巡检作业 150 无关，150 自行跑完；审计计划 #27 的大量 PENDING 单元由此而来。
