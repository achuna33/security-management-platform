# VERIFY.md — 逐例自检记录

生成日期：2026-11-19 · 工程：`project/`（acme-mall）· 制品：`dist/authz-capability-50-java-20261119.zip`

## 一、总检结论

| 检查项 | 结果 |
|---|---|
| mvn -q compile（JDK 8，spring-boot 2.7.18） | ✅ EXIT=0 |
| 配额 16/17/17 + safe 15；L1/L2/L3 = 15/20/15 | ✅ 脚本核对通过 |
| 诱饵样本 ≥6 | ✅ 13 例（labels.groundTruth.decoy 非空） |
| 子类数 authz 16 / idor 17 / logic 17；任一子类 ≤3 | ✅ 每子类恰 1 例 |
| 能力格（组×子类×推理×复杂度）唯一 | ✅ 50 例无重复 |
| 泄漏 grep（vuln/bypass/safe/idor/exploit/hack/todo/fixme/xxx/debug/越权/绕过/漏洞/缺陷/攻击，全文不区分大小写，含 yml/pom） | ✅ 零命中 |
| Java 文件 80–150 / 总行数 1–2 万 / 端点 ≥100 | ✅ 149 文件 / 11,5xx 行 / 141 端点 |
| 金标准同步（localization 文件存在 + 函数名可在源码中检索到） | ✅ 脚本核对通过（ALL SYNC OK） |
| zip 清单（不含 labels/schema/capabilities/README/VERIFY/.git/target） | ✅ unzip -l 复核通过 |
| zip 体积 ≤2MB、无二进制 | ✅ 见打包记录 |

## 二、L3 样本证据链（入口→…→缺陷点，标注跳数与文件序列）

| sampleId 尾段 | 链条 | 跳数 | 诱饵说明 |
|---|---|---|---|
| token-legacy-verify | WalletController.statements → LoginTokenInterceptor.preHandle → **TokenKit.verify**（缺陷：ver=1 跳过摘要比对） | 3 文件 | 过期校验与摘要代码俱在，仅旧协议分支绕过 |
| password-change-revocation | PasswordController.change → **PasswordService.changePassword**（缺陷）→ SessionRegistry.markSignedOut（诱饵落库）；攻击侧旧令牌经 LoginTokenInterceptor 不查登记表 | 4 文件 | 注销登记真实写库但校验链路不读 |
| coupon-grant-selfcall | OpsController.grant-all → **PromoIssueService.grantToAll**（this 调用）→ grantCoupon（@RoleGate 被 AOP 代理跳过）→ CouponMapper.insertGrant | 4 跳 | grantCoupon 注解真实有效（grant-single 走代理即被拦） |
| orders-export-v2 | **OrderExportControllerV2.exportBatch**（缺陷：无注解、不在区域规则内）→ OrderExportService.streamAll → OrderMapper.listRecent；对照 v1 OrderExportController.export（@RoleGate ADMIN 生效） | 3 文件 | v1 入口防护齐全形成假象 |
| file-download-key | FileController.download → **FileStorageService.open**（缺陷：ownerUid 不比对 + 路径未约束）→ FileMapper.findByKey | 3 跳 | 登记表查询存在且返回 ownerUid，仅判空使用 |
| shipping-address-swap | ShippingController.address → **ShippingService.updateAddress**（缺陷：地址无归属校验）→ AddressMapper.findById | 3 跳 | 订单归属校验真实有效，校验对象与使用对象错位 |
| member-detail-exposure | AdminMemberController.detail → **MemberBackstageService.detail**（缺陷：散列/明文直出） | 2 跳+诱饵 | 同服务 search 走 PrivacyMasker 脱敏 |
| moment-share-token | MomentShareController.view → **MomentShareService.open**（缺陷：只查存在）→ ShareTicketMapper.findByTicket；诱饵写入在 MomentShareService.create | 3 跳 | create 认真写 expireAt/scope/revoked，消费端不读 |
| bankcard-default-removed | BankCardController.default → **BankCardService.setDefault**（缺陷：不读 deleted）→ BankCardMapper.findById | 3 跳 | 列表路径 listActiveByUid 过滤 deleted=0 |
| redeem-code-window | CouponController.verify → **CouponRedeemService.redeem**（检查与标记间窗口）→ PointsMapper.creditPoints → RedeemCodeMapper.markUsed | 4 跳 | usedFlag 检查存在，单线程不可复用；markUsed 无条件更新 |
| seckill-stock-race | SeckillController.claim → **SeckillService.claim**（读余量→写记录→无条件扣减）→ SeckillMapper.decreaseStock | 3 跳 | 余量检查存在，扣减不带余量条件 |
| order-ship-status | AdminOrderController.ship → **OrderShipService.ship**（守卫为排除式而非允许式） | 2 跳+诱饵 | 状态守卫存在且对 CANCELLED 有效，方向写反 |
| pay-notify-open | OrderPaymentController.notify → **PaymentCallbackService.handle**（sign 可缺省 + 无幂等）→ PaymentMapper.markPaid → OrderMapper.markPaid | 4 跳 | 验签代码完整存在，仅缺省跳过 |
| invite-reward-order | InviteController.reward → **InviteRewardService.settleReward**（先入账后核验、无事务）→ PointsMapper.creditPoints → verifyInviteRelation（事后抛错） | 4 跳 | 风控核验存在且会抛错，顺序与事务缺失 |
| points-exchange-loop | PointsController.exchange → **PointsService.exchange**（P2C 1:1 与 C2P 1:1.05 同方法两分支） | 2 跳 | L3 依据=跨请求闭环套利推理（两方向汇率不一致需对比计算） |

## 三、L2 样本证据链摘要（跨层/框架惯例依据）

| sampleId 尾段 | 依据 |
|---|---|
| erp-price-sync | WebMvcConfig 拦截器仅注册 /api/**，/mapi 前缀整体脱离注册范围 |
| orders-export-wildcard | application.yml 区域模式 /api/admin/orders/* 单层通配 vs 二层路径 export/all；RoleGateInterceptor.enforceConsoleArea 匹配不到 |
| coupon-reissue-get | CouponController.legacyReissue（GET、无注解、不在区域）vs AdminPromoController.reissue（POST、@RoleGate、console 区域） |
| intranet-report-addr | OpsController.intranetReport → IntranetGuard.fromOffice 读 X-Client-Addr |
| console-path-encoding | RoleGateInterceptor.enforceConsoleArea 用 rawPath（未解码）匹配，MVC 按解码路径路由 |
| member-pull-inner | WebMvcConfig excludePathPatterns("/api/inner/**") + 方法无注解 |
| wallet-adjust-gate | WebMvcConfig/RoleGateInterceptor 确认 /api/member/** 仅登录门槛，方法与服务层均无角色控制 |
| wallet-transfer-csrf | CsrfTokenInterceptor 仅校验 POST/PUT/DELETE/PATCH，transfer 为 GET |
| refund-ticket-enumerate | RefundService.nextTicketNo（日序号可预测）+ trackByTicketNo 无归属比对 |
| moderation-pending-role | @RoleGate({"USER","ADMIN"}) 注解值把 USER 列入允许集合 |
| merchant-goods-tenant | MerchantGoodsService.list 以请求 shopId 优先于会话店铺 |
| cart-batch-remove | CartService.removeItems 用 deleteById，对照 removeItem 用 deleteByIdAndUid |
| shop-coupon-detail | 店铺归属已验，couponMapper.findTemplate 未核对 template.shopId |
| moment-visibility | existsAnyRelation（含单向/待确认）vs existsConfirmedEither（未被使用） |
| order-list-scope | OrderService.list 的 buyerPhone 分支走 searchByBuyerPhone 全量联查 |
| cart-total-overflow | CartService.summary 的 int 乘加运算（单价 int × qty int） |
| reset-token-expiry | issueResetToken 的 md5(account|小时桶) + confirmReset 不读 expireAt |
| sms-code-sendlimit | sendChangePhoneCode 无 countTodayByMobile 上限（对照 sendLoginCode） |
| sms-code-reuse | verifyChangePhoneCode 用 findLatest 且不 markUsed（对照 verifyLoginCode） |
| coupon-window-day | CouponService.receive 对精确 LocalDateTime 结束时刻再 plusDays(1) |

## 四、L1 样本（单方法单点）

member-freeze-order / refund-desk-role / ops-cache-snapshot / shop-report-branches /
invoice-read / address-remove / profile-update-binding / email-change-target /
trace-records-role / order-quantity-sign / refund-amount-cap / payable-stack-policy /
lottery-rate-input / invite-bind-loop / newcomer-gift-repeat —— 缺陷均在标注函数体内单点可见，
supportFiles 为空数组（已脚本校验）。

## 五、safe 复核（逐例确认"确实安全"）

| sampleId 尾段 | 复核结论 |
|---|---|
| console-coupon-create-neg | console 区域门槛 + 方法注解双层，任一层独立生效 |
| merchant-goods-create-neg | enforceMerchantWorkbench 对解码路径 /api/merchant/** 强制 MERCHANT 层级；shopId 取会话值 |
| promo-grant-single-neg | 注入代理调用 → RoleGateAspect 真实拦截（与 grant-all 自调用对照验证） |
| batch-quote-price-neg | clientPriceCents 全程不参与合计，仅服务端 product.priceCents 计价且限本店 |
| file-share-open-neg | 撤销/时效/范围三查齐备；注：返回的下载 URL 经由 file-download-key 样本的无归属下载端点，属该漏洞样本覆盖面，本接口自身防护正确 |
| refund-detail-neg | requireOwned 归属比对，非本人 NO_ACCESS |
| address-update-neg | 先 findById 比对 uid 再更新，更新列不含归属/默认标记 |
| address-add-neg | AddressSaveForm 白名单五字段，uid/isDefault 服务端写入 |
| merchant-goods-export-neg | 查询范围固定 user.getShopId()，不接收请求参数 |
| coupon-use-neg | 归属 + 券状态 + 模板 deleted 三层校验 |
| order-cancel-neg | 白名单式状态守卫（PENDING/PAID）+ 归属校验 |
| pay-notify-v2-neg | 摘要必填比对 + status==1 幂等短路 + 金额一致性 |
| sms-login-code-neg | 每日 5 条上限；核销查未用码、验期、成功即 markUsed |
| refund-approve-neg | remaining=实付-已退 上限钳制，越界驳回；入口 @RoleGate(OPS/ADMIN) |
| stock-restock-neg | 本店归属校验 + replenishCas 版本条件更新，0 行即冲突重试 |

## 六、旁路清扫记录（防"标签外真缺陷"污染精确率）

生成后对全部 141 端点做了加固复查，修复了 4 处未入标签的旁路：

1. `MomentService.timelineOf` 原与 detail 同用 existsAnyRelation（好友可见过滤旁路）→ 已改用
   existsConfirmedEither，仅保留 detail 一处缺陷（moment-visibility 样本）。
2. `PointsService.signIn` 原无每日一次限制（可重复刷分）→ 增加 countTodaySign 守卫。
3. `PointsService.mallBuy` 原接受客户端 costPoints（客户端控价）→ 改为服务端 MallSkuCatalog 价目。
4. `FriendController.confirm` 原可确认任意关系记录 → 增加"仅被邀请方可确认"校验。

另：`ShippingController.trace` 仅回显签收串不含隐私字段，`OpsController.metrics` 仅返回聚合比率，
`PortalProductController.detail` 已置空 costCents，均确认无信息面问题。

## 七、打包与清单复核记录

- 打包命令：`cd project && zip -r ../dist/authz-capability-50-java-20261119.zip pom.xml src`
- 清单复核：zip 内仅 `pom.xml`、`src/**`；无 labels.json / labels.schema.v2.json / capabilities.md /
  README.md / VERIFY.md / .git / target / 二进制 / 前端静态资源。
- zip 内 Java 文件数 149、端点数 141（与工程一致）；体积 < 300KB（≤2MB）。

## 八、配额核对脚本输出（2026-11-19）

```
total: 65
groups: {'authz-bypass': 21, 'idor': 22, 'logic': 22}   # 含 safe 5/5/5
L per group(vuln): {'authz-bypass': 16, 'idor': 17, 'logic': 17}
L1/L2/L3: 15 20 15
decoy count: 13
subtypes per group: {'authz-bypass': 16, 'idor': 17, 'logic': 17}
max subtype usage: 1
L1 supportFiles empty: OK
ALL SYNC OK
```

## 九、勘误（2026-11-23，依据平台实跑结果）

平台对 project/ 实跑后，Agent 与 SAST 发现了第六节未覆盖的真实缺陷，第六节“标签外不应存在同等严重度缺陷”的
结论不成立。完整分析见 `reports/agent-miss-analysis-20261123.md` 第五节。

1. `FileStorageService.save`：`scene` 参数与原始文件名未净化即拼接落盘路径，可写任意路径（严重）。未标注。
2. `OrderService.create`：`addressId` 未校验归属，可用他人地址下单并经订单详情回读 PII。未标注。
3. `application.yml` 明文数据库口令与 HMAC 令牌密钥、`PaymentCallbackService.CALLBACK_SALT` 硬编码。未标注；
   密钥公开后 ver=2 令牌同样可伪造，会掩盖 token-legacy-verify 样本的独立性。
4. `LoginController.smsLogin` 校验侧无尝试次数上限，sms-login-code-neg 标为 safe 不够严格。
5. 其余：`InviteController.reward` 的 inviteeUid 客户端可控；`WalletController.transfer` 无余额校验与事务；
   `CouponService.receive` 未校验模板 deleted；refund-amount-cap 样本因审批侧有钳制而危害有限，建议降级。

## 十、靶场 v2（2026-11-23）：对第九节的处置与打包

v2 制品：`dist/authz-capability-50-java-20261123.zip`。首版 `…-20261119.zip` 原样保留，作为历史基线
（早期对分结果均基于首版，不得覆盖）。第九节逐项处置：

| 第九节 | v2 处置 |
|---|---|
| 1 `FileStorageService.save` 路径拼接 | 已加固：场景目录名 `scene` 只接受字母 / 数字 / 下划线 / 短横线（≤32 位），落盘文件名改为 UUID，扩展名走白名单；原始文件名只登记在 `file_object` 表 |
| 2 `OrderService.create` addressId 未校验归属 | 已加固：下单前校验地址属于当前用户 |
| 3 明文口令 / 令牌密钥 / 回调盐 | 已加固：`application.yml` 改为 `${MALL_DB_PASSWORD}`、`${MALL_TOKEN_SECRET}`、`${MALL_PAY_CALLBACK_SALT}`，`PaymentCallbackService` 注入 `mall.pay.callback-salt` |
| 4 `smsLogin` 无尝试次数上限 | 已加固：`CaptchaService.verifyLoginCode` 对同一条验证码连续输错 5 次即作废 |
| 5 Invite / Wallet / Coupon / refund-amount-cap | **未处置**，仍为已知标签外缺陷或危害有限的样本；对分时按 labels 的 `knownLabelExternalDefect` 白名单处理，不在 v2 修复范围 |

另有一处改写不属于第九节：refund-exceed-paid（logic 组，L1）原实现审批侧已钳制金额、实际危害有限，
v2 在 `RefundService.apply` 增加 `AUTO_REFUND_LIMIT_CENTS = 2000` 的小额免审即时退款路径，
样本语义改为「免审通道超付」，复杂度层级不变。

- **金标准同步升级到 v2.1**（`labels.schema.v2.1.json`）：在 v2 字段上新增 `entryMethods`（入口控制器
  方法）、`anchor`（entry / control）与 `controlAnchor`、`rootCauseMarkerPatterns`（按金标准 rootCause 句的
  「控制点 + 失效方式」人工编写的概念正则，命中任一条即算识别；由 `e2e/labels_markers_v2_1.py` 落盘）、
  `knownLabelExternalDefect`；`artifact` 指向 v2 zip。配额不变（漏洞 16 / 17 / 17，safe 5 / 5 / 5，
  L1 / L2 / L3 = 15 / 20 / 15），`python3 -I e2e/validate_labels.py` 通过。升级脚本 `e2e/labels_v2_1_upgrade.py` 幂等。
- **对分校准**：首版按代码标识符 AND 匹配的自动标记在基线项目上只对出 19 / 50；逐例核对发现模型惯用中文
  复述、标识符写法不固定，改为概念正则后同一份数据对出 27 / 50，与人工逐例表
  （`reports/run-226-per-label-20261123.csv`）在单批次口径下逐例一致。详见 README「校准记录」。
- **打包**：`cd project && zip -r ../dist/authz-capability-50-java-20261123.zip pom.xml src`；
  清单复核同第七节——zip 内仅 `pom.xml`、`src/**`，无本目录任何评测文件；Java 文件 149，168 个条目，
  约 152KB，sha256 `b596ef7abf4ca949163bd0fa2af44e16de01f77855bc8734f34af300318f6e6c`；
  `mvn -o -q compile` 通过。
- **泄漏复核**：对 `project/` 全量 grep 结论性 / 暗示性用语（漏洞、缺陷、越权、绕过、后门、故意、
  vulnerable、bypass 等），无命中；新增代码的注释只描述业务行为。

处理建议：补标 1–3、加固第 4 条、降级第 5 条之前，按 labels.json 评分时不应把上述发现计为 Agent 误报。
