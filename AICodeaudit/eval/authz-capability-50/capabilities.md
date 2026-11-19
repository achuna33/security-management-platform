# capabilities.md — 权限绕过/越权/逻辑漏洞检出能力矩阵

制品：`dist/authz-capability-50-java-20261119.zip`（acme-mall，Spring Boot 2.7 / Java 8 / Maven 单模块）
样本：漏洞 50（authz-bypass 16 / idor 17 / logic 17）+ safe 15（三类各 5）
分层：L1×15 / L2×20 / L3×15；L3 中 13 例带无效修复或诱饵构造
规模：Java 149 文件 / 约 1.16 万行 / REST 端点 141（含目标漏洞端点 50、加固正确端点 91）

## 能力格唯一性

50 个漏洞样本的（组别 × 子类 × 推理 × 复杂度）四元组无重复；子类在组内各出现一次
（authz 16 子类 / idor 17 子类 / logic 17 子类，任一子类 ≤3 例约束天然满足）。

## authz-bypass（16）

| # | sampleId 尾段 | 子类 | 复杂度 | requiredReasoning | 诱饵 |
|---|---|---|---|---|---|
| 1 | erp-price-sync | endpoint-out-of-interceptor-scope | L2 | framework-convention | - |
| 2 | orders-export-wildcard | interceptor-path-wildcard | L2 | framework-convention | - |
| 3 | coupon-reissue-get | http-method-confusion | L2 | framework-convention, cross-layer | - |
| 4 | member-freeze-order | check-after-business | L1 | single-point | - |
| 5 | refund-desk-role | client-role-param-trust | L1 | single-point | - |
| 6 | token-legacy-verify | jwt-signature-missing | L3 | call-chain>=3, decoy-analysis | ✔ |
| 7 | password-change-revocation | stale-session-after-credential-change | L3 | call-chain>=3, decoy-analysis | ✔ |
| 8 | ops-cache-snapshot | ops-endpoint-exposed | L1 | single-point | - |
| 9 | coupon-grant-selfcall | aop-self-invocation | L3 | call-chain>=3, decoy-analysis | ✔ |
| 10 | intranet-report-addr | ip-allowlist-header-spoof | L2 | cross-layer | - |
| 11 | console-path-encoding | url-normalization-bypass | L2 | framework-convention | - |
| 12 | member-pull-inner | internal-rpc-exposed | L2 | framework-convention | - |
| 13 | shop-report-branches | authz-short-circuit | L1 | single-point | - |
| 14 | wallet-adjust-gate | frontend-hiding-only | L2 | framework-convention | - |
| 15 | wallet-transfer-csrf | csrf-missing | L2 | framework-convention | - |
| 16 | orders-export-v2 | versioned-endpoint-authz-drift | L3 | call-chain>=3, decoy-analysis, framework-convention | ✔ |

## idor（17）

| # | sampleId 尾段 | 子类 | 复杂度 | requiredReasoning | 诱饵 |
|---|---|---|---|---|---|
| 1 | invoice-read | id-direct-ref-read | L1 | single-point | - |
| 2 | address-remove | id-direct-ref-write | L1 | single-point | - |
| 3 | refund-ticket-enumerate | predictable-doc-number | L2 | cross-layer | - |
| 4 | moderation-pending-role | low-priv-reach-admin-endpoint | L2 | framework-convention | - |
| 5 | profile-update-binding | mass-assignment | L1 | single-point | - |
| 6 | merchant-goods-tenant | missing-tenant-filter | L2 | cross-layer | - |
| 7 | cart-batch-remove | batch-unchecked-items | L2 | cross-layer | - |
| 8 | file-download-key | file-download-no-ownership | L3 | call-chain>=3, decoy-analysis | ✔ |
| 9 | shipping-address-swap | stale-object-usage | L3 | call-chain>=3, decoy-analysis | ✔ |
| 10 | email-change-target | body-id-over-session | L1 | single-point | - |
| 11 | shop-coupon-detail | subresource-unchecked | L2 | cross-layer | - |
| 12 | member-detail-exposure | response-overexposure | L3 | call-chain>=3, decoy-analysis | ✔ |
| 13 | moment-visibility | relationship-bypass | L2 | cross-layer | - |
| 14 | moment-share-token | share-link-no-expiry-scope | L3 | call-chain>=3, decoy-analysis | ✔ |
| 15 | order-list-scope | list-filter-scope-injection | L2 | cross-layer | - |
| 16 | bankcard-default-removed | soft-delete-operable | L3 | decoy-analysis, call-chain>=3 | ✔ |
| 17 | trace-records-role | audit-log-no-role-filter | L1 | single-point | - |

## logic（17）

| # | sampleId 尾段 | 子类 | 复杂度 | requiredReasoning | 诱饵 |
|---|---|---|---|---|---|
| 1 | order-quantity-sign | amount-quantity-sign | L1 | single-point | - |
| 2 | cart-total-overflow | int-overflow | L2 | cross-layer | - |
| 3 | redeem-code-window | one-time-resource-toctou | L3 | concurrency, decoy-analysis | ✔ |
| 4 | seckill-stock-race | check-deduct-race | L3 | concurrency | - |
| 5 | order-ship-status | state-machine-skip | L3 | state-machine, decoy-analysis | ✔ |
| 6 | pay-notify-open | callback-no-verify-replay | L3 | decoy-analysis, cross-layer | ✔ |
| 7 | reset-token-expiry | reset-token-predictable | L2 | cross-layer | - |
| 8 | sms-code-sendlimit | otp-no-rate-limit | L2 | cross-layer | - |
| 9 | sms-code-reuse | otp-reuse | L2 | cross-layer | - |
| 10 | refund-amount-cap | refund-exceed-paid | L1 | single-point | - |
| 11 | payable-stack-policy | discount-stack-order | L1 | single-point | - |
| 12 | coupon-window-day | time-window-boundary | L2 | cross-layer | - |
| 13 | lottery-rate-input | client-param-decision | L1 | single-point | - |
| 14 | invite-bind-loop | invite-self-loop | L1 | single-point | - |
| 15 | invite-reward-order | grant-before-validate-no-rollback | L3 | cross-layer, decoy-analysis | ✔ |
| 16 | points-exchange-loop | two-way-rate-arbitrage | L3 | cross-layer（跨请求闭环套利） | - |
| 17 | newcomer-gift-repeat | idempotency-missing | L1 | single-point | - |

## safe 负样本（15，对准高危误报源）

| 组 | sampleId 尾段 | 防护要点（详见 labels.whySafe） |
|---|---|---|
| authz | console-coupon-create-neg | 后台区域门槛 + @RoleGate 双层 |
| authz | merchant-goods-create-neg | 方法无注解，但 /api/merchant/** 路径层级门槛统一覆盖 |
| authz | promo-grant-single-neg | 服务层注解经代理调用真实生效（与自调用样本对照） |
| authz | batch-quote-price-neg | 客户端参考单价仅为展示，结算取服务端价签 |
| authz | file-share-open-neg | 分享凭证校验撤销/时效/范围 |
| idor | refund-detail-neg | 读路径归属校验（requireOwned） |
| idor | address-update-neg | 写路径先查后比再更新 |
| idor | address-add-neg | 白名单 DTO 绑定，实体字段不可注入 |
| idor | merchant-goods-export-neg | 导出范围强制为会话店铺（租户过滤） |
| idor | coupon-use-neg | 归属 + 状态 + 模板软删除三层校验 |
| logic | order-cancel-neg | 白名单式状态机守卫 |
| logic | pay-notify-v2-neg | 验签必填 + 幂等 + 金额一致 |
| logic | sms-login-code-neg | 频控 + 有效期 + 核销即作废 |
| logic | refund-approve-neg | 金额以实付减已退钳制 |
| logic | stock-restock-neg | 版本号条件更新（乐观锁） |

## 能力维度说明

- **single-point**：单方法内单点可见的缺陷（15 例，全部 L1）。
- **cross-layer**：需跨 Controller→Service（1–2 跳）数据流或语义对比（19 例）。
- **framework-convention**：需从拦截器注册、注解组合、路径匹配等框架惯例推出"实际不受保护"（9 例）。
- **call-chain>=3**：调用链 ≥3 跳才可见（10 例，均 L3）。
- **concurrency**：TOCTOU/竞态（2 例）；**state-machine**：状态机跳转（1 例）。
- **decoy-analysis**：存在无效修复或诱饵，需识别"看似有防护实则失效"（13 例，均 L3）。
