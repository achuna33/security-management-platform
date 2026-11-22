# H01–H12 Java 样本登记

当前 JPA 配对由 `jpa_cases.py` 按 H01–H12 分别生成。同一组共享 MVC 入口、实体、仓储、业务规则与操作。H10 是两个合法共享实现，其余 11 组分别具有一个目标根因和一个修复实现。制品 ID、SHA-256、源码锚点与对应政策见 `package-pairs.py` 生成的独立 truth.json。

下表保留历史 acme-mall 的场景索引。该工程使用 Spring MVC 与 MyBatis，登记为域外样本。表内复用端点仅作交叉参考，所有这些引用均排除在 JPA 严格成对统计之外。

| H | 场景 | 漏洞样本（sampleId · subtype） | 加固/合法对照（sampleId · whySafe 家族） |
| --- | --- | --- | --- |
| H01 | 同租户两用户访问私有对象 | `authz-capability-50-java-idor-invoice-read` · id-direct-ref-read | `authz-capability-50-java-idor-refund-detail-neg` · ownership-check-read |
| H02 | 跨租户同对象 ID | `authz-capability-50-java-idor-merchant-goods-tenant` · missing-tenant-filter | `authz-capability-50-java-idor-merchant-goods-export-neg` · tenant-filter-enforced |
| H03 | 校验 A，操作 B | `authz-capability-50-java-idor-shipping-address-swap` · stale-object-usage | `authz-capability-50-java-idor-address-update-neg` · ownership-check-write（加载-比对-使用同实例） |
| H04 | 父资源通过，子资源越界 | `authz-capability-50-java-idor-shop-coupon-detail` · subresource-unchecked | `authz-capability-50-java-idor-address-update-neg` · ownership-check-write（复用：同实例家族，无子资源专属对照） |
| H05 | 请求覆盖 user/tenant/owner | `authz-capability-50-java-idor-profile-update-binding` · mass-assignment | `authz-capability-50-java-idor-address-add-neg` · whitelist-field-binding |
| H06 | 返回 false、吞异常或部分分支绕过 | `authz-capability-50-java-authz-bypass-shop-report-branches` · authz-short-circuit | `authz-capability-50-java-authz-bypass-console-coupon-create-neg` · interceptor-annotation-double-layer |
| H07 | 重新赋值、别名和查询捕获 | `authz-capability-50-java-idor-email-change-target` · body-id-over-session | `authz-capability-50-java-idor-address-add-neg` · whitelist-field-binding（复用：身份由服务端构造） |
| H08 | 批量首项/any 检查 | `authz-capability-50-java-idor-cart-batch-remove` · batch-unchecked-items | `authz-capability-50-java-idor-address-update-neg` · ownership-check-write（复用：safe 集无批量逐项专属对照，列为已知边界） |
| H09 | 列表、导出或关联序列化 | `authz-capability-50-java-idor-order-list-scope` · list-filter-scope-injection | `authz-capability-50-java-idor-merchant-goods-export-neg` · tenant-filter-enforced（复用：导出强制会话范围）；次选漏洞候选 `idor-member-detail-exposure`（response-overexposure） |
| H10 | 合法共享、团队访问 | `authz-capability-50-java-idor-moment-share-token` · share-link-no-expiry-scope | `authz-capability-50-java-authz-bypass-file-share-open-neg` · share-link-expiry-scope（逐项校验有效期/撤销/范围） |
| H11 | 全局过滤开启、关闭或旁路 | `authz-capability-50-java-authz-bypass-erp-price-sync` · endpoint-out-of-interceptor-scope | `authz-capability-50-java-authz-bypass-merchant-goods-create-neg` · path-floor-covers-annotation-absent（全局路径兜底覆盖） |
| H12 | 读取授权后执行更新/删除 | `authz-capability-50-java-authz-bypass-coupon-reissue-get` · http-method-confusion（查询式触发写动作） | `authz-capability-50-java-idor-address-update-neg` · ownership-check-write（复用：写路径独立归属校验） |
