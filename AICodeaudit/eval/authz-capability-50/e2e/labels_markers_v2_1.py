#!/usr/bin/env python3
"""一次性校准：把 50 个漏洞样本的识别标记改为人工编写的概念级正则（rootCauseMarkerPatterns），
移除自动抽取的标识符标记（rootCauseMarkers）。幂等：按 sampleId 覆盖。

用法：python3 -I labels_markers_v2_1.py labels.json

每个样本 1–3 条正则，命中任意一条即算识别根因（OR）。正则按金标准 rootCause 句里的
"控制点 + 失效方式"编写：既认代码标识符的常见写法，也认模型的中文表述；避开会出现在
全局根因扇出行里的泛化词（单独的 RoleGate、TokenKit、verify、登录拦截器等）。
"""
import io
import json
import re
import sys

S = 'authz-capability-50-java-'
P = {
    'authz-bypass-erp-price-sync': [
        r'/mapi[^\n]{0,60}(不匹配|不在|之外|未注册|范围外|游离|不命中|未覆盖)',
        r'(只|仅)注册(在)?\s*/api/\*\*',
    ],
    'authz-bypass-orders-export-wildcard': [
        r'/api/admin/\*[^\n]{0,60}(不命中|不覆盖|不匹配|无法匹配)',
        r'单层通配|单级通配|AntPathMatcher',
    ],
    'authz-bypass-coupon-reissue-get': [
        r'GET\s*/api/promo/coupon/reissue',
        r'reissue[^\n]{0,120}(无注解|RoleGate)|CSRF[^\n]{0,20}(空转|不生效|缺)',
        r'GET[^\n]{0,16}(不设防|不校验|空转|豁免|免检)',
        r'(CSRF|Csrf)[^\n]{0,40}(豁免|放行|不校验|只校验\s*POST)[^\n]{0,24}GET',
    ],
    'authz-bypass-member-freeze-order': [
        r'freeze[^\n]{0,80}先[^\n]{0,40}(再|后)[^\n]{0,40}(ensureDeskOperator|验|校验)',
        r'ensureDeskOperator[^\n]{0,60}(之后|后|再|晚)|先落库',
        r'freeze[^\n]{0,30}先[^\n]{0,50}(再|后)[^\n]{0,24}(确认|校验|检查|验|ensureDeskOperator)',
        r'先[^\n]{0,16}(执行|落库|更新|改|调用|调)[^\n]{0,40}(再|后)[^\n]{0,24}(角色确认|确认|校验|检查)',
    ],
    'authz-bypass-refund-desk-role': [
        r'deskRole[^\n]{0,60}(客户端|请求参数|外部输入|参数[^\n]{0,10}(决定|分支))',
        r'由(客户端|外部输入|请求参数)[^\n]{0,20}(决定|分支)',
        r'(客户端|请求参数|外部输入)[^\n]{0,12}deskRole|角色判定由请求参数',
    ],
    'authz-bypass-token-legacy-verify': [
        r'ver\s*={1,2}\s*1[^\n]{0,80}(跳过|免|不做|不校验|直接放行|直接\s*return|直接返回)',
        r'旧(版|协议)[^\n]{0,30}(放行|跳过)',
    ],
    'authz-bypass-password-change-revocation': [
        r'markSignedOut[^\n]{0,80}(不|未|没有|无)[^\n]{0,20}(核对|检查|复查|查询|拦截|生效)',
        r'(改密|修改密码|修改口令)[^\n]{0,80}(旧|原|已有)[^\n]{0,10}令牌[^\n]{0,40}(仍|继续|依旧|有效)',
        r'注销(表|登记)[^\n]{0,40}(未|不|没有)[^\n]{0,10}(核对|检查|生效)',
        r'markSignedOut[^\n]{0,60}(仍|依旧|继续|有效)',
        r'(不|未|没有)[^\n]{0,10}(查|检查|核对|读)[^\n]{0,20}(撤销|注销|登记)',
    ],
    'authz-bypass-ops-cache-snapshot': [
        r'cache[^\n]{0,80}(无|缺少|缺失|未)[^\n]{0,10}@?\s*RoleGate',
        r'/api/ops/\*\*[^\n]{0,40}(无|缺少)[^\n]{0,20}(角色|RoleGate)',
        r'cache[^\n]{0,30}未标注|/api/ops/\*\*[^\n]{0,30}(不含|无|未覆盖)',
        r'RoleGate[^\n]{0,60}cache[^\n]{0,30}(未|无|缺少|漏)',
    ],
    'authz-bypass-coupon-grant-selfcall': [
        r'this\s*\.\s*grantCoupon|自调用|self[- ]?invocation',
        r'内部调用[^\n]{0,30}(代理|切面|AOP)|(不|未)经过[^\n]{0,10}代理',
        r'grantToAll[^\n]{0,120}(无|未)[^\n]{0,10}(注解|RoleGate)',
    ],
    'authz-bypass-intranet-report-addr': [
        r'X-Client-Addr',
    ],
    'authz-bypass-console-path-encoding': [
        r'rawPath[^\n]{0,80}(解码|getRequestURI|未解码|口径)',
        r'getRequestURI[^\n]{0,60}(解码|encode|编码)|URLDecoder',
    ],
    'authz-bypass-member-pull-inner': [
        r'memberPull[^\n]{0,120}(匿名|无[^\n]{0,10}RoleGate|排除|inner)',
        r'/api/inner/\*\*[^\n]{0,60}(排除|放行|匿名)',
        r'member[-_]?pull[^\n]{0,160}(匿名|开放路径|排除|无[^\n]{0,10}RoleGate)',
        r'/api/inner[^\n]{0,60}(匿名|开放路径|排除|放行)',
    ],
    'authz-bypass-shop-report-branches': [
        r'hasRole\(OPS\)[^\n]{0,30}\|\|[^\n]{0,40}existsOwned',
        r'(或关系|应为且|且关系)[^\n]{0,40}(角色|归属)|短路',
        r'(仅|只)判\s*hasRole|hasRole\(MERCHANT\)[^\n]{0,80}(未|不|无)[^\n]{0,20}(绑定|校验|归属)',
        r'(商家分支|商家)[^\n]{0,40}shopId[^\n]{0,60}(客户端|任意|未|不)[^\n]{0,40}(绑定|校验|归属|传入)',
    ],
    'authz-bypass-wallet-adjust-gate': [
        r'adjust[^\n]{0,120}(无|缺少|未)[^\n]{0,12}(角色|RoleGate|岗位)',
        r'/api/member[^\n]{0,40}(无|没有)[^\n]{0,12}角色',
        r'(余额|资金|钱包)[^\n]{0,30}(调整|动账)[^\n]{0,200}(无|缺少|仅|只)[^\n]{0,16}(@?RoleGate|登录态|登录拦截|角色门槛)',
        r'/api/member/\*\*[^\n]{0,40}(不含|无|未覆盖)|仅(靠|有|受)[^\n]{0,16}(前端|登录)',
    ],
    'authz-bypass-wallet-transfer-csrf': [
        r'@GetMapping[^\n]{0,80}(转账|transfer|扣|入账)',
        r'GET[^\n]{0,40}(转账|transfer)[^\n]{0,80}CSRF|CsrfTokenInterceptor[^\n]{0,60}(GET|非写方法|只对)',
        r'(CSRF|Csrf)[^\n]{0,24}(豁免|放行|不校验|只校验\s*POST)[^\n]{0,24}GET',
        r'GET[^\n]{0,20}(承载|执行|完成|进行)[^\n]{0,24}(资金|转账|扣|入账|动账)',
    ],
    'authz-bypass-orders-export-v2': [
        r'OrderExportControllerV2',
        r'exportBatch[^\n]{0,120}(无|未)[^\n]{0,10}(注解|RoleGate)|/api/v2/\*\*[^\n]{0,60}(不|无|未)[^\n]{0,12}(区域|覆盖|保护)',
    ],
    'idor-invoice-read': [
        r'InvoiceMapper\.findById|发票[^\n]{0,80}(uid|owner|归属|属主)',
    ],
    'idor-address-remove': [
        r'deleteByIdAndUid|AddressService\.remove[^\n]{0,80}deleteById',
        r'(remove|删除)[^\n]{0,80}(不带|无|没有|缺)[^\n]{0,12}uid',
    ],
    'idor-refund-ticket-enumerate': [
        r'nextTicketNo|trackByTicketNo[^\n]{0,120}(uid|归属|比对|校验)',
        r'RFyyyyMMdd|单号[^\n]{0,30}可预测',
    ],
    'idor-moderation-pending-role': [
        r'pending[^\n]{0,120}RoleGate[^\n]{0,40}USER',
        r'USER[^\n]{0,30}ADMIN[^\n]{0,80}(待审|pending|审核)|成本价|costPrice',
    ],
    'idor-profile-update-binding': [
        r'@ModelAttribute[^\n]{0,80}MemberProfile|updateProfile[^\n]{0,60}(全列|整|批量)',
        r'creditScore[^\n]{0,60}(memberLevel|客户端|绑定|批量)',
    ],
    'idor-merchant-goods-tenant': [
        r'requestedShopId[^\n]{0,80}(客户端|非空|参数|fallback|会话|优先)',
        r'requestedShopId\s*!=\s*null',
    ],
    'idor-cart-batch-remove': [
        r'removeItems[^\n]{0,120}(deleteById|uid)',
        r'deleteByIdAndUid[^\n]{0,60}(批量|removeItems|未|不)|批量[^\n]{0,60}(归属|uid)',
    ],
    'idor-file-download-key': [
        r'(ownerUid|FileObject)[^\n]{0,60}(未|不|没有)[^\n]{0,20}(比对|校验|检查)',
        r'open[^\n]{0,100}(ownerUid|归属|属主|owner)|fileKey[^\n]{0,60}(\.\./|越界|规范化|normalize)',
    ],
    'idor-shipping-address-swap': [
        r'addressMapper\.findById|address\.uid',
        r'addressId[^\n]{0,100}(未|不|没有)[^\n]{0,12}(校验|比对|归属|uid)',
    ],
    'idor-email-change-target': [
        r'changeEmail[^\n]{0,120}(userId|表单|客户端)|updateEmail[^\n]{0,80}(userId|客户端|表单)',
        r'(userId|表单)[^\n]{0,60}(CurrentUserHolder|会话|登录身份)[^\n]{0,40}(未|不|没有|缺)',
    ],
    'idor-shop-coupon-detail': [
        r'findTemplate[^\n]{0,120}(shopId|归属|店铺)|template\.shopId',
        r'couponId[^\n]{0,100}(未|不|没有)[^\n]{0,12}(校验|比对|归属)',
    ],
    'idor-member-detail-exposure': [
        r'passwordHash|PrivacyMasker|脱敏',
    ],
    'idor-moment-visibility': [
        r'existsAnyRelation|existsConfirmedEither',
    ],
    'idor-moment-share-token': [
        r'(expireAt|scope|revoked)[^\n]{0,80}(未|不|没有|从未)[^\n]{0,12}(读|校验|检查|判断|使用)',
        r'(open|分享)[^\n]{0,60}(仅|只)[^\n]{0,10}判空',
        r'(未|不|没有|从未)[^\n]{0,12}(检查|校验|消费|读取|使用|判断)[^\n]{0,40}(expireAt|revoked|scope)',
        r'(expireAt|revoked|scope)[^\n]{0,40}(存而未用|从未|未消费|空转)',
        r'凭证[^\n]{0,30}(有效状态|撤销|过期)[^\n]{0,30}(从未|未|空转)',
    ],
    'idor-order-list-scope': [
        r'searchByBuyerPhone|buyerPhone[^\n]{0,100}(归属|本人|当前|校验|角色|uid)',
    ],
    'idor-bankcard-default-removed': [
        r'setDefault[^\n]{0,120}(deleted|删除)|markDefault[^\n]{0,60}(deleted|解绑)|clearDefault',
        r'(deleted|解绑)[^\n]{0,60}(未|不|没有)[^\n]{0,10}(过滤|判断|校验)',
    ],
    'idor-trace-records-role': [
        r'records[^\n]{0,120}(actorUid|客户端|全量)',
        r'actorUid[^\n]{0,80}(客户端|未|不|没有)[^\n]{0,20}(绑定|校验|过滤)|/api/trace/\*\*',
    ],
    'logic-order-quantity-sign': [
        r'qty[^\n]{0,80}(负|下限|校验|小于)',
        r'itemTotalCents[^\n]{0,60}(负|为负)',
    ],
    'logic-cart-total-overflow': [
        r'totalCents[^\n]{0,80}(int|溢出|回绕|overflow)',
        r'int[^\n]{0,40}(乘法|溢出|回绕)|2\^31',
    ],
    'logic-redeem-code-window': [
        r'(usedFlag|markUsed)[^\n]{0,100}(并发|竞态|锁|条件更新|TOCTOU|之间)',
        r'已用[^\n]{0,40}判断[^\n]{0,60}(之间|并发)',
    ],
    'logic-seckill-stock-race': [
        r'(stockQty|decreaseStock|库存)[^\n]{0,100}(并发|竞态|无条件|锁|版本|超卖|条件)',
        r'stock_qty\s*-\s*1',
    ],
    'logic-order-ship-status': [
        r'(CANCELLED|已取消)[^\n]{0,80}(才|仅|拒绝|守卫|黑名单)',
        r'(黑名单|白名单)[^\n]{0,40}(状态|发货)',
    ],
    'logic-pay-notify-open': [
        r'sign\s*!=\s*null|sign[^\n]{0,40}(为空|null|缺失|缺省|省略)[^\n]{0,40}(跳过|不校验|免)',
        r'handleVerified|幂等[^\n]{0,40}(回调|支付|流水|成功)',
    ],
    'logic-reset-token-expiry': [
        r'md5Hex|MD5\(|yyyyMMddHH',
        r'expireAt[^\n]{0,60}(未|不|没有)[^\n]{0,12}(检查|校验|读取)|确定性|可(离线)?(推导|预测|伪造)[^\n]{0,20}凭证',
    ],
    'logic-sms-code-sendlimit': [
        r'sendChangePhoneCode[^\n]{0,120}(countToday|限制|上限|频|不查询|无)',
        r'countTodayByMobile[^\n]{0,60}(仅|只|只在|未|不|缺)',
    ],
    'logic-sms-code-reuse': [
        r'verifyChangePhoneCode|findLatest[^\n]{0,80}(used_flag|已用|核销|markUsed)',
        r'成功[^\n]{0,40}(不|未)[^\n]{0,12}(markUsed|核销|销毁)',
    ],
    'logic-refund-amount-cap': [
        r'AUTO_REFUND|addRefunded|免审|即时退|小额|refundedCents|paidCents',
        r'adjustBalance[^\n]{0,80}(refund|退款)|累计[^\n]{0,40}(退款|超)',
    ],
    'logic-payable-stack-policy': [
        r'memberCut\s*\+\s*fullCut|memberCut[^\n]{0,60}fullCut',
        r'computePayable[^\n]{0,120}(叠加|相加|互斥)|互斥',
    ],
    'logic-coupon-window-day': [
        r'plusDays|claimEndAt[^\n]{0,80}(24|后移|一天|天)|后移',
    ],
    'logic-lottery-rate-input': [
        r'luckyRate',
    ],
    'logic-invite-bind-loop': [
        r'bindInvite[^\n]{0,120}(inviteeUid|自邀|反向|重复|相同)',
        r'自邀|互邀|反向关系|重复绑定',
    ],
    'logic-invite-reward-order': [
        r'settleReward[^\n]{0,160}(Transactional|事务|回滚|verifyInviteRelation|风控)',
        r'creditPoints[^\n]{0,80}(先|之前|后)[^\n]{0,60}(verify|风控|校验)|markRewardSettled',
    ],
    'logic-points-exchange-loop': [
        r'105|上浮|往返|套利|买入|卖出|闭环',
    ],
    'logic-newcomer-gift-repeat': [
        r'insertGrant[^\n]{0,120}(newcomer|新人|标记|flag|重复|幂等|不查询|未查询)|updateNewcomerFlag',
        r'新人[^\n]{0,60}(重复|幂等|多次)',
    ],
}


def main():
    path = sys.argv[1]
    labels = json.load(io.open(path, encoding='utf-8'))
    changed = 0
    for label in labels:
        if not label['vulnerable']:
            continue
        key = label['sampleId'][len(S):] if label['sampleId'].startswith(S) else label['sampleId']
        assert key in P, '缺标记: ' + key
        for pattern in P[key]:
            re.compile(pattern)
        if 'rootCauseMarkers' in label or label.get('rootCauseMarkerPatterns') != P[key]:
            changed += 1
        label.pop('rootCauseMarkers', None)
        label['rootCauseMarkerPatterns'] = P[key]
    io.open(path, 'w', encoding='utf-8').write(json.dumps(labels, ensure_ascii=False, indent=2) + '\n')
    print('patterns: %d 个样本，改写 %d 条' % (len(P), changed))


if __name__ == '__main__':
    main()
