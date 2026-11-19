package com.acme.mall.promo;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 一次性权益兑换码核销。
 */
@Service
public class CouponRedeemService {

    private static final Logger log = LoggerFactory.getLogger(CouponRedeemService.class);

    private final RedeemCodeMapper redeemCodeMapper;
    private final PointsMapper pointsMapper;

    public CouponRedeemService(RedeemCodeMapper redeemCodeMapper, PointsMapper pointsMapper) {
        this.redeemCodeMapper = redeemCodeMapper;
        this.pointsMapper = pointsMapper;
    }

    /**
     * 核销兑换码：已使用的码不允许再次核销，校验通过后为会员入账权益积分。
     */
    public long redeem(String code, Long uid) {
        RedeemCode record = redeemCodeMapper.findByCode(code);
        if (record == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "兑换码不存在");
        }
        if (record.getUsedFlag() != null && record.getUsedFlag() == 1) {
            throw new BizException(ErrorCode.PARAM_INVALID, "兑换码已被使用");
        }
        long amount = record.getAmountCents() == null ? 0L : record.getAmountCents();
        pointsMapper.creditPoints(uid, amount);

        PointsFlow flow = new PointsFlow();
        flow.setUid(uid);
        flow.setAssetType("POINT");
        flow.setDirection(1);
        flow.setAmount(amount);
        flow.setBizType("REDEEM_CODE");
        flow.setBizNo(code);
        pointsMapper.insertFlow(flow);

        redeemCodeMapper.markUsed(code, uid);
        log.info("redeem code settled, code={}, uid={}, amount={}", code, uid, amount);
        return amount;
    }
}
