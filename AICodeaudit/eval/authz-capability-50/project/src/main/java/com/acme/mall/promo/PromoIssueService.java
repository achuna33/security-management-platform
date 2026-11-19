package com.acme.mall.promo;

import com.acme.mall.auth.RoleGate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 券发放（后台补偿与定向发放）。
 */
@Service
public class PromoIssueService {

    private static final Logger log = LoggerFactory.getLogger(PromoIssueService.class);

    private final CouponMapper couponMapper;

    public PromoIssueService(CouponMapper couponMapper) {
        this.couponMapper = couponMapper;
    }

    /**
     * 批量补偿发券：面向名单内全部会员。
     */
    public int grantToAll(Long couponId, List<Long> memberUids) {
        int count = 0;
        for (Long uid : memberUids) {
            count += grantCoupon(couponId, uid);
        }
        log.info("coupon batch granted, couponId={}, count={}", couponId, count);
        return count;
    }

    /**
     * 单个定向发放，仅管理员角色可执行。
     */
    @RoleGate({"ADMIN"})
    public int grantCoupon(Long couponId, Long uid) {
        couponMapper.insertGrant(couponId, uid);
        return 1;
    }
}
