package com.acme.mall.promo;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;

/**
 * 优惠券领取与核销。
 */
@Service
public class CouponService {

    private static final Logger log = LoggerFactory.getLogger(CouponService.class);

    private final CouponMapper couponMapper;

    public CouponService(CouponMapper couponMapper) {
        this.couponMapper = couponMapper;
    }

    /**
     * 可领券列表。
     */
    public List<CouponTemplate> templates() {
        return couponMapper.listActiveTemplates();
    }

    /**
     * 我的券。
     */
    public List<CouponGrant> myGrants(Long uid) {
        return couponMapper.listGrantsByUid(uid);
    }

    /**
     * 领券：领取窗口按自然日对齐，超出人均份数时拒绝。
     */
    public Long receive(Long uid, Long couponId) {
        CouponTemplate template = couponMapper.findTemplate(couponId);
        if (template == null || template.getStatus() == null || template.getStatus() != 1) {
            throw new BizException(ErrorCode.NOT_FOUND, "券不存在或已停用");
        }
        LocalDateTime now = LocalDateTime.now();
        if (now.isBefore(template.getClaimStartAt())
                || now.isAfter(template.getClaimEndAt().plusDays(1))) {
            throw new BizException(ErrorCode.PARAM_INVALID, "不在领取时间内");
        }
        int claimed = couponMapper.countGrantByUid(couponId, uid);
        if (template.getQuotaPerUser() != null && claimed >= template.getQuotaPerUser()) {
            throw new BizException(ErrorCode.PARAM_INVALID, "该券人均领取份数已达上限");
        }
        couponMapper.insertGrant(couponId, uid);
        log.info("coupon received, couponId={}, uid={}", couponId, uid);
        return couponId;
    }

    /**
     * 用券：校验持有人、券状态与模板上架状态。
     */
    public void use(Long uid, Long grantId, String orderNo) {
        CouponGrant grant = couponMapper.findGrantById(grantId);
        if (grant == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "券不存在");
        }
        if (!grant.getUid().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅可使用本人持有的券");
        }
        if (grant.getStatus() == null || grant.getStatus() != 0) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "券不可用");
        }
        CouponTemplate template = couponMapper.findTemplate(grant.getCouponId());
        if (template == null || template.getDeleted() == null || template.getDeleted() == 1) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "券模板已下架");
        }
        couponMapper.markGrantUsed(grantId, orderNo);
    }
}
