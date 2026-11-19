package com.acme.mall.promo;

import com.acme.mall.member.MemberMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 新人专区活动。
 */
@Service
public class NewcomerActivityService {

    private static final Logger log = LoggerFactory.getLogger(NewcomerActivityService.class);

    /** 新人礼包券模板编号 */
    private static final Long NEWCOMER_COUPON_ID = 9001L;

    private final CouponMapper couponMapper;
    private final MemberMapper memberMapper;

    public NewcomerActivityService(CouponMapper couponMapper, MemberMapper memberMapper) {
        this.couponMapper = couponMapper;
        this.memberMapper = memberMapper;
    }

    /**
     * 活动说明。
     */
    public String status() {
        return "新人专区：注册会员可领取新人立减券礼包";
    }

    /**
     * 领取新人礼包。
     */
    public void claim(Long uid) {
        couponMapper.insertGrant(NEWCOMER_COUPON_ID, uid);
        memberMapper.updateNewcomerFlag(uid, 1);
        log.info("newcomer gift granted, uid={}", uid);
    }
}
