package com.acme.mall.promo;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/**
 * 秒杀活动。
 */
@Service
public class SeckillService {

    private static final Logger log = LoggerFactory.getLogger(SeckillService.class);

    private final SeckillMapper seckillMapper;

    public SeckillService(SeckillMapper seckillMapper) {
        this.seckillMapper = seckillMapper;
    }

    /**
     * 进行中的活动。
     */
    public List<SeckillActivity> ongoing() {
        return seckillMapper.listOngoing();
    }

    /**
     * 活动详情。
     */
    public SeckillActivity detail(Long activityId) {
        SeckillActivity activity = seckillMapper.findActivity(activityId);
        if (activity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "活动不存在");
        }
        return activity;
    }

    /**
     * 秒杀下单：校验活动时间与剩余库存后生成购买记录并扣减库存。
     */
    public String claim(Long uid, Long activityId) {
        SeckillActivity activity = seckillMapper.findActivity(activityId);
        if (activity == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "活动不存在");
        }
        LocalDateTime now = LocalDateTime.now();
        if (now.isBefore(activity.getStartTime()) || now.isAfter(activity.getEndTime())) {
            throw new BizException(ErrorCode.PARAM_INVALID, "不在活动时间内");
        }
        if (activity.getStockQty() == null || activity.getStockQty() <= 0) {
            throw new BizException(ErrorCode.PARAM_INVALID, "活动商品已售罄");
        }

        SeckillClaim claim = new SeckillClaim();
        claim.setActivityId(activityId);
        claim.setUid(uid);
        claim.setOrderNo("SK" + System.currentTimeMillis() + ThreadLocalRandom.current().nextInt(100));
        seckillMapper.insertClaim(claim);

        seckillMapper.decreaseStock(activityId);
        log.info("seckill claimed, activityId={}, uid={}", activityId, uid);
        return claim.getOrderNo();
    }

    /**
     * 我的秒杀记录。
     */
    public List<SeckillClaim> myClaims(Long uid) {
        return seckillMapper.listClaimsByUid(uid);
    }
}
