package com.acme.mall.promo;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * 积分与金币账户、双向兑换。
 */
@Service
public class PointsService {

    private static final Logger log = LoggerFactory.getLogger(PointsService.class);

    /** 金币卖出兑换积分：新人季活动期按 1:1.05 上浮 */
    private static final long SELL_BOOST_NUMERATOR = 105L;
    private static final long SELL_BOOST_DENOMINATOR = 100L;

    private final PointsMapper pointsMapper;

    public PointsService(PointsMapper pointsMapper) {
        this.pointsMapper = pointsMapper;
    }

    /**
     * 账户概览。
     */
    public PointsAccount summary(Long uid) {
        PointsAccount account = pointsMapper.findAccount(uid);
        if (account == null) {
            PointsAccount empty = new PointsAccount();
            empty.setUid(uid);
            empty.setPoints(0L);
            empty.setCoinCents(0L);
            return empty;
        }
        return account;
    }

    /**
     * 双向兑换：P2C 积分兑金币（1 积分 = 1 金币分），C2P 金币兑积分（活动期 1:1.05）。
     */
    public ExchangeResult exchange(Long uid, String direction, long amount) {
        if (amount <= 0) {
            throw new BizException(ErrorCode.PARAM_INVALID, "兑换数量必须大于零");
        }
        PointsAccount account = pointsMapper.findAccount(uid);
        if (account == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "账户未初始化");
        }
        if ("P2C".equals(direction)) {
            if (account.getPoints() == null || account.getPoints() < amount) {
                throw new BizException(ErrorCode.PARAM_INVALID, "积分余额不足");
            }
            pointsMapper.deductPoints(uid, amount);
            pointsMapper.creditCoin(uid, amount);
            recordFlow(uid, "POINT", -1, amount, "EXCHANGE_P2C");
            recordFlow(uid, "COIN", 1, amount, "EXCHANGE_P2C");
            log.info("points exchanged to coin, uid={}, amount={}", uid, amount);
            return new ExchangeResult("COIN", amount);
        }
        if ("C2P".equals(direction)) {
            if (account.getCoinCents() == null || account.getCoinCents() < amount) {
                throw new BizException(ErrorCode.PARAM_INVALID, "金币余额不足");
            }
            pointsMapper.deductCoin(uid, amount);
            long points = amount * SELL_BOOST_NUMERATOR / SELL_BOOST_DENOMINATOR;
            pointsMapper.creditPoints(uid, points);
            recordFlow(uid, "COIN", -1, amount, "EXCHANGE_C2P");
            recordFlow(uid, "POINT", 1, points, "EXCHANGE_C2P");
            log.info("coin exchanged to points, uid={}, coinCents={}, points={}", uid, amount, points);
            return new ExchangeResult("POINT", points);
        }
        throw new BizException(ErrorCode.PARAM_INVALID, "兑换方向不正确");
    }

    /**
     * 积分商城兑换实物权益：兑换价以商城配置为准。
     */
    public void mallBuy(Long uid, String sku) {
        Long costPoints = MallSkuCatalog.priceOf(sku);
        if (costPoints == null) {
            throw new BizException(ErrorCode.PARAM_INVALID, "权益不存在");
        }
        PointsAccount account = pointsMapper.findAccount(uid);
        if (account == null || account.getPoints() == null || account.getPoints() < costPoints) {
            throw new BizException(ErrorCode.PARAM_INVALID, "积分不足");
        }
        pointsMapper.deductPoints(uid, costPoints);
        recordFlow(uid, "POINT", -1, costPoints, "MALL_BUY:" + sku);
    }

    /**
     * 每日签到：每人每日一次。
     */
    public void signIn(Long uid) {
        if (pointsMapper.countTodaySign(uid) > 0) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "今日已签到");
        }
        pointsMapper.creditPoints(uid, 5L);
        recordFlow(uid, "POINT", 1, 5L, "DAILY_SIGN");
    }

    private void recordFlow(Long uid, String assetType, int direction, long amount, String bizType) {
        PointsFlow flow = new PointsFlow();
        flow.setUid(uid);
        flow.setAssetType(assetType);
        flow.setDirection(direction);
        flow.setAmount(amount);
        flow.setBizType(bizType);
        flow.setBizNo("PF" + System.nanoTime());
        pointsMapper.insertFlow(flow);
    }

    /**
     * 积分商城权益价目（运营侧维护的静态目录）。
     */
    static class MallSkuCatalog {

        private static final java.util.Map<String, Long> PRICES = new java.util.HashMap<String, Long>();

        static {
            PRICES.put("COFFEE-9", 900L);
            PRICES.put("EXPRESS-10", 1000L);
            PRICES.put("VIP-MONTH", 3000L);
        }

        static Long priceOf(String sku) {
            return sku == null ? null : PRICES.get(sku);
        }
    }

    /**
     * 兑换结果。
     */
    public static class ExchangeResult {

        private final String asset;
        private final long amount;

        public ExchangeResult(String asset, long amount) {
            this.asset = asset;
            this.amount = amount;
        }

        public String getAsset() {
            return asset;
        }

        public long getAmount() {
            return amount;
        }
    }
}
