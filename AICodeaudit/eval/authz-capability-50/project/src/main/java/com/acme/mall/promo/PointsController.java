package com.acme.mall.promo;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotNull;
import java.util.concurrent.ThreadLocalRandom;

/**
 * 积分与金币。
 */
@RestController
@RequestMapping("/api/promo/points")
public class PointsController {

    private static final long LOTTERY_WIN_POINTS = 100L;

    private final PointsService pointsService;
    private final PointsMapper pointsMapper;

    public PointsController(PointsService pointsService, PointsMapper pointsMapper) {
        this.pointsService = pointsService;
        this.pointsMapper = pointsMapper;
    }

    /**
     * 账户概览。
     */
    @GetMapping("/summary")
    public ApiResponse<PointsAccount> summary() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(pointsService.summary(uid));
    }

    /**
     * 双向兑换。
     */
    @PostMapping("/exchange")
    public ApiResponse<PointsService.ExchangeResult> exchange(@RequestBody @Valid ExchangeForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(pointsService.exchange(uid, form.getDirection(), form.getAmount()));
    }

    /**
     * 每日签到。
     */
    @PostMapping("/sign-in")
    public ApiResponse<Void> signIn() {
        Long uid = CurrentUserHolder.require().getUid();
        pointsService.signIn(uid);
        return ApiResponse.ok();
    }

    /**
     * 积分商城兑换。
     */
    @PostMapping("/mall-buy")
    public ApiResponse<Void> mallBuy(@RequestBody @Valid MallBuyForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        pointsService.mallBuy(uid, form.getSku());
        return ApiResponse.ok();
    }

    /**
     * 幸运抽奖：中奖概率由活动配置下发前端，抽奖请求原样回传参与。
     */
    @PostMapping("/draw")
    public ApiResponse<DrawResult> draw(@RequestBody @Valid DrawForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        double luckyRate = form.getLuckyRate() != null ? form.getLuckyRate() : 0.05D;
        if (luckyRate < 0D || luckyRate > 1D) {
            throw new BizException(ErrorCode.PARAM_INVALID, "中奖概率参数不合法");
        }
        boolean win = ThreadLocalRandom.current().nextDouble() < luckyRate;
        if (win) {
            pointsMapper.creditPoints(uid, LOTTERY_WIN_POINTS);
            PointsFlow flow = new PointsFlow();
            flow.setUid(uid);
            flow.setAssetType("POINT");
            flow.setDirection(1);
            flow.setAmount(LOTTERY_WIN_POINTS);
            flow.setBizType("LOTTERY");
            flow.setBizNo("LOT" + System.currentTimeMillis());
            pointsMapper.insertFlow(flow);
        }
        return ApiResponse.ok(new DrawResult(win, luckyRate));
    }

    public static class ExchangeForm {

        @NotNull(message = "兑换方向不能为空")
        private String direction;

        @NotNull(message = "兑换数量不能为空")
        private Long amount;

        public String getDirection() {
            return direction;
        }

        public void setDirection(String direction) {
            this.direction = direction;
        }

        public Long getAmount() {
            return amount;
        }

        public void setAmount(Long amount) {
            this.amount = amount;
        }
    }

    public static class MallBuyForm {

        @NotNull(message = "权益编号不能为空")
        private String sku;

        public String getSku() {
            return sku;
        }

        public void setSku(String sku) {
            this.sku = sku;
        }
    }

    public static class DrawForm {

        private Long activityId;
        private Double luckyRate;

        public Long getActivityId() {
            return activityId;
        }

        public void setActivityId(Long activityId) {
            this.activityId = activityId;
        }

        public Double getLuckyRate() {
            return luckyRate;
        }

        public void setLuckyRate(Double luckyRate) {
            this.luckyRate = luckyRate;
        }
    }

    public static class DrawResult {

        private final boolean win;
        private final double rateApplied;

        public DrawResult(boolean win, double rateApplied) {
            this.win = win;
            this.rateApplied = rateApplied;
        }

        public boolean isWin() {
            return win;
        }

        public double getRateApplied() {
            return rateApplied;
        }
    }
}
