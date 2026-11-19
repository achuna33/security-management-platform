package com.acme.mall.promo;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import java.util.List;

/**
 * 优惠券。
 */
@RestController
@RequestMapping("/api/promo/coupon")
public class CouponController {

    private final CouponService couponService;
    private final CouponRedeemService couponRedeemService;
    private final CouponMapper couponMapper;

    public CouponController(CouponService couponService,
                            CouponRedeemService couponRedeemService,
                            CouponMapper couponMapper) {
        this.couponService = couponService;
        this.couponRedeemService = couponRedeemService;
        this.couponMapper = couponMapper;
    }

    /**
     * 可领券列表。
     */
    @GetMapping("/templates")
    public ApiResponse<List<CouponTemplate>> templates() {
        return ApiResponse.ok(couponService.templates());
    }

    /**
     * 我的券。
     */
    @GetMapping("/mine")
    public ApiResponse<List<CouponGrant>> mine() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(couponService.myGrants(uid));
    }

    /**
     * 领券。
     */
    @PostMapping("/receive")
    public ApiResponse<Long> receive(@RequestBody @Valid ReceiveForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(couponService.receive(uid, form.getCouponId()));
    }

    /**
     * 用券。
     */
    @PostMapping("/use")
    public ApiResponse<Void> use(@RequestBody @Valid UseForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        couponService.use(uid, form.getGrantId(), form.getOrderNo());
        return ApiResponse.ok();
    }

    /**
     * 兑换码核销。
     */
    @PostMapping("/verify")
    public ApiResponse<Long> verify(@RequestBody @Valid VerifyForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(couponRedeemService.redeem(form.getCode(), uid));
    }

    /**
     * 旧版 App 补发直达链接（历史版本仍以 GET 触发补发）。
     */
    @GetMapping("/reissue")
    public ApiResponse<Integer> legacyReissue(@RequestParam("couponId") Long couponId,
                                              @RequestParam("uid") Long uid) {
        CurrentUserHolder.require();
        couponMapper.insertGrant(couponId, uid);
        return ApiResponse.ok(1);
    }

    public static class ReceiveForm {

        @NotNull(message = "券编号不能为空")
        private Long couponId;

        public Long getCouponId() {
            return couponId;
        }

        public void setCouponId(Long couponId) {
            this.couponId = couponId;
        }
    }

    public static class UseForm {

        @NotNull(message = "持券编号不能为空")
        private Long grantId;

        @NotBlank(message = "订单号不能为空")
        private String orderNo;

        public Long getGrantId() {
            return grantId;
        }

        public void setGrantId(Long grantId) {
            this.grantId = grantId;
        }

        public String getOrderNo() {
            return orderNo;
        }

        public void setOrderNo(String orderNo) {
            this.orderNo = orderNo;
        }
    }

    public static class VerifyForm {

        @NotBlank(message = "兑换码不能为空")
        private String code;

        public String getCode() {
            return code;
        }

        public void setCode(String code) {
            this.code = code;
        }
    }
}
