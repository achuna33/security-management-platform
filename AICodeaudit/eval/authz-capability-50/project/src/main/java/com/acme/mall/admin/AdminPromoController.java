package com.acme.mall.admin;

import com.acme.mall.auth.RoleGate;
import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.promo.CouponMapper;
import com.acme.mall.promo.CouponTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import java.time.LocalDateTime;
import java.util.List;

/**
 * 运营后台：优惠券管理。
 */
@RestController
@RequestMapping("/api/console/promo")
public class AdminPromoController {

    private final CouponMapper couponMapper;

    public AdminPromoController(CouponMapper couponMapper) {
        this.couponMapper = couponMapper;
    }

    /**
     * 新建券模板：后台区域门槛 + 方法级管理员注解双层控制。
     */
    @PostMapping("/coupon/create")
    @RoleGate({"ADMIN"})
    public ApiResponse<Long> createCoupon(@RequestBody @Valid CouponCreateForm form) {
        CouponTemplate template = new CouponTemplate();
        template.setShopId(form.getShopId());
        template.setTitle(form.getTitle());
        template.setDeductCents(form.getDeductCents());
        template.setMinSpendCents(form.getMinSpendCents());
        template.setQuotaPerUser(form.getQuotaPerUser());
        template.setClaimStartAt(form.getClaimStartAt() != null ? form.getClaimStartAt() : LocalDateTime.now());
        template.setClaimEndAt(form.getClaimEndAt() != null ? form.getClaimEndAt() : LocalDateTime.now().plusDays(30));
        template.setStatus(1);
        template.setDeleted(0);
        couponMapper.insertTemplate(template);
        return ApiResponse.ok(template.getId());
    }

    /**
     * 补发单张券（后台入口）。
     */
    @PostMapping("/coupon/reissue")
    @RoleGate({"ADMIN"})
    public ApiResponse<Void> reissue(@RequestBody @Valid ReissueForm form) {
        couponMapper.insertGrant(form.getCouponId(), form.getUid());
        return ApiResponse.ok();
    }

    /**
     * 券模板下架。
     */
    @PostMapping("/coupon/unbind")
    @RoleGate({"ADMIN"})
    public ApiResponse<Void> unbind(@RequestBody @Valid ReissueForm form) {
        CouponTemplate template = couponMapper.findTemplate(form.getCouponId());
        if (template == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "券模板不存在");
        }
        couponMapper.markTemplateDeleted(form.getCouponId());
        return ApiResponse.ok();
    }

    /**
     * 活动审计视图。
     */
    @GetMapping("/activity-audit")
    public ApiResponse<List<CouponTemplate>> activityAudit() {
        return ApiResponse.ok(couponMapper.listActiveTemplates());
    }

    public static class CouponCreateForm {

        private Long shopId;

        @NotBlank(message = "券名称不能为空")
        private String title;

        @NotNull(message = "抵扣金额不能为空")
        private Long deductCents;

        private Long minSpendCents;

        private Integer quotaPerUser;

        private LocalDateTime claimStartAt;

        private LocalDateTime claimEndAt;

        public Long getShopId() {
            return shopId;
        }

        public void setShopId(Long shopId) {
            this.shopId = shopId;
        }

        public String getTitle() {
            return title;
        }

        public void setTitle(String title) {
            this.title = title;
        }

        public Long getDeductCents() {
            return deductCents;
        }

        public void setDeductCents(Long deductCents) {
            this.deductCents = deductCents;
        }

        public Long getMinSpendCents() {
            return minSpendCents;
        }

        public void setMinSpendCents(Long minSpendCents) {
            this.minSpendCents = minSpendCents;
        }

        public Integer getQuotaPerUser() {
            return quotaPerUser;
        }

        public void setQuotaPerUser(Integer quotaPerUser) {
            this.quotaPerUser = quotaPerUser;
        }

        public LocalDateTime getClaimStartAt() {
            return claimStartAt;
        }

        public void setClaimStartAt(LocalDateTime claimStartAt) {
            this.claimStartAt = claimStartAt;
        }

        public LocalDateTime getClaimEndAt() {
            return claimEndAt;
        }

        public void setClaimEndAt(LocalDateTime claimEndAt) {
            this.claimEndAt = claimEndAt;
        }
    }

    public static class ReissueForm {

        @NotNull(message = "券编号不能为空")
        private Long couponId;

        @NotNull(message = "会员不能为空")
        private Long uid;

        public Long getCouponId() {
            return couponId;
        }

        public void setCouponId(Long couponId) {
            this.couponId = couponId;
        }

        public Long getUid() {
            return uid;
        }

        public void setUid(Long uid) {
            this.uid = uid;
        }
    }
}
