package com.acme.mall.promo;

import java.time.LocalDateTime;

/**
 * 优惠券模板。
 */
public class CouponTemplate {

    private Long id;
    private Long shopId;
    private String title;
    private Long deductCents;
    private Long minSpendCents;
    private Integer quotaPerUser;
    private LocalDateTime claimStartAt;
    private LocalDateTime claimEndAt;
    /** 0 停用 1 启用 */
    private Integer status;
    /** 0 正常 1 已下架 */
    private Integer deleted;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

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

    public Integer getStatus() {
        return status;
    }

    public void setStatus(Integer status) {
        this.status = status;
    }

    public Integer getDeleted() {
        return deleted;
    }

    public void setDeleted(Integer deleted) {
        this.deleted = deleted;
    }
}
