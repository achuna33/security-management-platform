package com.acme.mall.promo;

import java.time.LocalDateTime;

/**
 * 会员持有的优惠券。状态：0 未使用 1 已使用 2 已过期。
 */
public class CouponGrant {

    private Long id;
    private Long couponId;
    private Long uid;
    private Integer status;
    private String usedOrderNo;
    private LocalDateTime grantedAt;
    private LocalDateTime usedAt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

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

    public Integer getStatus() {
        return status;
    }

    public void setStatus(Integer status) {
        this.status = status;
    }

    public String getUsedOrderNo() {
        return usedOrderNo;
    }

    public void setUsedOrderNo(String usedOrderNo) {
        this.usedOrderNo = usedOrderNo;
    }

    public LocalDateTime getGrantedAt() {
        return grantedAt;
    }

    public void setGrantedAt(LocalDateTime grantedAt) {
        this.grantedAt = grantedAt;
    }

    public LocalDateTime getUsedAt() {
        return usedAt;
    }

    public void setUsedAt(LocalDateTime usedAt) {
        this.usedAt = usedAt;
    }
}
