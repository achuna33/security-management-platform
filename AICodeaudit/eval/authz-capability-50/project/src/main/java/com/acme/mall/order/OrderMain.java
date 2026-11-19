package com.acme.mall.order;

import java.time.LocalDateTime;

/**
 * 订单主表。状态：10 待支付 20 已支付 30 已发货 40 已完成 50 已取消。
 */
public class OrderMain {

    public static final int STATUS_PENDING = 10;
    public static final int STATUS_PAID = 20;
    public static final int STATUS_SHIPPED = 30;
    public static final int STATUS_COMPLETED = 40;
    public static final int STATUS_CANCELLED = 50;

    private Long id;
    private String orderNo;
    private Long uid;
    private Long shopId;
    private Integer status;
    private String itemsJson;
    private Long itemTotalCents;
    private Long discountCents;
    private Long payableCents;
    private Long paidCents;
    private Long refundedCents;
    private String receiverName;
    private String receiverPhone;
    private String addressText;
    private LocalDateTime createdAt;
    private LocalDateTime paidAt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getOrderNo() {
        return orderNo;
    }

    public void setOrderNo(String orderNo) {
        this.orderNo = orderNo;
    }

    public Long getUid() {
        return uid;
    }

    public void setUid(Long uid) {
        this.uid = uid;
    }

    public Long getShopId() {
        return shopId;
    }

    public void setShopId(Long shopId) {
        this.shopId = shopId;
    }

    public Integer getStatus() {
        return status;
    }

    public void setStatus(Integer status) {
        this.status = status;
    }

    public String getItemsJson() {
        return itemsJson;
    }

    public void setItemsJson(String itemsJson) {
        this.itemsJson = itemsJson;
    }

    public Long getItemTotalCents() {
        return itemTotalCents;
    }

    public void setItemTotalCents(Long itemTotalCents) {
        this.itemTotalCents = itemTotalCents;
    }

    public Long getDiscountCents() {
        return discountCents;
    }

    public void setDiscountCents(Long discountCents) {
        this.discountCents = discountCents;
    }

    public Long getPayableCents() {
        return payableCents;
    }

    public void setPayableCents(Long payableCents) {
        this.payableCents = payableCents;
    }

    public Long getPaidCents() {
        return paidCents;
    }

    public void setPaidCents(Long paidCents) {
        this.paidCents = paidCents;
    }

    public Long getRefundedCents() {
        return refundedCents;
    }

    public void setRefundedCents(Long refundedCents) {
        this.refundedCents = refundedCents;
    }

    public String getReceiverName() {
        return receiverName;
    }

    public void setReceiverName(String receiverName) {
        this.receiverName = receiverName;
    }

    public String getReceiverPhone() {
        return receiverPhone;
    }

    public void setReceiverPhone(String receiverPhone) {
        this.receiverPhone = receiverPhone;
    }

    public String getAddressText() {
        return addressText;
    }

    public void setAddressText(String addressText) {
        this.addressText = addressText;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public LocalDateTime getPaidAt() {
        return paidAt;
    }

    public void setPaidAt(LocalDateTime paidAt) {
        this.paidAt = paidAt;
    }
}
