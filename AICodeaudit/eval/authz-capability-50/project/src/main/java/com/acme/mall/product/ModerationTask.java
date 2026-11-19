package com.acme.mall.product;

import java.time.LocalDateTime;

/**
 * 商品审核任务。
 */
public class ModerationTask {

    private Long id;
    private Long productId;
    private Long submitterUid;
    /** 0 待审 1 通过 2 驳回 */
    private Integer status;
    private String note;
    private LocalDateTime createdAt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Long getProductId() {
        return productId;
    }

    public void setProductId(Long productId) {
        this.productId = productId;
    }

    public Long getSubmitterUid() {
        return submitterUid;
    }

    public void setSubmitterUid(Long submitterUid) {
        this.submitterUid = submitterUid;
    }

    public Integer getStatus() {
        return status;
    }

    public void setStatus(Integer status) {
        this.status = status;
    }

    public String getNote() {
        return note;
    }

    public void setNote(String note) {
        this.note = note;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
