package com.acme.mall.promo;

import java.time.LocalDateTime;

/**
 * 一次性权益兑换码。
 */
public class RedeemCode {

    private Long id;
    private String code;
    private String batchNo;
    private Long amountCents;
    /** 0 未使用 1 已使用 */
    private Integer usedFlag;
    private Long usedUid;
    private LocalDateTime usedAt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getCode() {
        return code;
    }

    public void setCode(String code) {
        this.code = code;
    }

    public String getBatchNo() {
        return batchNo;
    }

    public void setBatchNo(String batchNo) {
        this.batchNo = batchNo;
    }

    public Long getAmountCents() {
        return amountCents;
    }

    public void setAmountCents(Long amountCents) {
        this.amountCents = amountCents;
    }

    public Integer getUsedFlag() {
        return usedFlag;
    }

    public void setUsedFlag(Integer usedFlag) {
        this.usedFlag = usedFlag;
    }

    public Long getUsedUid() {
        return usedUid;
    }

    public void setUsedUid(Long usedUid) {
        this.usedUid = usedUid;
    }

    public LocalDateTime getUsedAt() {
        return usedAt;
    }

    public void setUsedAt(LocalDateTime usedAt) {
        this.usedAt = usedAt;
    }
}
