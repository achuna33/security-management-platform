package com.acme.mall.member;

import java.time.LocalDateTime;

/**
 * 结算银行卡。
 */
public class BankCard {

    private Long id;
    private Long uid;
    private String cardNoTail;
    private String bankCode;
    private String holderName;
    private Integer isDefault;
    /** 0 正常 1 已解绑 */
    private Integer deleted;
    private LocalDateTime createdAt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Long getUid() {
        return uid;
    }

    public void setUid(Long uid) {
        this.uid = uid;
    }

    public String getCardNoTail() {
        return cardNoTail;
    }

    public void setCardNoTail(String cardNoTail) {
        this.cardNoTail = cardNoTail;
    }

    public String getBankCode() {
        return bankCode;
    }

    public void setBankCode(String bankCode) {
        this.bankCode = bankCode;
    }

    public String getHolderName() {
        return holderName;
    }

    public void setHolderName(String holderName) {
        this.holderName = holderName;
    }

    public Integer getIsDefault() {
        return isDefault;
    }

    public void setIsDefault(Integer isDefault) {
        this.isDefault = isDefault;
    }

    public Integer getDeleted() {
        return deleted;
    }

    public void setDeleted(Integer deleted) {
        this.deleted = deleted;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }
}
