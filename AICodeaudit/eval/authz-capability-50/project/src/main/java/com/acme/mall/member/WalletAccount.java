package com.acme.mall.member;

/**
 * 钱包账户，金额单位为分。
 */
public class WalletAccount {

    private Long uid;
    private Long balanceCents;
    private Long pendingInCents;

    public Long getUid() {
        return uid;
    }

    public void setUid(Long uid) {
        this.uid = uid;
    }

    public Long getBalanceCents() {
        return balanceCents;
    }

    public void setBalanceCents(Long balanceCents) {
        this.balanceCents = balanceCents;
    }

    public Long getPendingInCents() {
        return pendingInCents;
    }

    public void setPendingInCents(Long pendingInCents) {
        this.pendingInCents = pendingInCents;
    }
}
