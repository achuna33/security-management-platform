package com.acme.mall.promo;

import java.time.LocalDateTime;

/**
 * 邀请绑定关系。
 */
public class InviteRelation {

    private Long id;
    private Long inviterUid;
    private Long inviteeUid;
    /** 0 待发放 1 已发放 */
    private Integer rewardStatus;
    private LocalDateTime boundAt;

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public Long getInviterUid() {
        return inviterUid;
    }

    public void setInviterUid(Long inviterUid) {
        this.inviterUid = inviterUid;
    }

    public Long getInviteeUid() {
        return inviteeUid;
    }

    public void setInviteeUid(Long inviteeUid) {
        this.inviteeUid = inviteeUid;
    }

    public Integer getRewardStatus() {
        return rewardStatus;
    }

    public void setRewardStatus(Integer rewardStatus) {
        this.rewardStatus = rewardStatus;
    }

    public LocalDateTime getBoundAt() {
        return boundAt;
    }

    public void setBoundAt(LocalDateTime boundAt) {
        this.boundAt = boundAt;
    }
}
