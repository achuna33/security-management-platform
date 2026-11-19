package com.acme.mall.promo;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.UUID;

/**
 * 邀请绑定。
 */
@Service
public class InviteService {

    private final InviteMapper inviteMapper;

    public InviteService(InviteMapper inviteMapper) {
        this.inviteMapper = inviteMapper;
    }

    /**
     * 生成我的邀请码。
     */
    public String createCode(Long uid) {
        InviteCode inviteCode = new InviteCode();
        inviteCode.setCode("IN" + UUID.randomUUID().toString().replace("-", "").substring(0, 10));
        inviteCode.setOwnerUid(uid);
        inviteMapper.insertCode(inviteCode);
        return inviteCode.getCode();
    }

    /**
     * 绑定邀请关系：新会员首次进入时填写邀请码。
     */
    public void bindInvite(Long inviteeUid, String code) {
        InviteCode inviteCode = inviteMapper.findCode(code);
        if (inviteCode == null) {
            throw new BizException(ErrorCode.PARAM_INVALID, "邀请码无效");
        }
        InviteRelation relation = new InviteRelation();
        relation.setInviterUid(inviteCode.getOwnerUid());
        relation.setInviteeUid(inviteeUid);
        relation.setRewardStatus(0);
        inviteMapper.insertRelation(relation);
    }

    /**
     * 我邀请的会员。
     */
    public List<InviteRelation> myInvitees(Long uid) {
        return inviteMapper.listByInviter(uid);
    }
}
