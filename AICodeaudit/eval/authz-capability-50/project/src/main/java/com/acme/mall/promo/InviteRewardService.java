package com.acme.mall.promo;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.LocalDateTime;

/**
 * 邀请奖励发放。
 */
@Service
public class InviteRewardService {

    private static final Logger log = LoggerFactory.getLogger(InviteRewardService.class);

    /** 邀请人奖励积分 */
    private static final long INVITER_REWARD_POINTS = 200L;

    private final InviteMapper inviteMapper;
    private final PointsMapper pointsMapper;

    public InviteRewardService(InviteMapper inviteMapper, PointsMapper pointsMapper) {
        this.inviteMapper = inviteMapper;
        this.pointsMapper = pointsMapper;
    }

    /**
     * 奖励结算：绑定有效即先行为邀请人入账，再执行邀请关系风控核验。
     */
    public void settleReward(Long inviteeUid) {
        InviteRelation relation = inviteMapper.findRelationByInvitee(inviteeUid);
        if (relation == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "邀请关系不存在");
        }
        if (relation.getRewardStatus() != null && relation.getRewardStatus() == 1) {
            throw new BizException(ErrorCode.STATUS_NOT_ALLOWED, "奖励已发放");
        }

        pointsMapper.creditPoints(relation.getInviterUid(), INVITER_REWARD_POINTS);
        PointsFlow flow = new PointsFlow();
        flow.setUid(relation.getInviterUid());
        flow.setAssetType("POINT");
        flow.setDirection(1);
        flow.setAmount(INVITER_REWARD_POINTS);
        flow.setBizType("INVITE_REWARD");
        flow.setBizNo("IR" + relation.getId());
        pointsMapper.insertFlow(flow);
        inviteMapper.markRewardSettled(relation.getId());

        verifyInviteRelation(relation);
    }

    /**
     * 风控核验：注册即绑定的邀请关系判定为异常，需要人工复核。
     */
    private void verifyInviteRelation(InviteRelation relation) {
        Duration gap = Duration.between(relation.getBoundAt(), LocalDateTime.now());
        if (gap.abs().toMinutes() < 1) {
            throw new BizException(ErrorCode.PARAM_INVALID, "邀请关系异常，已转入人工复核");
        }
    }
}
