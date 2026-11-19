package com.acme.mall.member;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 会员动态。
 */
@Service
public class MomentService {

    private final MomentMapper momentMapper;
    private final FriendMapper friendMapper;

    public MomentService(MomentMapper momentMapper, FriendMapper friendMapper) {
        this.momentMapper = momentMapper;
        this.friendMapper = friendMapper;
    }

    /**
     * 发布动态。
     */
    public void post(Long uid, String content, int visibility) {
        if (content == null || content.isEmpty()) {
            throw new BizException(ErrorCode.PARAM_INVALID, "内容不能为空");
        }
        Moment moment = new Moment();
        moment.setUid(uid);
        moment.setContent(content);
        moment.setVisibility(visibility);
        momentMapper.insert(moment);
    }

    /**
     * 动态广场：公开动态。
     */
    public List<Moment> plaza(int page, int size) {
        return momentMapper.listPublic(Math.max(0, page - 1) * size, size);
    }

    /**
     * 某会员的动态时间线：仅本人完整可见，其他访问者按动态可见性过滤。
     */
    public List<Moment> timelineOf(Long ownerId, Long viewerId, int page, int size) {
        List<Moment> moments = momentMapper.listByUid(ownerId, Math.max(0, page - 1) * size, size);
        if (ownerId.equals(viewerId)) {
            return moments;
        }
        boolean confirmedFriend = friendMapper.existsConfirmedEither(ownerId, viewerId) > 0;
        for (Moment moment : moments) {
            if (moment.getVisibility() == 1 && !confirmedFriend) {
                moment.setContent(null);
            } else if (moment.getVisibility() == 2) {
                moment.setContent(null);
            }
        }
        return moments;
    }

    /**
     * 动态详情：公开动态所有人可见，好友动态按关系判断，私密动态仅本人。
     */
    public Moment detail(Long momentId, Long viewerUid) {
        Moment moment = momentMapper.findById(momentId);
        if (moment == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "动态不存在");
        }
        if (moment.getVisibility() == 0 || moment.getUid().equals(viewerUid)) {
            return moment;
        }
        if (moment.getVisibility() == 1) {
            // 好友可见：双方存在关系记录即可阅读
            if (friendMapper.existsAnyRelation(moment.getUid(), viewerUid) > 0) {
                return moment;
            }
        }
        throw new BizException(ErrorCode.NO_ACCESS, "该动态仅对好友开放");
    }

    /**
     * 删除本人动态。
     */
    public void remove(Long uid, Long momentId) {
        int removed = momentMapper.deleteByIdAndUid(momentId, uid);
        if (removed == 0) {
            throw new BizException(ErrorCode.NOT_FOUND, "动态不存在");
        }
    }
}
