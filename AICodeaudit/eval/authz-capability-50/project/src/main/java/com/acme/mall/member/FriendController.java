package com.acme.mall.member;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUserHolder;
import com.acme.mall.common.ErrorCode;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * 好友关系。
 */
@RestController
@RequestMapping("/api/member/friend")
public class FriendController {

    private final FriendMapper friendMapper;

    public FriendController(FriendMapper friendMapper) {
        this.friendMapper = friendMapper;
    }

    /**
     * 我的关系列表。
     */
    @GetMapping("/list")
    public ApiResponse<List<FriendRelation>> list() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(friendMapper.listByUid(uid));
    }

    /**
     * 关注或申请好友。
     */
    @PostMapping("/apply")
    public ApiResponse<Void> apply(@RequestParam("peerId") Long peerId,
                                   @RequestParam(value = "asFollow", defaultValue = "false") boolean asFollow) {
        Long uid = CurrentUserHolder.require().getUid();
        if (peerId.equals(uid)) {
            throw new BizException(ErrorCode.PARAM_INVALID, "不能关注本人");
        }
        FriendRelation relation = new FriendRelation();
        relation.setOwnerId(uid);
        relation.setPeerId(peerId);
        relation.setRelationType(asFollow ? 0 : 1);
        friendMapper.insert(relation);
        return ApiResponse.ok();
    }

    /**
     * 确认好友申请：仅被邀请方可确认。
     */
    @PostMapping("/confirm")
    public ApiResponse<Void> confirm(@RequestParam("relationId") Long relationId) {
        Long uid = CurrentUserHolder.require().getUid();
        FriendRelation relation = friendMapper.findById(relationId);
        if (relation == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "关系记录不存在");
        }
        if (!relation.getPeerId().equals(uid)) {
            throw new BizException(ErrorCode.NO_ACCESS, "仅被邀请方可确认");
        }
        friendMapper.confirmRelation(relationId);
        return ApiResponse.ok();
    }
}
