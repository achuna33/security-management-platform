package com.acme.mall.promo;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import java.util.List;

/**
 * 邀请有礼。
 */
@RestController
@RequestMapping("/api/promo/invite")
public class InviteController {

    private final InviteService inviteService;
    private final InviteRewardService inviteRewardService;

    public InviteController(InviteService inviteService, InviteRewardService inviteRewardService) {
        this.inviteService = inviteService;
        this.inviteRewardService = inviteRewardService;
    }

    /**
     * 生成我的邀请码。
     */
    @PostMapping("/code")
    public ApiResponse<String> code() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(inviteService.createCode(uid));
    }

    /**
     * 绑定邀请码。
     */
    @PostMapping("/accept")
    public ApiResponse<Void> accept(@RequestBody @Valid AcceptForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        inviteService.bindInvite(uid, form.getCode());
        return ApiResponse.ok();
    }

    /**
     * 我邀请的会员。
     */
    @GetMapping("/invitees")
    public ApiResponse<List<InviteRelation>> invitees() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(inviteService.myInvitees(uid));
    }

    /**
     * 邀请奖励结算。
     */
    @PostMapping("/reward")
    public ApiResponse<Void> reward(@RequestBody @Valid RewardForm form) {
        CurrentUserHolder.require();
        inviteRewardService.settleReward(form.getInviteeUid());
        return ApiResponse.ok();
    }

    public static class AcceptForm {

        @NotBlank(message = "邀请码不能为空")
        private String code;

        public String getCode() {
            return code;
        }

        public void setCode(String code) {
            this.code = code;
        }
    }

    public static class RewardForm {

        private Long inviteeUid;

        public Long getInviteeUid() {
            return inviteeUid;
        }

        public void setInviteeUid(Long inviteeUid) {
            this.inviteeUid = inviteeUid;
        }
    }
}
