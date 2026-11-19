package com.acme.mall.member;

import com.acme.mall.auth.CaptchaService;
import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.Pattern;

/**
 * 会员中心：资料、邮箱、手机号、资产概览。
 */
@RestController
@RequestMapping("/api/member")
public class MemberController {

    private final MemberService memberService;
    private final WalletService walletService;
    private final CaptchaService captchaService;

    public MemberController(MemberService memberService,
                            WalletService walletService,
                            CaptchaService captchaService) {
        this.memberService = memberService;
        this.walletService = walletService;
        this.captchaService = captchaService;
    }

    /**
     * 查看本人资料。
     */
    @GetMapping("/profile/view")
    public ApiResponse<MemberProfile> viewProfile() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(memberService.viewProfile(uid));
    }

    /**
     * 资料页整页保存。
     */
    @PostMapping("/profile/update")
    public ApiResponse<Void> updateProfile(@ModelAttribute MemberProfile profile) {
        memberService.saveProfile(profile);
        return ApiResponse.ok();
    }

    /**
     * 资料页快捷编辑：仅昵称、头像、签名。
     */
    @PostMapping("/profile/quick-sign")
    public ApiResponse<Void> quickSign(@RequestBody @Valid QuickSignForm form) {
        memberService.quickSign(form.getNickname(), form.getAvatar(), form.getSignature());
        return ApiResponse.ok();
    }

    /**
     * 修改绑定邮箱。
     */
    @PostMapping("/email/change")
    public ApiResponse<Void> changeEmail(@RequestBody @Valid EmailChangeForm form) {
        memberService.changeEmail(form.getUserId(), form.getEmail());
        return ApiResponse.ok();
    }

    /**
     * 换绑手机第一步：发送验证码。
     */
    @PostMapping("/phone/send")
    public ApiResponse<Void> phoneSend(@RequestBody @Valid PhoneSendForm form) {
        captchaService.sendChangePhoneCode(form.getMobile());
        return ApiResponse.ok();
    }

    /**
     * 换绑手机第二步：校验验证码并更新手机号。
     */
    @PostMapping("/phone/confirm")
    public ApiResponse<Void> phoneConfirm(@RequestBody @Valid PhoneConfirmForm form) {
        memberService.confirmPhoneChange(form.getMobile(), form.getCode());
        return ApiResponse.ok();
    }

    /**
     * 资产概览：余额、待入账、最近账单条数。
     */
    @GetMapping("/asset/view")
    public ApiResponse<WalletService.AssetSummary> assetView() {
        Long uid = CurrentUserHolder.require().getUid();
        return ApiResponse.ok(walletService.summary(uid));
    }

    public static class QuickSignForm {

        private String nickname;
        private String avatar;
        private String signature;

        public String getNickname() {
            return nickname;
        }

        public void setNickname(String nickname) {
            this.nickname = nickname;
        }

        public String getAvatar() {
            return avatar;
        }

        public void setAvatar(String avatar) {
            this.avatar = avatar;
        }

        public String getSignature() {
            return signature;
        }

        public void setSignature(String signature) {
            this.signature = signature;
        }
    }

    public static class EmailChangeForm {

        private Long userId;

        @NotBlank(message = "邮箱不能为空")
        private String email;

        public Long getUserId() {
            return userId;
        }

        public void setUserId(Long userId) {
            this.userId = userId;
        }

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email;
        }
    }

    public static class PhoneSendForm {

        @NotBlank(message = "手机号不能为空")
        @Pattern(regexp = "^1\\d{10}$", message = "手机号格式不正确")
        private String mobile;

        public String getMobile() {
            return mobile;
        }

        public void setMobile(String mobile) {
            this.mobile = mobile;
        }
    }

    public static class PhoneConfirmForm {

        @NotBlank(message = "手机号不能为空")
        @Pattern(regexp = "^1\\d{10}$", message = "手机号格式不正确")
        private String mobile;

        @NotBlank(message = "验证码不能为空")
        private String code;

        public String getMobile() {
            return mobile;
        }

        public void setMobile(String mobile) {
            this.mobile = mobile;
        }

        public String getCode() {
            return code;
        }

        public void setCode(String code) {
            this.code = code;
        }
    }
}
