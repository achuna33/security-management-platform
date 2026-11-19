package com.acme.mall.auth;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.CurrentUserHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.Size;

/**
 * 口令维护接口：找回口令为开放接口，修改口令需登录。
 */
@RestController
public class PasswordController {

    private final PasswordService passwordService;

    public PasswordController(PasswordService passwordService) {
        this.passwordService = passwordService;
    }

    /**
     * 找回口令第一步：申请重置凭证。
     */
    @PostMapping("/api/public/password/reset-apply")
    public ApiResponse<Void> resetApply(@RequestBody @Valid ResetApplyForm form) {
        passwordService.issueResetToken(form.getAccount());
        return ApiResponse.ok();
    }

    /**
     * 找回口令第二步：按凭证设置新口令。
     */
    @PostMapping("/api/public/password/reset-confirm")
    public ApiResponse<Void> resetConfirm(@RequestBody @Valid ResetConfirmForm form) {
        passwordService.confirmReset(form.getToken(), form.getNewPassword());
        return ApiResponse.ok();
    }

    /**
     * 登录状态下修改口令。
     */
    @PostMapping("/api/member/password/change")
    public ApiResponse<Void> change(@RequestBody @Valid PasswordChangeForm form) {
        Long uid = CurrentUserHolder.require().getUid();
        passwordService.changePassword(uid, form.getOldPassword(), form.getNewPassword());
        return ApiResponse.ok();
    }

    public static class ResetApplyForm {

        @NotBlank(message = "账号不能为空")
        private String account;

        public String getAccount() {
            return account;
        }

        public void setAccount(String account) {
            this.account = account;
        }
    }

    public static class ResetConfirmForm {

        @NotBlank(message = "重置凭证不能为空")
        private String token;

        @NotBlank(message = "新口令不能为空")
        @Size(min = 8, max = 32, message = "新口令长度需在 8-32 位之间")
        private String newPassword;

        public String getToken() {
            return token;
        }

        public void setToken(String token) {
            this.token = token;
        }

        public String getNewPassword() {
            return newPassword;
        }

        public void setNewPassword(String newPassword) {
            this.newPassword = newPassword;
        }
    }

    public static class PasswordChangeForm {

        @NotBlank(message = "原口令不能为空")
        private String oldPassword;

        @NotBlank(message = "新口令不能为空")
        @Size(min = 8, max = 32, message = "新口令长度需在 8-32 位之间")
        private String newPassword;

        public String getOldPassword() {
            return oldPassword;
        }

        public void setOldPassword(String oldPassword) {
            this.oldPassword = oldPassword;
        }

        public String getNewPassword() {
            return newPassword;
        }

        public void setNewPassword(String newPassword) {
            this.newPassword = newPassword;
        }
    }
}
