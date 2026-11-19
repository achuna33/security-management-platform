package com.acme.mall.auth;

import com.acme.mall.common.ApiResponse;
import com.acme.mall.common.BizException;
import com.acme.mall.common.CurrentUser;
import com.acme.mall.common.ErrorCode;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.Pattern;

/**
 * 登录相关开放接口。
 */
@RestController
@RequestMapping("/api/public/auth")
public class LoginController {

    private final AccountService accountService;
    private final CaptchaService captchaService;
    private final SessionRegistry sessionRegistry;

    public LoginController(AccountService accountService,
                           CaptchaService captchaService,
                           SessionRegistry sessionRegistry) {
        this.accountService = accountService;
        this.captchaService = captchaService;
        this.sessionRegistry = sessionRegistry;
    }

    /**
     * 账号口令登录。
     */
    @PostMapping("/login")
    public ApiResponse<AccountService.LoginResult> login(@RequestBody @Valid LoginForm form) {
        return ApiResponse.ok(accountService.loginByUsername(form.getUsername(), form.getPassword()));
    }

    /**
     * 手机号验证码登录。
     */
    @PostMapping("/sms-login")
    public ApiResponse<AccountService.LoginResult> smsLogin(@RequestBody @Valid SmsLoginForm form) {
        return ApiResponse.ok(accountService.loginBySms(form.getMobile(), form.getCode()));
    }

    /**
     * 发送登录验证码：单手机号每日限 5 条，验证码 5 分钟内有效且核销即作废。
     */
    @PostMapping("/sms-send")
    public ApiResponse<Void> smsSend(@RequestBody @Valid SmsSendForm form) {
        captchaService.sendLoginCode(form.getMobile());
        return ApiResponse.ok();
    }

    /**
     * 退出登录：网页会话立即失效，令牌调用做登记。
     */
    @PostMapping("/logout")
    public ApiResponse<Void> logout(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            Object cached = session.getAttribute(LoginTokenInterceptor.SESSION_USER_KEY);
            if (cached instanceof CurrentUser) {
                sessionRegistry.markTokenSignedOut(((CurrentUser) cached).getUid(), session.getId());
            }
            session.invalidate();
        }
        return ApiResponse.ok();
    }

    public static class LoginForm {

        @NotBlank(message = "账号不能为空")
        private String username;

        @NotBlank(message = "口令不能为空")
        private String password;

        public String getUsername() {
            return username;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password;
        }
    }

    public static class SmsLoginForm {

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

    public static class SmsSendForm {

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
}
