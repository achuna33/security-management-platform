package com.acme.mall.auth;

import com.acme.mall.common.BizException;
import com.acme.mall.common.ErrorCode;
import com.acme.mall.member.Member;
import com.acme.mall.member.MemberMapper;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * 登录与令牌签发。
 */
@Service
public class AccountService {

    private final MemberMapper memberMapper;
    private final CaptchaService captchaService;
    private final TokenKit tokenKit;
    private final PasswordEncoder passwordEncoder;

    public AccountService(MemberMapper memberMapper,
                          CaptchaService captchaService,
                          TokenKit tokenKit,
                          PasswordEncoder passwordEncoder) {
        this.memberMapper = memberMapper;
        this.captchaService = captchaService;
        this.tokenKit = tokenKit;
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * 账号口令登录。
     */
    public LoginResult loginByUsername(String username, String password) {
        Member member = memberMapper.findByUsername(username);
        if (member == null || !passwordEncoder.matches(password, member.getPasswordHash())) {
            throw new BizException(ErrorCode.PARAM_INVALID, "账号或口令不正确");
        }
        ensureActive(member);
        return buildResult(member);
    }

    /**
     * 手机号验证码登录。
     */
    public LoginResult loginBySms(String mobile, String code) {
        captchaService.verifyLoginCode(mobile, code);
        Member member = memberMapper.findByMobile(mobile);
        if (member == null) {
            throw new BizException(ErrorCode.NOT_FOUND, "手机号未注册");
        }
        ensureActive(member);
        return buildResult(member);
    }

    private void ensureActive(Member member) {
        if (member.getStatus() == null || member.getStatus() == 0) {
            throw new BizException(ErrorCode.NO_PERMISSION, "账号已冻结，请联系客服");
        }
    }

    private LoginResult buildResult(Member member) {
        String token = tokenKit.issue(member.getUid(), member.getUsername(), member.getRole(), member.getShopId());
        return new LoginResult(member.getUid(), member.getUsername(), member.getRole(), token);
    }

    /**
     * 登录结果。
     */
    public static class LoginResult {

        private final Long uid;
        private final String username;
        private final String role;
        private final String token;

        public LoginResult(Long uid, String username, String role, String token) {
            this.uid = uid;
            this.username = username;
            this.role = role;
            this.token = token;
        }

        public Long getUid() {
            return uid;
        }

        public String getUsername() {
            return username;
        }

        public String getRole() {
            return role;
        }

        public String getToken() {
            return token;
        }
    }
}
