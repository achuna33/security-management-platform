package com.codeaudit.code_audit_backend.security;

import lombok.Getter;
import org.springframework.security.web.authentication.WebAuthenticationDetails;

/**
 * 将 JWT 认证解析出的 userId 与 WebAuthenticationDetails 一并挂在 Authentication.details 上，
 * 避免业务代码为获取当前用户 ID 再次按 username 查库。
 */
@Getter
public class JwtAuthenticationDetails {

    private final WebAuthenticationDetails webDetails;
    private final Long userId;

    public JwtAuthenticationDetails(WebAuthenticationDetails webDetails, Long userId) {
        this.webDetails = webDetails;
        this.userId = userId;
    }
}
