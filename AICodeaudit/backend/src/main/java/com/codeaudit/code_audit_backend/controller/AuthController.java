package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AuthenticationResult;
import com.codeaudit.code_audit_backend.dto.LoginRequestDTO;
import com.codeaudit.code_audit_backend.dto.LoginResponseDTO;
import com.codeaudit.code_audit_backend.dto.rbac.RbacAuthorizationDTO;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.service.LoginLogService;
import com.codeaudit.code_audit_backend.service.RbacService;
import com.codeaudit.code_audit_backend.service.UserService;
import com.codeaudit.code_audit_backend.util.JwtUtil;
import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import javax.servlet.http.HttpServletRequest;
import java.time.LocalDateTime;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    private final UserService userService;
    private final JwtUtil jwtUtil;
    private final com.codeaudit.code_audit_backend.security.AuthPolicyRuntimeConfig authPolicyRuntimeConfig;
    private final RbacService rbacService;
    private final LoginLogService loginLogService;
    private final com.codeaudit.code_audit_backend.security.LoginRateLimiter loginRateLimiter;

    @PostMapping("/login")
    public ResponseEntity<LoginResponseDTO> login(@RequestBody LoginRequestDTO loginRequest,
                                                  HttpServletRequest request) {
        String username = loginRequest != null ? loginRequest.getUsername() : null;
        String password = loginRequest != null ? loginRequest.getPassword() : null;

        // 限流（第二类整改）：IP 超速/账号锁定期统一 429 + 模糊消息（防账号枚举）
        long now = System.currentTimeMillis();
        String clientIp = com.codeaudit.code_audit_backend.security.LoginRateLimiter.clientIp(request);
        if (loginRateLimiter.isIpRateLimited(clientIp, now)) {
            return ResponseEntity.status(429).body(null);
        }
        if (loginRateLimiter.isUsernameLocked(username, now)) {
            return ResponseEntity.status(429).body(null);
        }

        AuthenticationResult authResult = userService.authenticateUser(username, password);
        if (!authResult.isSuccess()) {
            loginRateLimiter.recordFailure(username, System.currentTimeMillis());
            recordFailureSafe(username, authResult.getFailureReason(), request);
            return ResponseEntity.status(401).body(null);
        }

        loginRateLimiter.recordSuccess(username);
        User user = authResult.getUser();
        recordSuccessSafe(user, request);

        RbacAuthorizationDTO authz = rbacService.getAuthorizationByUser(user);
        String token = jwtUtil.generateToken(user.getUsername(), authz.getRoleCode());

        LoginResponseDTO response = new LoginResponseDTO();
        response.setUserId(user.getId());
        response.setUsername(user.getUsername());
        response.setEmail(user.getEmail());
        response.setRole(user.getRole().name());
        response.setRoleCode(authz.getRoleCode());
        response.setStatus(user.getStatus().name());
        response.setLoginTime(LocalDateTime.now());
        response.setToken(token);
        response.setExpiresInSeconds(authPolicyRuntimeConfig.getTokenExpirationMs() / 1000);
        response.setMenus(authz.getMenus());
        response.setPermissions(authz.getPermissions());

        return ResponseEntity.ok(response);
    }

    @PostMapping("/register")
    public ResponseEntity<User> register(@RequestBody User user) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(null);
    }

    private void recordSuccessSafe(User user, HttpServletRequest request) {
        try {
            loginLogService.recordSuccess(user, request);
        } catch (Exception e) {
            log.warn("Failed to record login success log username={} err={}", user.getUsername(), e.getMessage());
        }
    }

    private void recordFailureSafe(String username, com.codeaudit.code_audit_backend.model.LoginFailureReason reason,
                                  HttpServletRequest request) {
        try {
            loginLogService.recordFailure(username, reason, request);
        } catch (Exception e) {
            log.warn("Failed to record login failure log username={} err={}", username, e.getMessage());
        }
    }
}
