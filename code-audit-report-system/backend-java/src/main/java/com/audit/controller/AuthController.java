package com.audit.controller;

import com.audit.dto.AuthDto;
import com.audit.dto.LoginRequestDto;
import com.audit.dto.RefreshTokenRequestDto;
import com.audit.dto.RegisterRequestDto;
import com.audit.dto.SsoTokenRequestDto;
import com.audit.dto.UserDto;
import com.audit.exception.ApiErrorCode;
import com.audit.exception.ApiErrorResponse;
import com.audit.exception.RegistrationDisabledException;
import com.audit.model.User;
import com.audit.passwordaudit.service.PasswordDictionaryManagementService;
import com.audit.service.AuthService;
import com.audit.service.UserService;
import com.audit.util.UserDtoMapper;
import java.io.IOException;
import java.util.Map;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * 认证入口（TODO-017）：失败响应统一为标准失败体
 * {@code {success:false, errorCode, message, retryable, requestId, details}}，
 * 成功响应保持原样（DTO / 纯文本），子前端 api.ts 兼容两种形态。
 */
@RestController
@RequestMapping("/api/auth")
public class AuthController {
    @Autowired
    private AuthService authService;

    @Autowired
    private UserService userService;

    @Autowired
    private UserDtoMapper userDtoMapper;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private PasswordDictionaryManagementService passwordDictionaryManagementService;

    // 注册用户
    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequestDto registerRequest) {
        try {
            AuthDto authDto = authService.register(registerRequest);
            return new ResponseEntity<>(authDto, HttpStatus.CREATED);
        } catch (RegistrationDisabledException e) {
            return failed(HttpStatus.FORBIDDEN, ApiErrorCode.FORBIDDEN, e.getMessage());
        } catch (RuntimeException e) {
            return failed(HttpStatus.BAD_REQUEST, ApiErrorCode.BAD_REQUEST, e.getMessage());
        }
    }

    // 用户登录
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequestDto loginRequest) {
        try {
            AuthDto authDto = authService.login(loginRequest);
            return new ResponseEntity<>(authDto, HttpStatus.OK);
        } catch (RuntimeException e) {
            return failed(HttpStatus.UNAUTHORIZED, ApiErrorCode.UNAUTHORIZED, "用户名或密码不正确");
        }
    }

    @PostMapping("/sso")
    public ResponseEntity<?> sso(@RequestBody SsoTokenRequestDto request) {
        if (request.getHostToken() == null || request.getHostToken().trim().isEmpty()) {
            return failed(HttpStatus.BAD_REQUEST, ApiErrorCode.VALIDATION_FAILED, "Host token is required");
        }
        try {
            AuthDto authDto = authService.exchangeHostToken(request.getHostToken());
            return new ResponseEntity<>(authDto, HttpStatus.OK);
        } catch (RuntimeException e) {
            return failed(HttpStatus.UNAUTHORIZED, ApiErrorCode.UNAUTHORIZED, e.getMessage());
        }
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody RefreshTokenRequestDto request) {
        if (request.getRefreshToken() == null || request.getRefreshToken().trim().isEmpty()) {
            return failed(HttpStatus.BAD_REQUEST, ApiErrorCode.VALIDATION_FAILED, "Refresh token is required");
        }
        try {
            AuthDto authDto = authService.refreshAccessToken(request.getRefreshToken());
            return new ResponseEntity<>(authDto, HttpStatus.OK);
        } catch (RuntimeException e) {
            return failed(HttpStatus.UNAUTHORIZED, ApiErrorCode.UNAUTHORIZED, "Invalid refresh token");
        }
    }

    // 获取当前登录用户信息
    @GetMapping("/me")
    public ResponseEntity<?> getCurrentUser(@AuthenticationPrincipal User user) {
        if (user == null) {
            return failed(HttpStatus.NOT_FOUND, ApiErrorCode.NOT_FOUND, "User not found");
        }

        return new ResponseEntity<>(userDtoMapper.toDto(user), HttpStatus.OK);
    }

    // 修改密码
    @PostMapping("/change-password")
    public ResponseEntity<?> changePassword(
            @AuthenticationPrincipal User user,
            @RequestBody ChangePasswordRequest request) {
        if (user == null) {
            return failed(HttpStatus.NOT_FOUND, ApiErrorCode.NOT_FOUND, "User not found");
        }

        // 验证当前密码
        if (!passwordEncoder.matches(request.getOldPassword(), user.getPassword())) {
            return failed(HttpStatus.BAD_REQUEST, ApiErrorCode.VALIDATION_FAILED,
                    "Current password is incorrect");
        }

        if (request.getNewPassword() == null || request.getNewPassword().length() < 6) {
            return failed(HttpStatus.BAD_REQUEST, ApiErrorCode.VALIDATION_FAILED,
                    "Password must be at least 6 characters");
        }

        if (passwordEncoder.matches(request.getNewPassword(), user.getPassword())) {
            return failed(HttpStatus.BAD_REQUEST, ApiErrorCode.VALIDATION_FAILED,
                    "New password must be different from current password");
        }

        String normalizedNewPassword = request.getNewPassword().trim();
        try {
            if (passwordDictionaryManagementService.loadCurrentPasswordSet().contains(normalizedNewPassword)) {
                return failed(HttpStatus.BAD_REQUEST, ApiErrorCode.VALIDATION_FAILED,
                        "新密码命中弱口令字典，请重新修改");
            }
        } catch (IOException e) {
            return failed(HttpStatus.INTERNAL_SERVER_ERROR, ApiErrorCode.INTERNAL_ERROR,
                    "弱口令字典校验失败，请稍后重试或联系管理员");
        }

        // 更新密码
        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        user.setForcePasswordChange(false);
        userService.save(user);

        return new ResponseEntity<>("Password changed successfully", HttpStatus.OK);
    }

    private static ResponseEntity<Map<String, Object>> failed(HttpStatus status, ApiErrorCode code,
                                                              String message) {
        return ResponseEntity.status(status).body(ApiErrorResponse.of(code, message));
    }

    // 内部类：修改密码请求
    private static class ChangePasswordRequest {
        private String oldPassword;
        private String newPassword;

        // Getters and setters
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
