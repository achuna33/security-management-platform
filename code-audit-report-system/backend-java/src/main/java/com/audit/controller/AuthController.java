package com.audit.controller;

import com.audit.dto.AuthDto;
import com.audit.dto.LoginRequestDto;
import com.audit.dto.RefreshTokenRequestDto;
import com.audit.dto.RegisterRequestDto;
import com.audit.dto.SsoTokenRequestDto;
import com.audit.dto.UserDto;
import com.audit.model.User;
import com.audit.service.AuthService;
import com.audit.service.UserService;
import com.audit.util.UserDtoMapper;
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
    
    // 注册用户
    @PostMapping("/register")
    public ResponseEntity<?> register(@RequestBody RegisterRequestDto registerRequest) {
        try {
            AuthDto authDto = authService.register(registerRequest);
            return new ResponseEntity<>(authDto, HttpStatus.CREATED);
        } catch (RuntimeException e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.BAD_REQUEST);
        }
    }
    
    // 用户登录
    @PostMapping("/login")
    public ResponseEntity<?> login(@RequestBody LoginRequestDto loginRequest) {
        try {
            AuthDto authDto = authService.login(loginRequest);
            return new ResponseEntity<>(authDto, HttpStatus.OK);
        } catch (RuntimeException e) {
            return new ResponseEntity<>("Invalid credentials", HttpStatus.UNAUTHORIZED);
        }
    }
    
    @PostMapping("/sso")
    public ResponseEntity<?> sso(@RequestBody SsoTokenRequestDto request) {
        if (request.getHostToken() == null || request.getHostToken().trim().isEmpty()) {
            return new ResponseEntity<>("Host token is required", HttpStatus.BAD_REQUEST);
        }
        try {
            AuthDto authDto = authService.exchangeHostToken(request.getHostToken());
            return new ResponseEntity<>(authDto, HttpStatus.OK);
        } catch (RuntimeException e) {
            return new ResponseEntity<>(e.getMessage(), HttpStatus.UNAUTHORIZED);
        }
    }

    @PostMapping("/refresh")
    public ResponseEntity<?> refresh(@RequestBody RefreshTokenRequestDto request) {
        if (request.getRefreshToken() == null || request.getRefreshToken().trim().isEmpty()) {
            return new ResponseEntity<>("Refresh token is required", HttpStatus.BAD_REQUEST);
        }
        try {
            AuthDto authDto = authService.refreshAccessToken(request.getRefreshToken());
            return new ResponseEntity<>(authDto, HttpStatus.OK);
        } catch (RuntimeException e) {
            return new ResponseEntity<>("Invalid refresh token", HttpStatus.UNAUTHORIZED);
        }
    }

    // 获取当前登录用户信息
    @GetMapping("/me")
    public ResponseEntity<?> getCurrentUser(@AuthenticationPrincipal User user) {
        if (user == null) {
            return new ResponseEntity<>("User not found", HttpStatus.NOT_FOUND);
        }
        
        return new ResponseEntity<>(userDtoMapper.toDto(user), HttpStatus.OK);
    }
    
    // 修改密码
    @PostMapping("/change-password")
    public ResponseEntity<?> changePassword(
            @AuthenticationPrincipal User user,
            @RequestBody ChangePasswordRequest request) {
        if (user == null) {
            return new ResponseEntity<>("User not found", HttpStatus.NOT_FOUND);
        }
        
        // 验证当前密码
        if (!passwordEncoder.matches(request.getOldPassword(), user.getPassword())) {
            return new ResponseEntity<>("Current password is incorrect", HttpStatus.BAD_REQUEST);
        }
        
        // 更新密码
        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        userService.save(user);
        
        return new ResponseEntity<>("Password changed successfully", HttpStatus.OK);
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