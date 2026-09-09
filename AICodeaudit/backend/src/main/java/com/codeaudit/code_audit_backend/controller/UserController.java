package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ChangePasswordRequestDTO;
import com.codeaudit.code_audit_backend.dto.UpdateProfileRequestDTO;
import com.codeaudit.code_audit_backend.dto.UpdateUiSkinRequestDTO;
import com.codeaudit.code_audit_backend.dto.UserProfileDTO;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.security.RbacRoleCodes;
import com.codeaudit.code_audit_backend.service.UserService;
import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/users")
@RequiredArgsConstructor
public class UserController {

    private final UserService userService;

    /**
     * 获取所有用户
     * @return 用户列表
     */
    @GetMapping
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:user:update')")
    public ResponseEntity<List<User>> getAllUsers() {
        List<User> users = userService.getAllUsers();
        return ResponseEntity.ok(users);
    }

    /**
     * 根据ID获取用户
     * @param id 用户ID
     * @return 用户对象
     */
    @GetMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:user:update')")
    public ResponseEntity<User> getUserById(@PathVariable Long id) {
        User user = userService.getUserById(id);
        if (user != null) {
            return ResponseEntity.ok(user);
        } else {
            return ResponseEntity.status(HttpStatus.NOT_FOUND).body(null);
        }
    }

    /**
     * 创建用户
     * @param user 用户对象
     * @return 创建的用户对象
     */
    @PostMapping
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:user:create')")
    public ResponseEntity<?> createUser(@RequestBody User user, Authentication authentication) {
        try {
            if (!canAssignRequestedRole(null, user, authentication)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body(null);
            }
            User createdUser = userService.registerUser(user);
            return ResponseEntity.status(HttpStatus.CREATED).body(createdUser);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }

    /**
     * 更新用户
     * @param id 用户ID
     * @param user 用户对象
     * @return 更新后的用户对象
     */
    @PutMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:user:update')")
    public ResponseEntity<?> updateUser(
            @PathVariable Long id,
            @RequestBody User user,
            Authentication authentication
    ) {
        try {
            User existing = userService.getUserById(id);
            if (existing == null) {
                return ResponseEntity.status(HttpStatus.NOT_FOUND).body(null);
            }
            if (!canAssignRequestedRole(existing, user, authentication)) {
                return ResponseEntity.status(HttpStatus.FORBIDDEN).body(null);
            }
            User updatedUser = userService.updateUser(id, user);
            return ResponseEntity.ok(updatedUser);
        } catch (IllegalArgumentException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }

    /**
     * 删除用户
     * @param id 用户ID
     * @return 响应状态
     */
    @DeleteMapping("/{id}")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:user:delete')")
    public ResponseEntity<Void> deleteUser(@PathVariable Long id) {
        try {
            userService.deleteUser(id);
            return ResponseEntity.noContent().build();
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).build();
        }
    }

    /**
     * 启用用户
     * @param id 用户ID
     * @return 响应状态
     */
    @PutMapping("/{id}/activate")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:user:status')")
    public ResponseEntity<Void> activateUser(@PathVariable Long id) {
        try {
            userService.activateUser(id);
            return ResponseEntity.noContent().build();
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).build();
        }
    }

    /**
     * 禁用用户
     * @param id 用户ID
     * @return 响应状态
     */
    @PutMapping("/{id}/deactivate")
    @PreAuthorize("hasAnyAuthority('ROLE_SUPER_ADMIN','perm:user:status')")
    public ResponseEntity<Void> deactivateUser(@PathVariable Long id) {
        try {
            userService.deactivateUser(id);
            return ResponseEntity.noContent().build();
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).build();
        }
    }

    /**
     * 获取当前登录用户个人资料
     */
    @GetMapping("/me")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<UserProfileDTO> getMyProfile(Authentication authentication) {
        if (authentication == null || authentication.getName() == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(null);
        }
        try {
            return ResponseEntity.ok(userService.getMyProfile(authentication.getName()));
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(null);
        }
    }

    /**
     * 更新当前登录用户个人资料（仅用户名/邮箱）
     */
    @PutMapping("/me")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<UserProfileDTO> updateMyProfile(
            Authentication authentication,
            @RequestBody UpdateProfileRequestDTO request
    ) {
        if (authentication == null || authentication.getName() == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(null);
        }
        try {
            return ResponseEntity.ok(userService.updateMyProfile(authentication.getName(), request));
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(null);
        }
    }

    /**
     * 更新当前登录用户界面皮肤偏好
     */
    @PutMapping("/me/ui-skin")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<UserProfileDTO> updateMyUiSkin(
            Authentication authentication,
            @RequestBody UpdateUiSkinRequestDTO request
    ) {
        if (authentication == null || authentication.getName() == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(null);
        }
        try {
            return ResponseEntity.ok(userService.updateMyUiSkin(authentication.getName(), request));
        } catch (RuntimeException e) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST).body(null);
        }
    }

    /**
     * 修改当前登录用户密码
     */
    @PutMapping("/me/password")
    @PreAuthorize("isAuthenticated()")
    public ResponseEntity<?> changeMyPassword(
            Authentication authentication,
            @RequestBody ChangePasswordRequestDTO request
    ) {
        if (authentication == null || authentication.getName() == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        try {
            userService.changeMyPassword(
                    authentication.getName(),
                    request != null ? request.getCurrentPassword() : null,
                    request != null ? request.getNewPassword() : null
            );
            return ResponseEntity.noContent().build();
        } catch (RuntimeException e) {
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, e.getMessage(), null));
        }
    }

    private boolean canAssignRequestedRole(User existing, User requested, Authentication authentication) {
        String currentRoleCode = existing != null ? resolveRoleCode(existing) : "USER";
        String requestedRoleCode = resolveRoleCode(requested);
        if (requestedRoleCode == null || requestedRoleCode.trim().isEmpty()) {
            requestedRoleCode = "USER";
        }
        if (requestedRoleCode.equals(currentRoleCode) || "USER".equals(requestedRoleCode)) {
            return true;
        }
        return hasAuthority(authentication, "ROLE_SUPER_ADMIN") || hasAuthority(authentication, "perm:role:assign");
    }

    private String resolveRoleCode(User user) {
        if (user == null) {
            return "USER";
        }
        return RbacRoleCodes.resolveRoleCode(
                user.getRoleCode(),
                user.getRole() != null ? user.getRole().name() : null
        );
    }

    private boolean hasAuthority(Authentication authentication, String authority) {
        return authentication != null
                && authentication.getAuthorities() != null
                && authentication.getAuthorities().stream()
                .anyMatch(item -> authority.equals(item.getAuthority()));
    }
}
