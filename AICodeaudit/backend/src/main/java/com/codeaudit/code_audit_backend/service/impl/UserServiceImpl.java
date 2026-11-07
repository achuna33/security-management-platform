package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.AuthenticationResult;
import com.codeaudit.code_audit_backend.dto.UpdateProfileRequestDTO;
import com.codeaudit.code_audit_backend.dto.UpdateUiSkinRequestDTO;
import com.codeaudit.code_audit_backend.dto.UserProfileDTO;
import com.codeaudit.code_audit_backend.model.LoginFailureReason;
import com.codeaudit.code_audit_backend.model.RoleEntity;
import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.RoleRepository;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.security.AuthCacheInvalidator;
import com.codeaudit.code_audit_backend.security.RbacRoleCodes;
import com.codeaudit.code_audit_backend.service.UserService;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
@RequiredArgsConstructor
public class UserServiceImpl implements UserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthCacheInvalidator authCacheInvalidator;

    @Override
    public User registerUser(User user) {
        normalizeAndValidateUser(user, true);

        // Check if username or email already exists
        if (userRepository.findByUsername(user.getUsername()) != null) {
            throw new IllegalArgumentException("用户名已存在");
        }
        if (userRepository.findByEmail(user.getEmail()) != null) {
            throw new IllegalArgumentException("邮箱已存在");
        }

        applyRequestedRole(user, true);

        // Hash the password
        user.setPassword(passwordEncoder.encode(user.getPassword()));
        
        // Save the user
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
        return saved;
    }

    @Override
    public AuthenticationResult authenticateUser(String username, String password) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            return AuthenticationResult.failure(LoginFailureReason.USER_NOT_FOUND);
        }
        if (!passwordEncoder.matches(password, user.getPassword())) {
            return AuthenticationResult.failure(LoginFailureReason.INVALID_PASSWORD);
        }
        if (user.getStatus() != User.UserStatus.active) {
            return AuthenticationResult.failure(LoginFailureReason.ACCOUNT_INACTIVE);
        }
        return AuthenticationResult.success(user);
    }

    @Override
    public User getUserByUsername(String username) {
        return userRepository.findByUsername(username);
    }

    @Override
    public User getUserByEmail(String email) {
        return userRepository.findByEmail(email);
    }

    @Override
    public User getUserById(Long id) {
        return userRepository.findById(id).orElse(null);
    }

    @Override
    public List<User> getAllUsers() {
        return userRepository.findAll();
    }

    @Override
    public User updateUser(Long id, User user) {
        User existingUser = userRepository.findById(id).orElse(null);
        if (existingUser == null) {
            throw new IllegalArgumentException("用户不存在");
        }
        normalizeAndValidateUser(user, false);
        // 2026-11-06 权限排查：末位超管保护——降级或禁用最后一个启用超管会把平台
        // 管理面整体锁死（controller 层级守卫之上的纵深防御）
        assertNotDemotingLastActiveSuperAdmin(existingUser, user);
        String previousUsername = existingUser.getUsername();
        
        // Check if username is taken by another user
        User userWithSameUsername = userRepository.findByUsername(user.getUsername());
        if (userWithSameUsername != null && !userWithSameUsername.getId().equals(id)) {
            throw new IllegalArgumentException("用户名已存在");
        }
        
        // Check if email is taken by another user
        User userWithSameEmail = userRepository.findByEmail(user.getEmail());
        if (userWithSameEmail != null && !userWithSameEmail.getId().equals(id)) {
            throw new IllegalArgumentException("邮箱已存在");
        }
        
        // Update user fields
        existingUser.setUsername(user.getUsername());
        existingUser.setEmail(user.getEmail());
        if (hasRequestedRole(user)) {
            applyRequestedRole(user, false);
            existingUser.setRole(user.getRole());
            existingUser.setRoleCode(user.getRoleCode());
        }
        existingUser.setStatus(user.getStatus());
        
        // Update password if provided
        if (user.getPassword() != null && !user.getPassword().isEmpty()) {
            existingUser.setPassword(passwordEncoder.encode(user.getPassword()));
        }
        
        User saved = userRepository.save(existingUser);
        authCacheInvalidator.invalidateUser(previousUsername);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
        return saved;
    }

    @Override
    public void deleteUser(Long id) {
        User existingUser = userRepository.findById(id).orElse(null);
        if (existingUser == null) {
            throw new RuntimeException("User not found");
        }
        // 2026-11-06 权限排查：末位超管保护（删除最后一个启用超管 = 管理面锁死）
        if (isLastActiveSuperAdmin(existingUser)) {
            throw new RuntimeException("不能删除最后一个启用状态的超级管理员");
        }
        userRepository.deleteById(id);
        authCacheInvalidator.invalidateUser(existingUser.getUsername(), existingUser.getId());
    }

    @Override
    public void activateUser(Long id) {
        User user = userRepository.findById(id).orElse(null);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        user.setStatus(User.UserStatus.active);
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
    }

    @Override
    public void deactivateUser(Long id) {
        User user = userRepository.findById(id).orElse(null);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        // 2026-11-06 权限排查：末位超管保护
        if (isLastActiveSuperAdmin(user)) {
            throw new RuntimeException("不能禁用最后一个启用状态的超级管理员");
        }
        user.setStatus(User.UserStatus.inactive);
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
    }

    /** 目标是否为最后一个启用状态的超管（降级/禁用/删除会造成管理面锁死）。 */
    private boolean isLastActiveSuperAdmin(User user) {
        if (user == null || user.getStatus() != User.UserStatus.active) {
            return false;
        }
        if (!"SUPER_ADMIN".equals(RbacRoleCodes.resolveRoleCode(
                user.getRoleCode(), user.getRole() != null ? user.getRole().name() : null))) {
            return false;
        }
        int activeSuperAdmins = 0;
        for (User candidate : userRepository.findAll()) {
            if (candidate.getStatus() == User.UserStatus.active
                    && "SUPER_ADMIN".equals(RbacRoleCodes.resolveRoleCode(
                            candidate.getRoleCode(),
                            candidate.getRole() != null ? candidate.getRole().name() : null))) {
                activeSuperAdmins++;
            }
        }
        return activeSuperAdmins <= 1;
    }

    /** updateUser 的末位超管降级/禁用拦截：请求会使其不再是启用超管时校验剩余名额。 */
    private void assertNotDemotingLastActiveSuperAdmin(User existingUser, User requested) {
        if (!isLastActiveSuperAdmin(existingUser)) {
            return;
        }
        // 口径对齐 hasRequestedRole：请求未携带角色字段（如仅改密/改邮箱）不算降级
        boolean demotesRole = hasRequestedRole(requested)
                && !"SUPER_ADMIN".equals(resolveRequestedRoleCode(requested));
        boolean deactivates = requested != null && requested.getStatus() == User.UserStatus.inactive;
        if (demotesRole || deactivates) {
            throw new IllegalArgumentException("不能降级或禁用最后一个启用状态的超级管理员");
        }
    }

    private static String resolveRequestedRoleCode(User requested) {
        if (requested == null) {
            return "USER";
        }
        if (requested.getRoleCode() != null && !requested.getRoleCode().trim().isEmpty()) {
            return RbacRoleCodes.normalizeRoleCode(requested.getRoleCode());
        }
        if (requested.getRole() != null) {
            return RbacRoleCodes.normalizeRoleCode(requested.getRole().name());
        }
        return "USER";
    }

    @Override
    public UserProfileDTO getMyProfile(String username) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        return toUserProfileDTO(user);
    }

    @Override
    public UserProfileDTO updateMyProfile(String username, UpdateProfileRequestDTO request) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        if (request == null) {
            throw new RuntimeException("Invalid request");
        }
        String newUsername = request.getUsername() != null ? request.getUsername().trim() : "";
        String newEmail = request.getEmail() != null ? request.getEmail().trim() : "";
        if (newUsername.isEmpty() || newEmail.isEmpty()) {
            throw new RuntimeException("Username and email are required");
        }

        String previousUsername = user.getUsername();
        User existingByUsername = userRepository.findByUsername(newUsername);
        if (existingByUsername != null && !existingByUsername.getId().equals(user.getId())) {
            throw new RuntimeException("Username already exists");
        }
        User existingByEmail = userRepository.findByEmail(newEmail);
        if (existingByEmail != null && !existingByEmail.getId().equals(user.getId())) {
            throw new RuntimeException("Email already exists");
        }

        user.setUsername(newUsername);
        user.setEmail(newEmail);
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(previousUsername);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
        return toUserProfileDTO(saved);
    }

    @Override
    public UserProfileDTO updateMyUiSkin(String username, UpdateUiSkinRequestDTO request) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        if (request == null || request.getUiSkin() == null) {
            throw new RuntimeException("Invalid uiSkin request");
        }
        String uiSkin = request.getUiSkin().trim();
        if (!isValidUiSkin(uiSkin)) {
            throw new RuntimeException("Invalid uiSkin value");
        }
        user.setUiSkin(uiSkin);
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
        return toUserProfileDTO(saved);
    }

    private boolean isValidUiSkin(String uiSkin) {
        return "default-light".equals(uiSkin)
                || "default-dark".equals(uiSkin)
                || "soft-light".equals(uiSkin);
    }

    @Override
    public void changeMyPassword(String username, String currentPassword, String newPassword) {
        User user = userRepository.findByUsername(username);
        if (user == null) {
            throw new RuntimeException("User not found");
        }
        if (currentPassword == null || currentPassword.isEmpty() || newPassword == null || newPassword.isEmpty()) {
            throw new RuntimeException("Invalid password request");
        }
        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            throw new RuntimeException("Current password is incorrect");
        }
        if (newPassword.length() < 6) {
            throw new RuntimeException("New password must be at least 6 characters");
        }
        user.setPassword(passwordEncoder.encode(newPassword));
        User saved = userRepository.save(user);
        authCacheInvalidator.invalidateUser(saved.getUsername(), saved.getId());
    }

    @Override
    public boolean isUsernameUnique(String username) {
        return userRepository.findByUsername(username) == null;
    }

    @Override
    public boolean isEmailUnique(String email) {
        return userRepository.findByEmail(email) == null;
    }

    private UserProfileDTO toUserProfileDTO(User user) {
        UserProfileDTO dto = new UserProfileDTO();
        dto.setId(user.getId());
        dto.setUsername(user.getUsername());
        dto.setEmail(user.getEmail());
        dto.setRole(user.getRole() != null ? user.getRole().name() : null);
        dto.setRoleCode(resolveRoleCode(user));
        dto.setStatus(user.getStatus() != null ? user.getStatus().name() : null);
        dto.setUiSkin(user.getUiSkin());
        dto.setCreateTime(user.getCreateTime());
        dto.setUpdateTime(user.getUpdateTime());
        return dto;
    }

    private boolean hasRequestedRole(User user) {
        return user.getRoleCode() != null && !user.getRoleCode().trim().isEmpty()
                || user.getRole() != null;
    }

    private void normalizeAndValidateUser(User user, boolean passwordRequired) {
        if (user == null) {
            throw new IllegalArgumentException("用户信息不能为空");
        }

        String username = trimToNull(user.getUsername());
        String email = trimToNull(user.getEmail());
        String password = user.getPassword();
        if (username == null) {
            throw new IllegalArgumentException("用户名不能为空");
        }
        if (email == null) {
            throw new IllegalArgumentException("邮箱不能为空");
        }
        if (username.length() > 255) {
            throw new IllegalArgumentException("用户名不能超过 255 个字符");
        }
        if (email.length() > 255) {
            throw new IllegalArgumentException("邮箱不能超过 255 个字符");
        }
        if (!email.matches("^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$")) {
            throw new IllegalArgumentException("邮箱格式不正确");
        }
        if (passwordRequired && (password == null || password.isEmpty())) {
            throw new IllegalArgumentException("密码不能为空");
        }
        if (password != null && !password.isEmpty() && password.length() < 6) {
            throw new IllegalArgumentException("密码至少需要 6 个字符");
        }

        user.setUsername(username);
        user.setEmail(email);
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private void applyRequestedRole(User user, boolean defaultToUser) {
        String requestedRoleCode;
        if (user.getRoleCode() != null && !user.getRoleCode().trim().isEmpty()) {
            requestedRoleCode = RbacRoleCodes.normalizeRoleCode(user.getRoleCode());
        } else if (user.getRole() != null) {
            requestedRoleCode = RbacRoleCodes.fromUserRoleName(user.getRole().name());
        } else if (defaultToUser) {
            requestedRoleCode = "USER";
        } else {
            return;
        }

        RoleEntity role = roleRepository.findByRoleCode(requestedRoleCode)
                .filter(item -> Boolean.TRUE.equals(item.getEnabled()))
                .orElseThrow(() -> new IllegalArgumentException("角色不存在或已禁用: " + requestedRoleCode));
        user.setRoleCode(role.getRoleCode());
        user.setRole(toLegacyRole(role.getRoleCode()));
    }

    private String resolveRoleCode(User user) {
        String legacyRole = user.getRole() != null ? user.getRole().name() : null;
        return RbacRoleCodes.resolveRoleCode(user.getRoleCode(), legacyRole);
    }

    private User.UserRole toLegacyRole(String roleCode) {
        if ("SUPER_ADMIN".equals(roleCode)) {
            return User.UserRole.super_admin;
        }
        if ("ADMIN".equals(roleCode)) {
            return User.UserRole.admin;
        }
        return User.UserRole.user;
    }
}
