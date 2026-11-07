package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.model.User;
import com.codeaudit.code_audit_backend.repository.UserRepository;
import com.codeaudit.code_audit_backend.service.RbacService;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;

import javax.annotation.PostConstruct;
import java.util.HashSet;
import java.util.Optional;
import java.util.Set;

/**
 * JWT 认证热路径缓存：用户快照 + 角色权限。
 * <p>
 * 功能与直接查库一致；用户/RBAC 变更时主动失效，TTL 仅作兜底防泄漏。
 */
@Service
public class AuthenticationContextService implements AuthCacheInvalidator {

    private final UserRepository userRepository;
    private final RbacService rbacService;
    private final AuthCacheProperties authCacheProperties;

    public AuthenticationContextService(UserRepository userRepository,
                                        @Lazy RbacService rbacService,
                                        AuthCacheProperties authCacheProperties) {
        this.userRepository = userRepository;
        this.rbacService = rbacService;
        this.authCacheProperties = authCacheProperties;
    }

    private TtlConcurrentCache<String, CachedUserSnapshot> userByUsername;
    private TtlConcurrentCache<Long, String> usernameByUserId;
    private TtlConcurrentCache<String, Set<String>> authoritiesByRoleCode;

    @PostConstruct
    void initCaches() {
        long ttlMillis = authCacheProperties.getTtlSeconds() * 1000L;
        userByUsername = new TtlConcurrentCache<String, CachedUserSnapshot>(ttlMillis);
        usernameByUserId = new TtlConcurrentCache<Long, String>(ttlMillis);
        authoritiesByRoleCode = new TtlConcurrentCache<String, Set<String>>(ttlMillis);
    }

    public Optional<AuthenticationContext> resolveForJwt(String username) {
        if (username == null || username.trim().isEmpty()) {
            return Optional.empty();
        }
        CachedUserSnapshot snapshot = loadUserSnapshot(username.trim());
        if (snapshot == null) {
            return Optional.empty();
        }
        // 2026-11-06 权限排查修复：非启用账号的存量 JWT 必须即刻失效——状态此前只在
        // 密码登录时检查，deactivate 后已发 token 仍全权限可用至自然过期（默认 24h）。
        // 无 logout/黑名单机制下，这里是吊销的唯一切面；null 状态按 active 容忍（口径
        // 同 toUser 的 parseUserStatus，兼容历史数据）；inactive 与 locked 均拒绝。
        if (snapshot.getStatus() != null
                && !User.UserStatus.active.name().equals(snapshot.getStatus())) {
            return Optional.empty();
        }
        Set<String> authorities = loadAuthorities(snapshot.getRoleCode());
        return Optional.of(AuthenticationContext.of(
                snapshot.getId(),
                snapshot.getUsername(),
                authorities
        ));
    }

    public User resolveUser(Long userId) {
        if (userId == null) {
            return null;
        }
        String username = usernameByUserId.get(userId);
        if (username != null) {
            CachedUserSnapshot cached = userByUsername.get(username);
            if (cached != null) {
                return toUser(cached);
            }
        }
        User user = userRepository.findById(userId).orElse(null);
        if (user != null) {
            cacheUser(user);
        }
        return user;
    }

    public User resolveUser(String username) {
        if (username == null || username.trim().isEmpty()) {
            return null;
        }
        CachedUserSnapshot snapshot = loadUserSnapshot(username.trim());
        return snapshot != null ? toUser(snapshot) : null;
    }

    @Override
    public void invalidateUser(String username) {
        if (username == null || username.trim().isEmpty()) {
            return;
        }
        userByUsername.invalidate(username.trim());
    }

    @Override
    public void invalidateUser(Long userId) {
        if (userId == null) {
            return;
        }
        String username = usernameByUserId.get(userId);
        usernameByUserId.invalidate(userId);
        if (username != null) {
            userByUsername.invalidate(username);
        }
    }

    @Override
    public void invalidateRole(String roleCode) {
        authoritiesByRoleCode.invalidate(RbacRoleCodes.normalizeRoleCode(roleCode));
    }

    private CachedUserSnapshot loadUserSnapshot(String username) {
        CachedUserSnapshot cached = userByUsername.get(username);
        if (cached != null) {
            return cached;
        }
        User user = userRepository.findByUsername(username);
        if (user == null) {
            return null;
        }
        return cacheUser(user);
    }

    private CachedUserSnapshot cacheUser(User user) {
        CachedUserSnapshot snapshot = CachedUserSnapshot.of(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRole() != null ? user.getRole().name() : null,
                user.getStatus() != null ? user.getStatus().name() : null,
                user.getUiSkin(),
                user.getCreateTime(),
                user.getUpdateTime(),
                RbacRoleCodes.resolveRoleCode(
                        user.getRoleCode(),
                        user.getRole() != null ? user.getRole().name() : null
                )
        );
        userByUsername.put(user.getUsername(), snapshot);
        usernameByUserId.put(user.getId(), user.getUsername());
        return snapshot;
    }

    private User toUser(CachedUserSnapshot snapshot) {
        User user = new User();
        user.setId(snapshot.getId());
        user.setUsername(snapshot.getUsername());
        user.setEmail(snapshot.getEmail());
        user.setRole(parseUserRole(snapshot.getRole()));
        user.setRoleCode(snapshot.getRoleCode());
        user.setStatus(parseUserStatus(snapshot.getStatus()));
        user.setUiSkin(snapshot.getUiSkin());
        user.setCreateTime(snapshot.getCreateTime());
        user.setUpdateTime(snapshot.getUpdateTime());
        return user;
    }

    private User.UserRole parseUserRole(String role) {
        if (role == null || role.trim().isEmpty()) {
            return User.UserRole.user;
        }
        return User.UserRole.valueOf(role);
    }

    private User.UserStatus parseUserStatus(String status) {
        if (status == null || status.trim().isEmpty()) {
            return User.UserStatus.active;
        }
        return User.UserStatus.valueOf(status);
    }

    private Set<String> loadAuthorities(String roleCode) {
        String normalizedRoleCode = RbacRoleCodes.normalizeRoleCode(roleCode);
        Set<String> cached = authoritiesByRoleCode.get(normalizedRoleCode);
        if (cached != null) {
            return cached;
        }
        Set<String> authorities = rbacService.getGrantedAuthoritiesByRoleCode(normalizedRoleCode);
        authoritiesByRoleCode.put(normalizedRoleCode, new HashSet<String>(authorities));
        return authorities;
    }
}
