package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.model.User;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;

@Component
@RequiredArgsConstructor
public class CurrentUserResolver {

    private final AuthenticationContextService authenticationContextService;

    public User requireCurrentUser() {
        User user = resolveCurrentUser();
        if (user == null) {
            throw new IllegalStateException("未登录或用户不存在");
        }
        return user;
    }

    public Long requireCurrentUserId() {
        Long userId = resolveCurrentUserId();
        if (userId == null) {
            throw new IllegalStateException("未登录或用户不存在");
        }
        return userId;
    }

    public Long resolveCurrentUserId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null) {
            return null;
        }
        Object details = authentication.getDetails();
        if (details instanceof JwtAuthenticationDetails) {
            return ((JwtAuthenticationDetails) details).getUserId();
        }
        User user = resolveCurrentUser();
        return user != null ? user.getId() : null;
    }

    public User resolveCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || authentication.getName() == null) {
            return null;
        }
        Long userId = null;
        Object details = authentication.getDetails();
        if (details instanceof JwtAuthenticationDetails) {
            userId = ((JwtAuthenticationDetails) details).getUserId();
        }
        if (userId != null) {
            return authenticationContextService.resolveUser(userId);
        }
        Object principal = authentication.getPrincipal();
        if (principal instanceof String) {
            return authenticationContextService.resolveUser((String) principal);
        }
        return null;
    }
}
