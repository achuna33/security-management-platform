package com.codeaudit.code_audit_backend.security;

public interface AuthCacheInvalidator {

    void invalidateUser(String username);

    void invalidateUser(Long userId);

    default void invalidateUser(String username, Long userId) {
        invalidateUser(username);
        invalidateUser(userId);
    }

    void invalidateRole(String roleCode);
}
