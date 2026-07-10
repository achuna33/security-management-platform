package com.codeaudit.code_audit_backend.security;

import lombok.Getter;
import lombok.RequiredArgsConstructor;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

@Getter
@RequiredArgsConstructor
public class AuthenticationContext {

    private final Long userId;
    private final String username;
    private final Set<String> grantedAuthorities;

    public Set<String> getGrantedAuthorities() {
        return Collections.unmodifiableSet(grantedAuthorities);
    }

    static AuthenticationContext of(Long userId, String username, Set<String> grantedAuthorities) {
        return new AuthenticationContext(userId, username, new HashSet<String>(grantedAuthorities));
    }
}
