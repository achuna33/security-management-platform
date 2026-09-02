package com.codeaudit.code_audit_backend.citoken;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

public class CiTokenAuthentication extends AbstractAuthenticationToken {

    private final Long tokenId;
    private final Long projectId;
    private final List<String> scopes;

    public CiTokenAuthentication(Long tokenId, Long projectId, List<String> scopes) {
        super(scopes == null ? Collections.<SimpleGrantedAuthority>emptyList()
                : scopes.stream()
                .map(scope -> new SimpleGrantedAuthority("SCOPE_" + scope))
                .collect(Collectors.toList()));
        this.tokenId = tokenId;
        this.projectId = projectId;
        this.scopes = scopes == null ? Collections.<String>emptyList() : scopes;
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials() {
        return "";
    }

    @Override
    public Object getPrincipal() {
        return "ci-token:" + tokenId;
    }

    public Long getTokenId() {
        return tokenId;
    }

    public Long getProjectId() {
        return projectId;
    }

    public List<String> getScopes() {
        return scopes;
    }

    public boolean hasScope(String scope) {
        return scopes.contains(scope);
    }
}
