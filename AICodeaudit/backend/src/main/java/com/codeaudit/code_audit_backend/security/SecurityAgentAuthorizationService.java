package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class SecurityAgentAuthorizationService {

    private final ProjectRepository projectRepository;

    public boolean canView(Long projectId, Authentication authentication) {
        return projectExists(projectId)
                && hasAnyAuthority(authentication,
                "ROLE_SUPER_ADMIN", "perm:security-agent:view");
    }

    public boolean canRun(Long projectId, Authentication authentication) {
        return projectExists(projectId)
                && hasAnyAuthority(authentication,
                "ROLE_SUPER_ADMIN", "perm:security-agent:run");
    }

    public boolean canVerify(Long projectId, Authentication authentication) {
        return projectExists(projectId)
                && hasAnyAuthority(authentication,
                "ROLE_SUPER_ADMIN", "perm:security-agent:verify");
    }

    public boolean canExportEvidence(Long projectId, Authentication authentication) {
        return projectExists(projectId)
                && hasAnyAuthority(authentication,
                "ROLE_SUPER_ADMIN", "perm:security-agent:evidence:export");
    }

    private boolean projectExists(Long projectId) {
        return projectId != null && projectRepository.existsById(projectId);
    }

    private boolean hasAnyAuthority(Authentication authentication, String... expected) {
        if (authentication == null || !authentication.isAuthenticated()
                || authentication.getAuthorities() == null) {
            return false;
        }
        for (GrantedAuthority granted : authentication.getAuthorities()) {
            if (granted == null || granted.getAuthority() == null) {
                continue;
            }
            for (String authority : expected) {
                if (authority.equals(granted.getAuthority())) {
                    return true;
                }
            }
        }
        return false;
    }
}
