package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class SecurityAgentAuthorizationService {

    private final ProjectRepository projectRepository;

    public boolean canView(Long projectId, Authentication authentication) {
        return projectExists(projectId)
                && hasAnyAuthority(authentication,
                "ROLE_SUPER_ADMIN", "perm:security-agent:view", "perm:finding:evidence:view",
                "perm:system:logs:view", "perm:system:ai-logs:view");
    }

    /** Common project-scoped read check for evidence and execution-record APIs. */
    public boolean canViewEvidence(Long projectId, Authentication authentication) {
        return canView(projectId, authentication);
    }

    /** ID-only compatibility routes are restricted to super administrators. */
    public boolean isSuperAdmin(Authentication authentication) {
        return hasAnyAuthority(authentication, "ROLE_SUPER_ADMIN");
    }

    /** Resolve the current request authentication for service-level scope checks. */
    public boolean canViewExistingProject(Long projectId) {
        return canView(projectId, SecurityContextHolder.getContext().getAuthentication());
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
