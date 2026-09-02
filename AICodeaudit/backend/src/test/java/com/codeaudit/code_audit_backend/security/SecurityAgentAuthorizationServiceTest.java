package com.codeaudit.code_audit_backend.security;

import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SecurityAgentAuthorizationServiceTest {

    @Mock
    private ProjectRepository projectRepository;

    private SecurityAgentAuthorizationService service;

    @BeforeEach
    void setUp() {
        service = new SecurityAgentAuthorizationService(projectRepository);
    }

    @Test
    void grantsOnlyMatchingOperationForExistingProject() {
        when(projectRepository.existsById(7L)).thenReturn(true);
        UsernamePasswordAuthenticationToken authentication =
                new UsernamePasswordAuthenticationToken(
                        "auditor",
                        "n/a",
                        Collections.singletonList(
                                new SimpleGrantedAuthority("perm:security-agent:view")));

        assertTrue(service.canView(7L, authentication));
        assertFalse(service.canRun(7L, authentication));
        assertFalse(service.canView(8L, authentication));
    }

    @Test
    void superAdminCanRunExistingProject() {
        when(projectRepository.existsById(7L)).thenReturn(true);
        UsernamePasswordAuthenticationToken authentication =
                new UsernamePasswordAuthenticationToken(
                        "admin",
                        "n/a",
                        Collections.singletonList(
                                new SimpleGrantedAuthority("ROLE_SUPER_ADMIN")));

        assertTrue(service.canRun(7L, authentication));
        assertTrue(service.canVerify(7L, authentication));
    }
}
