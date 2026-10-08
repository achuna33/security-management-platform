package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AiAuditLogDTO;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 项目级 AI 审计日志端点权限与契约测试（范式照抄 AgentRecordControllerTest：
 * 极简上下文 + @EnableGlobalMethodSecurity 让类级 @PreAuthorize 真正生效）。
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = ProjectAiAuditLogControllerTest.SecurityTestConfig.class)
class ProjectAiAuditLogControllerTest {
    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true)
    static class SecurityTestConfig {
        @Bean AiAuditLogService aiAuditLogService() { return mock(AiAuditLogService.class); }
        @Bean ProjectAiAuditLogController controller(AiAuditLogService service) { return new ProjectAiAuditLogController(service); }
    }
    @Autowired private ProjectAiAuditLogController controller;
    @Autowired private AiAuditLogService service;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        reset(service);
        SecurityContextHolder.clearContext();
        mvc = MockMvcBuilders.standaloneSetup(controller).setControllerAdvice(new GlobalExceptionHandler()).build();
    }

    @AfterEach
    void clearContext() { SecurityContextHolder.clearContext(); }

    @Test
    void anonymousAndUsersWithoutLogPermissionCannotReadProjectLogs() throws Exception {
        assertThrows(AuthenticationCredentialsNotFoundException.class, () -> controller.list(7L,
                null, null, null, null, null, null, null, null, 0, 20, "createdAt", "desc"));
        authenticate("perm:project:update");
        assertThrows(AccessDeniedException.class, () -> controller.list(7L,
                null, null, null, null, null, null, null, null, 0, 20, "createdAt", "desc"));
        mvc.perform(get("/api/ai-audit/projects/7/logs")).andExpect(status().isForbidden());
        verifyNoInteractions(service);
    }

    @ParameterizedTest
    @ValueSource(strings = {"ROLE_SUPER_ADMIN", "perm:system:logs:view", "perm:system:ai-logs:view"})
    void existingLogAuthoritiesCanReadProjectLogs(String authority) throws Exception {
        authenticate(authority);
        Page<AiAuditLogDTO> empty = new PageImpl<>(Collections.<AiAuditLogDTO>emptyList());
        when(service.search(any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(empty);

        mvc.perform(get("/api/ai-audit/projects/7/logs")
                        .param("eventType", "SKILL_RESOLVED")
                        .param("page", "0").param("size", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content").isArray())
                .andExpect(jsonPath("$.totalElements").value(0));

        // projectId 必须由路径强制注入，不可被查询参数覆盖
        verify(service).search(eq("SKILL_RESOLVED"), any(), eq(7L), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    void sortByOutsideWhitelistFallsBackToCreatedAtAndSizeIsClamped() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        Page<AiAuditLogDTO> empty = new PageImpl<>(Collections.<AiAuditLogDTO>emptyList());
        when(service.search(any(), any(), any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(empty);

        mvc.perform(get("/api/ai-audit/projects/7/logs")
                        .param("sortBy", "password;DROP")
                        .param("size", "5000"))
                .andExpect(status().isOk());

        ArgumentCaptor<Pageable> pageableCaptor = ArgumentCaptor.forClass(Pageable.class);
        verify(service).search(any(), any(), eq(7L), any(), any(), any(), any(), any(), any(), pageableCaptor.capture());
        Pageable pageable = pageableCaptor.getValue();
        assertEquals("createdAt", pageable.getSort().iterator().next().getProperty());
        assertEquals(200, pageable.getPageSize());
    }

    private void authenticate(String authority) {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                "reader", "unused", Collections.singletonList(new SimpleGrantedAuthority(authority))));
    }
}
