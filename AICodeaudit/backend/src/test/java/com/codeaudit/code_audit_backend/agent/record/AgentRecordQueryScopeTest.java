package com.codeaudit.code_audit_backend.agent.record;

import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.AnalysisRunRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentAuthorizationService;
import com.codeaudit.common.error.AppException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

/**
 * TODO-241（运维验收 OPS-13）：Agent 记录的项目范围规则。
 * 不带项目的全局列表 / 详情只有超级管理员可用；其他持日志查看权限的角色必须给出 run 所属项目。
 * 页面据此先引导选项目，而不是发请求后得到一个不可行动的 403。
 */
class AgentRecordQueryScopeTest {
    private final AnalysisRunRepository runs = mock(AnalysisRunRepository.class);
    private final AgentExecutionEventRepository events = mock(AgentExecutionEventRepository.class);
    private final AiChatSessionRepository sessions = mock(AiChatSessionRepository.class);
    private final AiChatMessageRepository messages = mock(AiChatMessageRepository.class);
    private final AgentRecordSanitizer sanitizer = mock(AgentRecordSanitizer.class);
    private final SecurityAgentAuthorizationService authorizationService = mock(SecurityAgentAuthorizationService.class);
    private final AgentRecordQueryService service = new AgentRecordQueryService(
            runs, events, sessions, messages, sanitizer, authorizationService);

    @BeforeEach
    void adminWithoutProjectScope() {
        Authentication admin = new UsernamePasswordAuthenticationToken(
                "ops-admin", "n/a", Collections.singletonList(new SimpleGrantedAuthority("ROLE_ADMIN")));
        SecurityContextHolder.getContext().setAuthentication(admin);
        when(authorizationService.isSuperAdmin(admin)).thenReturn(false);
        when(runs.findByAnalysisRunId("run-1")).thenReturn(Optional.of(runOfProject(7L)));
    }

    @AfterEach
    void clearContext() { SecurityContextHolder.clearContext(); }

    @Test
    void unscopedListAndDetailRequestsAreSuperAdminOnly() {
        assertThrows(AccessDeniedException.class, () -> service.listRuns(null, null, null, 0, 20));
        assertThrows(AccessDeniedException.class, () -> service.listSessions(null, null, null, 0, 20));
        // 列表在碰仓储之前就被拒绝
        verifyNoInteractions(runs, events, sessions, messages);

        assertThrows(AccessDeniedException.class, () -> service.getRun("run-1"));
        assertThrows(AccessDeniedException.class, () -> service.execution("run-1"));
    }

    @Test
    void scopedRequestsAreAllowedOnceTheProjectMatches() {
        when(authorizationService.canViewEvidence(eq(7L), any())).thenReturn(true);

        service.execution("run-1", 7L);

        verify(events).findByRunIdOrderByIdAsc("run-1");
    }

    @Test
    void scopedRequestForAnotherProjectIsReportedAsNotFound() {
        when(authorizationService.canViewEvidence(any(), any())).thenReturn(true);

        // 不披露该 run 是否存在于别的项目
        assertThrows(AppException.class, () -> service.execution("run-1", 8L));
        verifyNoInteractions(events);
    }

    @Test
    @SuppressWarnings("unchecked")
    void superAdminKeepsTheGlobalUnscopedView() {
        Authentication superAdmin = new UsernamePasswordAuthenticationToken(
                "root", "n/a", Collections.singletonList(new SimpleGrantedAuthority("ROLE_SUPER_ADMIN")));
        SecurityContextHolder.getContext().setAuthentication(superAdmin);
        when(authorizationService.isSuperAdmin(superAdmin)).thenReturn(true);
        when(runs.findAll(any(Specification.class), any(Pageable.class)))
                .thenReturn(org.springframework.data.domain.Page.empty());

        service.listRuns(null, null, null, 0, 20);

        verify(runs).findAll(any(Specification.class), any(Pageable.class));
    }

    private static AnalysisRun runOfProject(Long projectId) {
        AnalysisRun run = new AnalysisRun();
        run.setAnalysisRunId("run-1");
        run.setEngine("AI_MEM");
        run.setProjectId(projectId);
        return run;
    }
}
