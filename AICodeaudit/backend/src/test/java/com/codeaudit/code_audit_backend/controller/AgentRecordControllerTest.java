package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.agent.record.AgentRecordQueryService;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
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

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;

@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = AgentRecordControllerTest.SecurityTestConfig.class)
class AgentRecordControllerTest {
    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true)
    static class SecurityTestConfig {
        @Bean AgentRecordQueryService queryService() { return mock(AgentRecordQueryService.class); }
        @Bean AgentRecordController controller(AgentRecordQueryService service) { return new AgentRecordController(service); }
    }
    @Autowired private AgentRecordController controller;
    @Autowired private AgentRecordQueryService service;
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
    void anonymousAndUsersWithoutLogPermissionCannotReadRunOrChatContent() throws Exception {
        assertThrows(AuthenticationCredentialsNotFoundException.class, () -> controller.run("run-1"));
        authenticate("perm:security-agent:view");
        assertThrows(AccessDeniedException.class, () -> controller.run("run-1"));
        assertThrows(AccessDeniedException.class, () -> controller.messages(1L, 0, 20));
        mvc.perform(get("/api/agent-records/runs/run-1")).andExpect(status().isForbidden());
        mvc.perform(get("/api/agent-records/sessions/1/messages")).andExpect(status().isForbidden());
        verifyNoInteractions(service);
    }

    @ParameterizedTest
    @ValueSource(strings = {"ROLE_SUPER_ADMIN", "perm:system:logs:view", "perm:system:ai-logs:view"})
    void existingLogAuthoritiesCanReadOnlyEndpoints(String authority) throws Exception {
        authenticate(authority);
        when(service.getRun("run-1")).thenReturn(Collections.singletonMap("runId", "run-1"));

        mvc.perform(get("/api/agent-records/runs/run-1")).andExpect(status().isOk());

        verify(service).getRun("run-1");
    }

    @Test
    void projectScopedReadersPassProjectIdThroughToTheService() throws Exception {
        // TODO-241（OPS-13）：管理员按项目查看，详情 / 执行黑板 / 事件都要能把项目范围带给服务层校验
        //（控制器放行的是日志查看权限码，ROLE_ADMIN 本身不在表达式里，与既有用例口径一致）
        authenticate("perm:system:logs:view");
        when(service.getRun("run-1", 7L)).thenReturn(Collections.singletonMap("runId", "run-1"));
        when(service.execution("run-1", 7L)).thenReturn(Collections.singletonMap("steps", java.util.Collections.emptyList()));
        when(service.listEvents("run-1", 7L, null, 0, 50)).thenReturn(Collections.singletonMap("content", java.util.Collections.emptyList()));

        mvc.perform(get("/api/agent-records/runs/run-1").param("projectId", "7")).andExpect(status().isOk());
        mvc.perform(get("/api/agent-records/runs/run-1/execution").param("projectId", "7")).andExpect(status().isOk());
        mvc.perform(get("/api/agent-records/runs/run-1/events").param("projectId", "7")).andExpect(status().isOk());

        verify(service).getRun("run-1", 7L);
        verify(service).execution("run-1", 7L);
        verify(service).listEvents("run-1", 7L, null, 0, 50);
        verify(service, never()).execution("run-1");
    }

    @Test
    void missingRunAndSessionAre404AndPostDoesNotInvokeAnyService() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        when(service.getRun("missing")).thenThrow(new AppException(ErrorCode.NOT_FOUND));
        when(service.getSession(77L)).thenThrow(new AppException(ErrorCode.NOT_FOUND));

        mvc.perform(get("/api/agent-records/runs/missing")).andExpect(status().isNotFound());
        mvc.perform(get("/api/agent-records/sessions/77")).andExpect(status().isNotFound());
        // This controller exposes no POST endpoint and cannot initiate model calls.
        reset(service);
        mvc.perform(post("/api/agent-records/runs"))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(header().string("Allow", "GET"))
                .andExpect(jsonPath("$.errorCode").value("METHOD_NOT_ALLOWED"));
        verifyNoInteractions(service);
    }

    private void authenticate(String authority) {
        SecurityContextHolder.getContext().setAuthentication(new UsernamePasswordAuthenticationToken(
                "reader", "unused", Collections.singletonList(new SimpleGrantedAuthority(authority))));
    }
}
