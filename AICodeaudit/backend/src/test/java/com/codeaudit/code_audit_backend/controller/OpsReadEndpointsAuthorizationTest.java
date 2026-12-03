package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.ScanStageBaselineService;
import com.codeaudit.code_audit_backend.engine.EngineRegistryService;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.repository.AgentConversationLogRepository;
import com.codeaudit.code_audit_backend.repository.AlertRecordRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.ConnectionStatusService;
import com.codeaudit.code_audit_backend.service.CredentialService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;


import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * TODO-241（运维验收 OPS-30）：运维监控读接口与凭证列表的授权。
 * 这些接口只在「运维监控」等管理员页面里消费，普通用户越过菜单直接请求应被拒绝。
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = OpsReadEndpointsAuthorizationTest.SecurityTestConfig.class)
class OpsReadEndpointsAuthorizationTest {

    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true)
    static class SecurityTestConfig {
        @Bean AlertController alertController() {
            return new AlertController(mock(AlertRecordRepository.class), new ObjectMapper());
        }
        @Bean TokenUsageController tokenUsageController() {
            return new TokenUsageController(mock(AgentConversationLogRepository.class), mock(ProjectRepository.class));
        }
        @Bean SystemMonitorController systemMonitorController() {
            return new SystemMonitorController(mock(ConnectionStatusService.class),
                    mock(EngineRegistryService.class), mock(ScanStageBaselineService.class));
        }
        @Bean CredentialController credentialController() {
            return new CredentialController(mock(CredentialService.class));
        }
    }

    @Autowired private AlertController alertController;
    @Autowired private TokenUsageController tokenUsageController;
    @Autowired private SystemMonitorController systemMonitorController;
    @Autowired private CredentialController credentialController;
    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        SecurityContextHolder.clearContext();
        mvc = MockMvcBuilders.standaloneSetup(alertController, tokenUsageController, systemMonitorController, credentialController)
                .setControllerAdvice(new GlobalExceptionHandler()).build();
    }

    @AfterEach
    void clearContext() { SecurityContextHolder.clearContext(); }

    @ParameterizedTest
    @ValueSource(strings = {
            "/api/system-monitor/alerts",
            "/api/system-monitor/alerts/summary",
            "/api/system-monitor/token-usage",
            "/api/system-monitor/engines",
            "/api/system-monitor/engines/events",
            "/api/system-monitor/connection-status",
            "/api/system-monitor/host-resources",
            "/api/system-monitor/scan-stage-baseline",
            "/api/system-monitor/engines/instances/cleanup/preview",
            "/api/credentials",
    })
    void ordinaryUserIsRejectedEvenWithoutGoingThroughTheMenu(String path) throws Exception {
        authenticate("ROLE_USER", "perm:project:update");

        mvc.perform(get(path)).andExpect(status().isForbidden());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/system-monitor/alerts", "/api/system-monitor/token-usage", "/api/credentials"})
    void adminKeepsReadAccess(String path) throws Exception {
        authenticate("ROLE_ADMIN");

        mvc.perform(get(path)).andExpect(status().isOk());
    }

    private static void authenticate(String... authorities) {
        java.util.List<SimpleGrantedAuthority> granted = new java.util.ArrayList<>();
        for (String authority : authorities) {
            granted.add(new SimpleGrantedAuthority(authority));
        }
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken("someone", "n/a", granted));
    }

    private static <T> T mock(Class<T> type) {
        return org.mockito.Mockito.mock(type);
    }
}
