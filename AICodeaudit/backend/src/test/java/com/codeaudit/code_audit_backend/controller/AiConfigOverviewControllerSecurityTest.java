package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.AiConfigOverviewResponseDTO;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.service.aiconfig.AiConfigOverviewService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.ArrayList;

import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Evaluates the shipped {@code @PreAuthorize} on {@link AiConfigOverviewController#overview}.
 * {@link GlobalExceptionHandler} maps AccessDeniedException to HTTP 403.
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = AiConfigOverviewControllerSecurityTest.SecurityTestConfig.class)
class AiConfigOverviewControllerSecurityTest {

    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true, proxyTargetClass = true)
    static class SecurityTestConfig {
        @Bean
        AiConfigOverviewService overviewService() {
            return Mockito.mock(AiConfigOverviewService.class);
        }

        @Bean
        AiConfigOverviewController overviewController(AiConfigOverviewService overviewService) {
            return new AiConfigOverviewController(overviewService);
        }
    }

    @Autowired
    private AiConfigOverviewController controller;

    @Autowired
    private AiConfigOverviewService overviewService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        AiConfigOverviewResponseDTO body = new AiConfigOverviewResponseDTO();
        body.setEntries(new ArrayList<com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO>());
        when(overviewService.getOverview(anyString())).thenReturn(body);
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void adminAuthorityReturns200() throws Exception {
        authenticate("ROLE_ADMIN");
        mockMvc.perform(get("/api/system/ai-config/overview"))
                .andExpect(status().isOk());
    }

    @Test
    void superAdminAuthorityReturns200() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        mockMvc.perform(get("/api/system/ai-config/overview"))
                .andExpect(status().isOk());
    }

    @Test
    void otherAuthenticatedRoleReturns403() throws Exception {
        authenticate("ROLE_USER");
        mockMvc.perform(get("/api/system/ai-config/overview"))
                .andExpect(status().isForbidden());
    }

    private static void authenticate(String authority) {
        TestingAuthenticationToken auth = new TestingAuthenticationToken("tester", "n", authority);
        auth.setAuthenticated(true);
        SecurityContextHolder.getContext().setAuthentication(auth);
    }
}
