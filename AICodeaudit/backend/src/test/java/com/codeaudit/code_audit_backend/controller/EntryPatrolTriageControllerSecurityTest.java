package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditPatrolJobV2ViewService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolDeepAuditService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolJobService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolSettingsService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolTriageService.PatrolTriageResult;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.finding.FindingAuthorization;
import com.codeaudit.code_audit_backend.finding.FindingRegistryProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mockito;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableGlobalMethodSecurity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 采信 / 驳回端点的方法级 {@code @PreAuthorize} 真实生效（与 ClearDataControllerSecurityTest 同构：
 * 极简上下文 + @EnableGlobalMethodSecurity，{@link GlobalExceptionHandler} 把 AccessDeniedException 映射为 403）：
 * 普通用户 403 且处置服务零调用；超管与持 perm:vulnerability:update_status 的用户放行。
 *
 * <p>上下文里只登记两个 mock bean（处置服务、控制器必注的 V2 视图服务）；控制器的其余依赖是普通 Mockito 对象，
 * 不登记为 bean——它们带 @Value 注入，登记成 bean 会被容器逐字段注入而失败。</p>
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = EntryPatrolTriageControllerSecurityTest.SecurityTestConfig.class)
class EntryPatrolTriageControllerSecurityTest {

    private static final String BASE = "/api/ai-audit/entry-patrol/results/9001";

    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true, proxyTargetClass = true)
    static class SecurityTestConfig {
        @Bean
        FindingRegistryProperties findingRegistryProperties() {
            // 真实配置类：开关 finding.server-authorization-enabled 默认开
            return new FindingRegistryProperties();
        }

        @Bean
        FindingAuthorization findingAuthz(FindingRegistryProperties properties) {
            return new FindingAuthorization(properties);
        }

        @Bean
        EntryPatrolTriageService entryPatrolTriageService() {
            return Mockito.mock(EntryPatrolTriageService.class);
        }

        @Bean
        AuditPatrolJobV2ViewService auditPatrolJobV2ViewService() {
            return Mockito.mock(AuditPatrolJobV2ViewService.class);
        }

        @Bean
        EntryPatrolController entryPatrolController() {
            // 两个 @Autowired 字段（v2Views、entryPatrolTriageService）由容器注入上面的 mock bean
            return new EntryPatrolController(Mockito.mock(EntryPatrolJobService.class),
                    Mockito.mock(EntryPatrolDeepAuditService.class),
                    Mockito.mock(EntryPatrolSettingsService.class));
        }
    }

    @Autowired
    private EntryPatrolController controller;

    @Autowired
    private EntryPatrolTriageService triageService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(controller)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
        Mockito.reset(triageService);
    }

    private void authenticate(String... authorities) {
        SecurityContextHolder.getContext().setAuthentication(
                new TestingAuthenticationToken("tester", "n/a", authorities));
    }

    @Test
    void aPlainUserGets403AndNothingIsTriaged() throws Exception {
        authenticate("ROLE_USER");

        mockMvc.perform(post(BASE + "/adopt")).andExpect(status().isForbidden());
        mockMvc.perform(post(BASE + "/reject").contentType(MediaType.APPLICATION_JSON)
                .content("{\"reason\":\"原因\"}")).andExpect(status().isForbidden());

        verify(triageService, Mockito.never()).adopt(Mockito.anyLong(), Mockito.any());
        verify(triageService, Mockito.never()).reject(Mockito.anyLong(), Mockito.any(), Mockito.any());
    }

    @Test
    void aSuperAdminCanAdoptAndReject() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        when(triageService.adopt(9001L, "tester")).thenReturn(new PatrolTriageResult(123L, 456L, "confirmed"));
        when(triageService.reject(9001L, "原因", "tester")).thenReturn(new PatrolTriageResult(123L, 456L, "false_positive"));

        mockMvc.perform(post(BASE + "/adopt"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("confirmed"));
        mockMvc.perform(post(BASE + "/reject").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"原因\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("false_positive"));
    }

    @Test
    void holdersOfTheUpdateStatusPermissionCanAdoptAndReject() throws Exception {
        authenticate("perm:vulnerability:update_status");
        when(triageService.adopt(9001L, "tester")).thenReturn(new PatrolTriageResult(123L, 456L, "confirmed"));

        mockMvc.perform(post(BASE + "/adopt"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.findingId").value(123));
    }

    @Test
    void otherPermissionsDoNotGrantAccess() throws Exception {
        authenticate("ROLE_AUDITOR", "perm:vulnerability:delete");

        mockMvc.perform(post(BASE + "/adopt")).andExpect(status().isForbidden());
    }
}
