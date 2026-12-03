package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.export.VulnerabilityExportService;
import com.codeaudit.code_audit_backend.finding.FindingAuthorization;
import com.codeaudit.code_audit_backend.finding.FindingBackfillService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingLedgerQueryService;
import com.codeaudit.code_audit_backend.finding.FindingListQuery;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingQueryService;
import com.codeaudit.code_audit_backend.finding.FindingRegistryProperties;
import com.codeaudit.code_audit_backend.finding.FindingRowEnhancer;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.finding.OpsMetricsService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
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
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 台账处置写接口的服务端权限（结果体验重做，补设计文档 §8.2 登记的 P1 缺口）：
 * 真实的方法级 @PreAuthorize 经 {@link FindingAuthorization} 生效——有权限 200、无权限 403 且服务零调用、
 * 开关关闭时放行；读接口保持登录可读。
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = ProjectFindingControllerAuthorizationTest.SecurityTestConfig.class)
class ProjectFindingControllerAuthorizationTest {

    private static final String BASE = "/api/projects/7";
    private static final String UPDATE = "perm:vulnerability:update_status";
    private static final String DELETE = "perm:vulnerability:delete";

    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true, proxyTargetClass = true)
    static class SecurityTestConfig {
        @Bean
        FindingRegistryProperties findingRegistryProperties() {
            // 真实配置类：测试里直接拨 serverAuthorizationEnabled 开关
            return new FindingRegistryProperties();
        }

        @Bean
        FindingAuthorization findingAuthz(FindingRegistryProperties properties) {
            return new FindingAuthorization(properties);
        }

        @Bean
        OpsMetricsService opsMetricsService() {
            return Mockito.mock(OpsMetricsService.class);
        }

        @Bean
        FindingDiffService findingDiffService() {
            return Mockito.mock(FindingDiffService.class);
        }

        @Bean
        FindingQueryService findingQueryService() {
            return Mockito.mock(FindingQueryService.class);
        }

        @Bean
        FindingTriageService findingTriageService() {
            return Mockito.mock(FindingTriageService.class);
        }

        @Bean
        FindingBackfillService findingBackfillService() {
            return Mockito.mock(FindingBackfillService.class);
        }

        @Bean
        FindingMergeService findingMergeService() {
            return Mockito.mock(FindingMergeService.class);
        }

        @Bean
        ProjectConfigService projectConfigService() {
            return Mockito.mock(ProjectConfigService.class);
        }

        @Bean
        FindingLedgerQueryService findingLedgerQueryService() {
            return Mockito.mock(FindingLedgerQueryService.class);
        }

        @Bean
        FindingRowEnhancer findingRowEnhancer() {
            return Mockito.mock(FindingRowEnhancer.class);
        }

        @Bean
        com.codeaudit.code_audit_backend.finding.FindingProgressService findingProgressService() {
            return Mockito.mock(com.codeaudit.code_audit_backend.finding.FindingProgressService.class);
        }

        @Bean
        com.codeaudit.code_audit_backend.finding.RetestSummaryService retestSummaryService() {
            return Mockito.mock(com.codeaudit.code_audit_backend.finding.RetestSummaryService.class);
        }

        @Bean
        com.codeaudit.code_audit_backend.finding.AiCalibrationService aiCalibrationService() {
            return Mockito.mock(com.codeaudit.code_audit_backend.finding.AiCalibrationService.class);
        }

        @Bean
        com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts findingFollowUpFacts() {
            return Mockito.mock(com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts.class);
        }

        @Bean
        VulnerabilityService vulnerabilityService() {
            return Mockito.mock(VulnerabilityService.class);
        }

        @Bean
        VulnerabilityExportService vulnerabilityExportService() {
            return Mockito.mock(VulnerabilityExportService.class);
        }

        @Bean
        ProjectFindingController projectFindingController(OpsMetricsService opsMetricsService,
                                                          FindingDiffService findingDiffService,
                                                          FindingQueryService findingQueryService,
                                                          FindingTriageService findingTriageService,
                                                          FindingBackfillService findingBackfillService,
                                                          FindingMergeService findingMergeService,
                                                          ProjectConfigService projectConfigService,
                                                          FindingLedgerQueryService ledgerQueryService,
                                                          FindingRowEnhancer rowEnhancer,
                                                          com.codeaudit.code_audit_backend.finding.FindingProgressService progressService,
                                                          com.codeaudit.code_audit_backend.finding.RetestSummaryService retestSummaryService,
                                                          com.codeaudit.code_audit_backend.finding.AiCalibrationService aiCalibrationService,
                                                          com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts followUpFacts) {
            return new ProjectFindingController(opsMetricsService, findingDiffService, findingQueryService,
                    findingTriageService, findingBackfillService, findingMergeService, projectConfigService,
                    ledgerQueryService, rowEnhancer, progressService, retestSummaryService,
                    aiCalibrationService, followUpFacts);
        }

        @Bean
        VulnerabilityController vulnerabilityController(VulnerabilityService vulnerabilityService,
                                                        VulnerabilityExportService vulnerabilityExportService,
                                                        ProjectConfigService projectConfigService) {
            return new VulnerabilityController(vulnerabilityService, vulnerabilityExportService,
                    projectConfigService);
        }
    }

    @Autowired
    private ProjectFindingController controller;

    @Autowired
    private VulnerabilityController vulnerabilityController;

    @Autowired
    private FindingTriageService findingTriageService;

    @Autowired
    private FindingLedgerQueryService ledgerQueryService;

    @Autowired
    private VulnerabilityService vulnerabilityService;

    @Autowired
    private FindingQueryService findingQueryService;

    @Autowired
    private FindingRegistryProperties properties;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        properties.setServerAuthorizationEnabled(true);
        Map<String, Object> page = new HashMap<String, Object>();
        page.put("items", new ArrayList<ProjectFindingDTO>());
        Mockito.when(ledgerQueryService.listFindings(Mockito.any(FindingListQuery.class))).thenReturn(page);
        Mockito.when(ledgerQueryService.listAssignableUsers())
                .thenReturn(Collections.<com.codeaudit.code_audit_backend.dto.AssignableUserDTO>emptyList());
        Mockito.when(findingQueryService.listActivity(7L, 21L)).thenReturn(Collections.emptyList());
        Mockito.when(findingQueryService.listComments(7L, 21L)).thenReturn(Collections.emptyList());
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(21L);
        Mockito.when(findingTriageService.updateFindingStatus(Mockito.eq(7L), Mockito.eq(21L),
                Mockito.any(), Mockito.anyString())).thenReturn(dto);
        mockMvc = MockMvcBuilders.standaloneSetup(controller, vulnerabilityController)
                .setControllerAdvice(new GlobalExceptionHandler())
                .build();
    }

    @AfterEach
    void clearSecurity() {
        SecurityContextHolder.clearContext();
        properties.setServerAuthorizationEnabled(true);
        Mockito.clearInvocations(findingTriageService, vulnerabilityService);
    }

    /* ───────────────────── 有权限 ───────────────────── */

    @Test
    void updateStatusPermissionHoldersCanWrite() throws Exception {
        authenticate("alice", UPDATE);

        mockMvc.perform(json(patch(BASE + "/findings/21/status"), "{\"status\":\"confirmed\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(21));
        Mockito.verify(findingTriageService).updateFindingStatus(Mockito.eq(7L), Mockito.eq(21L),
                Mockito.any(), Mockito.eq("alice"));
    }

    @Test
    void superAdminRoleIsAllowedEvenWithoutThePermissionCode() throws Exception {
        authenticate("root", "ROLE_SUPER_ADMIN");

        mockMvc.perform(json(patch(BASE + "/findings/21/status"), "{\"status\":\"confirmed\"}"))
                .andExpect(status().isOk());
        // 删除未关联台账的快照行同理
        mockMvc.perform(delete("/api/vulnerabilities/31"))
                .andExpect(status().isNoContent());
        Mockito.verify(vulnerabilityService).deleteVulnerability(31L);
    }

    @Test
    void deletePermissionHoldersCanDeleteUnlinkedSnapshotRows() throws Exception {
        authenticate("auditor", DELETE);

        mockMvc.perform(delete("/api/vulnerabilities/32"))
                .andExpect(status().isNoContent());
        Mockito.verify(vulnerabilityService).deleteVulnerability(32L);
    }

    /* ───────────────────── 无权限 ───────────────────── */

    @Test
    void plainUsersGet403OnEveryDisposalWriteEndpoint_andTheServiceIsNeverCalled() throws Exception {
        authenticate("dev", "ROLE_USER");

        List<MockHttpServletRequestBuilder> writes = Arrays.asList(
                json(patch(BASE + "/findings/21/status"), "{\"status\":\"confirmed\"}"),
                json(patch(BASE + "/findings/21/severity"), "{\"severity\":\"HIGH\"}"),
                json(patch(BASE + "/findings/21/assign"), "{\"assigneeUserId\":3}"),
                json(post(BASE + "/findings/21/comments"), "{\"content\":\"ok\"}"),
                json(post(BASE + "/findings/batch-status"), "{\"findingIds\":[21],\"status\":\"confirmed\"}"),
                post(BASE + "/findings/21/accept-ai-suggestion"),
                post(BASE + "/findings/21/confirm-auto-close"),
                json(post(BASE + "/findings/21/reject-auto-close"), "{\"reason\":\"还在\"}"),
                json(post(BASE + "/findings/21/ai-dissent"), "{\"reason\":\"有白名单\"}"),
                json(post(BASE + "/findings/21/retest-request"), "{\"remark\":\"复测\"}"),
                json(patch("/api/vulnerabilities/31/status"), "{\"status\":\"confirmed\"}"),
                json(org.springframework.test.web.servlet.request.MockMvcRequestBuilders
                        .put("/api/vulnerabilities/31/status"), "{\"status\":\"confirmed\"}"),
                delete("/api/vulnerabilities/31"));
        for (MockHttpServletRequestBuilder write : writes) {
            mockMvc.perform(write).andExpect(status().isForbidden());
        }

        Mockito.verifyNoInteractions(findingTriageService);
        Mockito.verify(vulnerabilityService, Mockito.never()).deleteVulnerability(Mockito.anyLong());
        Mockito.verify(vulnerabilityService, Mockito.never()).updateVulnerabilityStatus(
                Mockito.anyLong(), Mockito.anyString(), Mockito.anyString(), Mockito.any(), Mockito.any());
    }

    @Test
    void permissionDoesNotLeakAcrossActions() throws Exception {
        // 只有改状态的权限：不能删快照行
        authenticate("triager", UPDATE);
        mockMvc.perform(delete("/api/vulnerabilities/31")).andExpect(status().isForbidden());

        // 只有删除的权限：不能改处置状态
        authenticate("cleaner", DELETE);
        mockMvc.perform(json(patch(BASE + "/findings/21/status"), "{\"status\":\"confirmed\"}"))
                .andExpect(status().isForbidden());
        Mockito.verifyNoInteractions(findingTriageService);
    }

    /* ───────────────────── 读接口保持登录可读 ───────────────────── */

    @Test
    void readEndpointsStayReadableForPlainUsers() throws Exception {
        authenticate("viewer", "ROLE_USER");

        mockMvc.perform(get(BASE + "/findings").param("view", "light"))
                .andExpect(status().isOk());
        mockMvc.perform(get(BASE + "/findings/next-step-counts").param("taskId", "500"))
                .andExpect(status().isOk());
        mockMvc.perform(get(BASE + "/findings/fix-clusters"))
                .andExpect(status().isOk());
        mockMvc.perform(get(BASE + "/assignable-users"))
                .andExpect(status().isOk());
        mockMvc.perform(get(BASE + "/findings/pending-auto-close").param("view", "light"))
                .andExpect(status().isOk());
        mockMvc.perform(get(BASE + "/findings/21/activity"))
                .andExpect(status().isOk());
        mockMvc.perform(get(BASE + "/findings/21/comments"))
                .andExpect(status().isOk());
    }

    /* ───────────────────── 开关关闭 ───────────────────── */

    @Test
    void switchOffRestoresTheOldLoginOnlyBehaviour() throws Exception {
        properties.setServerAuthorizationEnabled(false);
        authenticate("dev", "ROLE_USER");

        mockMvc.perform(json(patch(BASE + "/findings/21/status"), "{\"status\":\"confirmed\"}"))
                .andExpect(status().isOk());
        mockMvc.perform(json(post(BASE + "/findings/21/retest-request"), "{\"remark\":\"复测\"}"))
                .andExpect(status().isOk());
        mockMvc.perform(delete("/api/vulnerabilities/32"))
                .andExpect(status().isNoContent());

        Mockito.verify(findingTriageService).updateFindingStatus(Mockito.eq(7L), Mockito.eq(21L),
                Mockito.any(), Mockito.eq("dev"));
        Mockito.verify(vulnerabilityService).deleteVulnerability(32L);
    }

    /* ───────────────────── 开关关闭：只放开权限码校验，操作人仍是登录用户 ───────────────────── */

    private static MockHttpServletRequestBuilder json(MockHttpServletRequestBuilder builder, String body) {
        // 真实链路里 Spring Security 把登录态放进 request.getUserPrincipal()，控制器据此取操作人；
        // standalone MockMvc 不挂过滤器链，这里显式带上。未登录请求在真实链路里走不到方法级校验，不在本测试范围。
        org.springframework.security.core.Authentication authentication =
                SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null) {
            builder.principal(authentication);
        }
        return builder.contentType(MediaType.APPLICATION_JSON).content(body);
    }

    private static void authenticate(String username, String... authorities) {
        TestingAuthenticationToken auth = new TestingAuthenticationToken(username, "n/a", authorities);
        auth.setAuthenticated(true);
        SecurityContextHolder.getContext().setAuthentication(auth);
    }
}
