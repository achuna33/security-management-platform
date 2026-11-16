package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.cpg.CPGParserEngine;
import com.codeaudit.code_audit_backend.exception.GlobalExceptionHandler;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.scan.ProjectGraphMutationGuard;
import com.codeaudit.code_audit_backend.scan.hygiene.Neo4jGraphHygieneService;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.ProjectService;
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

import java.util.Collections;

import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 校验 {@link ClearDataController} 的类级 @PreAuthorize（SUPER_ADMIN / perm:system:data:clear）
 * 真实生效：普通用户 403 且服务零调用；两种授权主体放行并正确委托清空服务。
 * 图变更锁用真 {@link ProjectGraphMutationGuard}（mock 仓库无活跃任务），
 * {@link GlobalExceptionHandler} 把 AccessDeniedException 映射为 403。
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration(classes = ClearDataControllerSecurityTest.SecurityTestConfig.class)
class ClearDataControllerSecurityTest {

    @Configuration
    @EnableGlobalMethodSecurity(prePostEnabled = true, proxyTargetClass = true)
    static class SecurityTestConfig {
        @Bean
        AuditTaskService auditTaskService() {
            return Mockito.mock(AuditTaskService.class);
        }

        @Bean
        CPGParserEngine cpgParserEngine() {
            return Mockito.mock(CPGParserEngine.class);
        }

        @Bean
        ProjectRepository projectRepository() {
            ProjectRepository repository = Mockito.mock(ProjectRepository.class);
            when(repository.findAll()).thenReturn(Collections.<Project>emptyList());
            return repository;
        }

        @Bean
        ProjectService projectService() {
            return Mockito.mock(ProjectService.class);
        }

        @Bean
        ProjectGraphMutationGuard projectGraphMutationGuard(AuditTaskService auditTaskService) {
            // 真实 guard：Lease 为私有构造 final 类不可 mock；依赖仓库 mock 出"无活跃任务"
            return new ProjectGraphMutationGuard(
                    Mockito.mock(com.codeaudit.code_audit_backend.repository.AuditTaskRepository.class));
        }

        @Bean
        Neo4jGraphHygieneService graphHygieneService() {
            return Mockito.mock(Neo4jGraphHygieneService.class);
        }

        @Bean
        ClearDataController clearDataController(AuditTaskService auditTaskService,
                                                CPGParserEngine cpgParserEngine,
                                                ProjectRepository projectRepository,
                                                ProjectService projectService,
                                                ProjectGraphMutationGuard guard,
                                                Neo4jGraphHygieneService graphHygieneService) {
            return new ClearDataController(auditTaskService, cpgParserEngine, projectRepository,
                    projectService, guard, graphHygieneService);
        }
    }

    @Autowired
    private ClearDataController controller;

    @Autowired
    private AuditTaskService auditTaskService;

    @Autowired
    private ProjectService projectService;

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
        Mockito.clearInvocations(auditTaskService, projectService);
    }

    private void authenticate(String... authorities) {
        SecurityContextHolder.getContext().setAuthentication(
                new TestingAuthenticationToken("tester", "n/a", authorities));
    }

    @Test
    void plainUserGets403AndNoServiceCallOnClearTasks() throws Exception {
        authenticate("ROLE_USER");
        mockMvc.perform(post("/api/clear/audit-tasks")).andExpect(status().isForbidden());
        verify(auditTaskService, Mockito.never()).deleteAllAuditTasks();
    }

    @Test
    void superAdminCanClearAllAuditTasks() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        mockMvc.perform(post("/api/clear/audit-tasks")).andExpect(status().isNoContent());
        verify(auditTaskService).deleteAllAuditTasks();
    }

    @Test
    void dataClearPermissionHoldersCanClearAllAuditTasks() throws Exception {
        authenticate("perm:system:data:clear");
        mockMvc.perform(post("/api/clear/audit-tasks")).andExpect(status().isNoContent());
        verify(auditTaskService).deleteAllAuditTasks();
    }

    @Test
    void superAdminClearAllDelegatesToBothServices() throws Exception {
        authenticate("ROLE_SUPER_ADMIN");
        mockMvc.perform(post("/api/clear/all")).andExpect(status().isNoContent());
        verify(auditTaskService).deleteAllAuditTasks();
        verify(projectService).deleteAllProjects();
    }

    @Test
    void plainUserGets403OnClearAll() throws Exception {
        authenticate("ROLE_USER");
        mockMvc.perform(post("/api/clear/all")).andExpect(status().isForbidden());
        verify(auditTaskService, Mockito.never()).deleteAllAuditTasks();
        verify(projectService, Mockito.never()).deleteAllProjects();
    }
}
