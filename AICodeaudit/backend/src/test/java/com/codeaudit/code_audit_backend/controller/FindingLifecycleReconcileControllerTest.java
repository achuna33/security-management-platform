package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.finding.FindingLifecycleReconcileService;
import com.codeaudit.code_audit_backend.finding.FindingLifecycleReconcileService.ReconcileReport;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 台账存量巡检与纠正接口（TODO-235）：改库的操作必须显式放弃预演才执行，
 * 且仅超级管理员可调用（/api/system/** 在 URL 层只要求登录，权限靠方法级注解）。
 */
@ExtendWith(MockitoExtension.class)
class FindingLifecycleReconcileControllerTest {

    private static final String PATH = "/api/system/findings/lifecycle-reconcile";

    @Mock
    private FindingLifecycleReconcileService reconcileService;
    @Mock
    private AiAuditLogService aiAuditLogService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(
                new FindingLifecycleReconcileController(reconcileService, aiAuditLogService)).build();
    }

    @Test
    void 不带dryRun参数时只出报告不写库() throws Exception {
        when(reconcileService.reconcile(226L, true)).thenReturn(ReconcileReport.builder()
                .dryRun(true).projectId(226L).latestTaskId(300L).pendingCandidates(3).build());

        mockMvc.perform(post(PATH).param("projectId", "226"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.projectId").value(226))
                .andExpect(jsonPath("$.latestTaskId").value(300))
                .andExpect(jsonPath("$.pendingCandidates").value(3))
                .andExpect(jsonPath("$.suspicious").isEmpty())
                .andExpect(jsonPath("$.withdrawn").value(0));
    }

    @Test
    void 显式dryRun为false才真正纠正() throws Exception {
        when(reconcileService.reconcile(226L, false)).thenReturn(ReconcileReport.builder()
                .dryRun(false).projectId(226L).latestTaskId(300L).pendingCandidates(3).withdrawn(2).build());

        mockMvc.perform(post(PATH).param("projectId", "226").param("dryRun", "false"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(false))
                .andExpect(jsonPath("$.withdrawn").value(2));

        verify(reconcileService).reconcile(226L, false);
    }

    /** 改库的管理操作必须留审计痕迹：谁、对哪个项目、预演还是实做、结果如何。 */
    @Test
    void 每次调用都写一条审计日志() throws Exception {
        when(reconcileService.reconcile(226L, true)).thenReturn(ReconcileReport.builder()
                .dryRun(true).projectId(226L).latestTaskId(300L).pendingCandidates(3).withdrawn(0).build());

        mockMvc.perform(post(PATH).param("projectId", "226"))
                .andExpect(status().isOk());

        ArgumentCaptor<AiAuditLogRecord> audit = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService).record(audit.capture());
        assertEquals("FINDING_LIFECYCLE_RECONCILE", audit.getValue().getEventType());
        assertEquals(Long.valueOf(226L), audit.getValue().getProjectId());
        assertEquals(Boolean.TRUE, audit.getValue().getDetails().get("dryRun"));
        assertEquals(3, audit.getValue().getDetails().get("pendingCandidates"));
    }

    @Test
    void 缺projectId返回400() throws Exception {
        mockMvc.perform(post(PATH)).andExpect(status().isBadRequest());
    }

    @Test
    void 接口须声明超级管理员权限() throws Exception {
        PreAuthorize preAuthorize = FindingLifecycleReconcileController.class
                .getMethod("reconcile", Long.class, boolean.class)
                .getAnnotation(PreAuthorize.class);

        assertNotNull(preAuthorize, "可能改库的管理接口必须有方法级权限注解");
        assertEquals("hasAuthority('ROLE_SUPER_ADMIN')", preAuthorize.value());
    }
}
