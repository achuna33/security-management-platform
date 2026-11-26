package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.DerivedEntryRepairService;
import com.codeaudit.code_audit_backend.audit.ai.DerivedEntryRepairService.RepairReport;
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
 * 派生链路入口一致性存量修复接口（AVUL-SAST-00022004 复发形态整改 W3）：
 * 改库的操作必须显式放弃预演才写库，且仅超级管理员可调用（/api/system/** 在 URL 层
 * 只要求登录，权限靠方法级注解）。
 */
@ExtendWith(MockitoExtension.class)
class DerivedEntryRepairControllerTest {

    private static final String PATH = "/api/system/audit-paths/derived-entry-repair";

    @Mock
    private DerivedEntryRepairService repairService;
    @Mock
    private AiAuditLogService aiAuditLogService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(
                new DerivedEntryRepairController(repairService, aiAuditLogService)).build();
    }

    @Test
    void 不带dryRun参数时只预演不写库() throws Exception {
        when(repairService.repair(226L, true)).thenReturn(new RepairReport(
                true, 226L, 3, 8, false,
                java.util.Collections.<DerivedEntryRepairService.PathFinding>emptyList(),
                java.util.Collections.<DerivedEntryRepairService.PathFinding>emptyList(),
                java.util.Collections.<DerivedEntryRepairService.AggregateFinding>emptyList(), 0, 0));

        mockMvc.perform(post(PATH).param("projectId", "226"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(true))
                .andExpect(jsonPath("$.projectId").value(226))
                .andExpect(jsonPath("$.scannedDerivedPaths").value(3))
                .andExpect(jsonPath("$.scannedVulnRows").value(8));
    }

    @Test
    void 显式dryRun为false才真正写库() throws Exception {
        when(repairService.repair(226L, false)).thenReturn(new RepairReport(
                false, 226L, 3, 8, false,
                java.util.Collections.<DerivedEntryRepairService.PathFinding>emptyList(),
                java.util.Collections.<DerivedEntryRepairService.PathFinding>emptyList(),
                java.util.Collections.<DerivedEntryRepairService.AggregateFinding>emptyList(), 1, 2));

        mockMvc.perform(post(PATH).param("projectId", "226").param("dryRun", "false"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.dryRun").value(false))
                .andExpect(jsonPath("$.resetPaths").value(1))
                .andExpect(jsonPath("$.clearedAggregates").value(2));

        verify(repairService).repair(226L, false);
    }

    /** 改库的管理操作必须留审计痕迹：谁、对哪个项目、预演还是实做、结果如何。 */
    @Test
    void 每次调用都写一条审计日志() throws Exception {
        when(repairService.repair(226L, true)).thenReturn(new RepairReport(
                true, 226L, 3, 8, true,
                java.util.Collections.<DerivedEntryRepairService.PathFinding>emptyList(),
                java.util.Collections.<DerivedEntryRepairService.PathFinding>emptyList(),
                java.util.Collections.<DerivedEntryRepairService.AggregateFinding>emptyList(), 0, 0));

        mockMvc.perform(post(PATH).param("projectId", "226"))
                .andExpect(status().isOk());

        ArgumentCaptor<AiAuditLogRecord> audit = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(aiAuditLogService).record(audit.capture());
        assertEquals("DERIVED_ENTRY_REPAIR", audit.getValue().getEventType());
        assertEquals(Long.valueOf(226L), audit.getValue().getProjectId());
        assertEquals(Boolean.TRUE, audit.getValue().getDetails().get("dryRun"));
        assertEquals(Boolean.TRUE, audit.getValue().getDetails().get("truncated"));
        assertEquals(3, audit.getValue().getDetails().get("scannedDerivedPaths"));
        assertEquals(8, audit.getValue().getDetails().get("scannedVulnRows"));
    }

    @Test
    void 缺projectId返回400() throws Exception {
        mockMvc.perform(post(PATH)).andExpect(status().isBadRequest());
    }

    @Test
    void 接口须声明超级管理员权限() throws Exception {
        PreAuthorize preAuthorize = DerivedEntryRepairController.class
                .getMethod("derivedEntryRepair", Long.class, boolean.class)
                .getAnnotation(PreAuthorize.class);

        assertNotNull(preAuthorize, "改库的管理接口必须有方法级权限注解");
        assertEquals("hasAuthority('ROLE_SUPER_ADMIN')", preAuthorize.value());
    }
}
