package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.DashboardStatsDTO;
import com.codeaudit.code_audit_backend.dto.GovernanceDashboardDTO;
import com.codeaudit.code_audit_backend.service.DashboardService;
import com.codeaudit.code_audit_backend.service.governance.GovernanceDashboardService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.ArrayList;
import java.util.Collections;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** {@code GET /api/dashboard/governance}：两个筛选参数都可省（都不给 = 全部）；范围外的 id 回 404 带 JSON 原因；/stats 行为不变。 */
@ExtendWith(MockitoExtension.class)
class DashboardControllerGovernanceTest {

    @Mock
    private DashboardService dashboardService;
    @Mock
    private GovernanceDashboardService governanceDashboardService;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(
                new DashboardController(dashboardService, governanceDashboardService)).build();
    }

    @Test
    void governance_withoutParametersCoversEverything() throws Exception {
        when(governanceDashboardService.get(isNull(), isNull())).thenReturn(sample());

        mockMvc.perform(get("/api/dashboard/governance"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totals.systems").value(1))
                .andExpect(jsonPath("$.totals.open").value(120))
                .andExpect(jsonPath("$.totals.criticalOpen").value(1))
                .andExpect(jsonPath("$.totals.highOpen").value(90))
                .andExpect(jsonPath("$.totals.overdue").value(2))
                .andExpect(jsonPath("$.totals.dueWithin7Days").value(3))
                .andExpect(jsonPath("$.totals.newSincePrevious").value(10))
                .andExpect(jsonPath("$.totals.diffAvailable").value(true))
                .andExpect(jsonPath("$.totals.incompleteScans").value(1))
                .andExpect(jsonPath("$.totals.pendingReverify").value(14))
                .andExpect(jsonPath("$.totals.riskAccepted").value(1))
                .andExpect(jsonPath("$.systems[0].systemId").value(1))
                .andExpect(jsonPath("$.systems[0].systemName").value("ERP"))
                .andExpect(jsonPath("$.systems[0].businessLineId").value(3))
                .andExpect(jsonPath("$.systems[0].businessLineName").value("核心交易"))
                .andExpect(jsonPath("$.systems[0].projectCount").value(4))
                .andExpect(jsonPath("$.systems[0].open").value(120))
                .andExpect(jsonPath("$.systems[0].confirmed").value(31))
                .andExpect(jsonPath("$.systems[0].lastScanAt").value("2026-11-11T00:36:00"))
                .andExpect(jsonPath("$.systems[0].lastScanComplete").value(false))
                .andExpect(jsonPath("$.systems[0].incompleteReasons[0]").value("调用链查询被截断"))
                .andExpect(jsonPath("$.systems[0].diffFromPrevious.added").value(10))
                .andExpect(jsonPath("$.systems[0].diffFromPrevious.fixed").value(5))
                .andExpect(jsonPath("$.systems[0].diffFromPrevious.regressed").value(1))
                .andExpect(jsonPath("$.businessLines[0].businessLineId").value(3))
                .andExpect(jsonPath("$.businessLines[0].systemCount").value(1))
                .andExpect(jsonPath("$.businessLines[0].highOpen").value(100));
    }

    @Test
    void governance_passesBothFiltersThrough() throws Exception {
        when(governanceDashboardService.get(3L, 1L)).thenReturn(sample());

        mockMvc.perform(get("/api/dashboard/governance").param("businessLineId", "3").param("systemId", "1"))
                .andExpect(status().isOk());

        verify(governanceDashboardService).get(3L, 1L);
    }

    @Test
    void governance_returns404WithAJsonReasonForIdsOutsideTheScope() throws Exception {
        when(governanceDashboardService.get(isNull(), eq(404L)))
                .thenThrow(new IllegalArgumentException("系统不存在: 404"));
        when(governanceDashboardService.get(eq(77L), isNull()))
                .thenThrow(new IllegalArgumentException("业务线不存在: 77"));

        mockMvc.perform(get("/api/dashboard/governance").param("systemId", "404"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").value("系统不存在: 404"));
        mockMvc.perform(get("/api/dashboard/governance").param("businessLineId", "77"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.message").value("业务线不存在: 77"));
    }

    @Test
    void governance_returns500InsteadOfLeakingTheStackTrace() throws Exception {
        when(governanceDashboardService.get(isNull(), isNull())).thenThrow(new IllegalStateException("boom /jdbc:mysql://secret"));

        mockMvc.perform(get("/api/dashboard/governance"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.errorCode").exists());
    }

    @Test
    void stats_keepsItsExistingShapeAndBehaviour() throws Exception {
        DashboardStatsDTO stats = new DashboardStatsDTO();
        stats.setTotalProjects(4L);
        when(dashboardService.getDashboardStats()).thenReturn(stats);

        mockMvc.perform(get("/api/dashboard/stats"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalProjects").value(4));

        verify(dashboardService).getDashboardStats();
    }

    private static GovernanceDashboardDTO sample() {
        return GovernanceDashboardDTO.builder()
                .totals(GovernanceDashboardDTO.Totals.builder()
                        .systems(1).projects(4).open(120).criticalOpen(1).highOpen(90).overdue(2).dueWithin7Days(3)
                        .newSincePrevious(10).diffAvailable(true).incompleteScans(1).pendingReverify(14).riskAccepted(1)
                        .build())
                .systems(new ArrayList<>(Collections.singletonList(GovernanceDashboardDTO.SystemRow.builder()
                        .systemId(1L).systemName("ERP").businessLineId(3L).businessLineName("核心交易")
                        .projectCount(4).open(120).confirmed(31).criticalOpen(1).highOpen(90).overdue(2)
                        .dueWithin7Days(3).pendingReverify(14).riskAccepted(1)
                        .lastScanAt("2026-11-11T00:36:00").lastScanTaskId(991L).lastScanComplete(false)
                        .incompleteReasons(new ArrayList<>(Collections.singletonList("调用链查询被截断")))
                        .diffFromPrevious(GovernanceDashboardDTO.DiffSummary.builder()
                                .added(10).fixed(5).regressed(1).diffAvailable(true).baselineAvailable(true).build())
                        .build())))
                .businessLines(new ArrayList<>(Collections.singletonList(GovernanceDashboardDTO.BusinessLineRow.builder()
                        .businessLineId(3L).businessLineName("核心交易").systemCount(1).criticalOpen(1).highOpen(100)
                        .overdue(2).dueWithin7Days(3).build())))
                .build();
    }
}
