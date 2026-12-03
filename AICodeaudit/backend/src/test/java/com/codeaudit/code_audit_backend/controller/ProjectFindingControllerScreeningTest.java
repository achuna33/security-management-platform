package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.finding.FindingBackfillService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingLedgerQueryService;
import com.codeaudit.code_audit_backend.finding.FindingListQuery;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingQueryService;
import com.codeaudit.code_audit_backend.finding.FindingRowEnhancer;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.finding.OpsMetricsService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 发现看板台账列表的甄别标记与 AI 审计开关：结果体验重做后，甄别标记由查询服务在行增强里按当页 findingId
 * 批量补记（口径见 FindingRowEnhancerTest），控制器只负责把参数交给查询服务并原样透出响应。
 */
@ExtendWith(MockitoExtension.class)
class ProjectFindingControllerScreeningTest {

    private static final Long PROJECT_ID = 7L;

    @Mock
    private OpsMetricsService opsMetricsService;
    @Mock
    private FindingDiffService findingDiffService;
    @Mock
    private FindingQueryService findingQueryService;
    @Mock
    private FindingTriageService findingTriageService;
    @Mock
    private FindingBackfillService findingBackfillService;
    @Mock
    private FindingMergeService findingMergeService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private FindingLedgerQueryService ledgerQueryService;
    @Mock
    private FindingRowEnhancer rowEnhancer;
    @Mock
    private com.codeaudit.code_audit_backend.finding.FindingProgressService progressService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.RetestSummaryService retestSummaryService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.AiCalibrationService aiCalibrationService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.FindingFollowUpFacts followUpFacts;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new ProjectFindingController(
                opsMetricsService, findingDiffService, findingQueryService, findingTriageService,
                findingBackfillService, findingMergeService, projectConfigService,
                ledgerQueryService, rowEnhancer, progressService, retestSummaryService, aiCalibrationService,
                followUpFacts)).build();
    }

    @Test
    void listFindingsCarriesScreeningFlagAndAiAuditSwitch() throws Exception {
        when(ledgerQueryService.listFindings(any(FindingListQuery.class)))
                .thenReturn(page(Boolean.FALSE, finding(1L, Boolean.TRUE), finding(2L, Boolean.FALSE),
                        finding(3L, Boolean.FALSE)));

        mockMvc.perform(get("/api/projects/7/findings").param("page", "0").param("size", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aiAuditEnabled").value(false))
                .andExpect(jsonPath("$.items[0].requiresLlmScreening").value(true))
                .andExpect(jsonPath("$.items[1].requiresLlmScreening").value(false))
                .andExpect(jsonPath("$.items[2].requiresLlmScreening").value(false));
    }

    @Test
    void listFindingsKeepsTheLegacyParameterShapeForExistingCallers() throws Exception {
        when(ledgerQueryService.listFindings(any(FindingListQuery.class))).thenReturn(page(Boolean.TRUE));

        mockMvc.perform(get("/api/projects/7/findings").param("page", "0").param("size", "500"))
                .andExpect(status().isOk())
                // 项目配置缺省（null）按开启
                .andExpect(jsonPath("$.aiAuditEnabled").value(true))
                .andExpect(jsonPath("$.items").isEmpty());

        // 看板既有的调用形态（kind/status/severity/page/size）原样到达查询服务
        ArgumentCaptor<FindingListQuery> query = ArgumentCaptor.forClass(FindingListQuery.class);
        verify(ledgerQueryService).listFindings(query.capture());
        assertEquals(0, query.getValue().getPage());
        assertEquals(500, query.getValue().getSize());
        assertNull(query.getValue().getView());
    }

    private static Map<String, Object> page(Boolean aiAuditEnabled, ProjectFindingDTO... items) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("projectId", PROJECT_ID);
        body.put("page", 0);
        body.put("size", items.length == 0 ? 500 : 20);
        body.put("total", items.length);
        body.put("items", new ArrayList<>(Arrays.asList(items)));
        body.put("aiAuditEnabled", aiAuditEnabled);
        return body;
    }

    private static ProjectFindingDTO finding(Long id, Boolean requiresLlmScreening) {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(id);
        dto.setProjectId(PROJECT_ID);
        dto.setStatus("open");
        dto.setRequiresLlmScreening(requiresLlmScreening);
        return dto;
    }
}
