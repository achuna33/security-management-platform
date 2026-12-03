package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.finding.FindingBackfillService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingLedgerQueryService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingQueryService;
import com.codeaudit.code_audit_backend.finding.FindingRowEnhancer;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.finding.OpsMetricsService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 驳回「疑似已修复」接口（TODO-235）：请求体可选。既有前端发空对象 `{}`，必须与不带请求体一样视为未填原因；
 * 新前端在弹窗里填的原因要原样传到服务层。
 */
@ExtendWith(MockitoExtension.class)
class ProjectFindingControllerRejectAutoCloseTest {

    private static final String PATH = "/api/projects/7/findings/21/reject-auto-close";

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
    void 既有前端的空对象请求体视为未填原因() throws Exception {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(21L);
        dto.setStatus("open");
        when(findingTriageService.rejectAutoClose(7L, 21L, "api", null)).thenReturn(dto);

        mockMvc.perform(post(PATH).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(21))
                .andExpect(jsonPath("$.status").value("open"));
    }

    @Test
    void 不带请求体同样可用() throws Exception {
        when(findingTriageService.rejectAutoClose(7L, 21L, "api", null)).thenReturn(new ProjectFindingDTO());

        mockMvc.perform(post(PATH))
                .andExpect(status().isOk());

        verify(findingTriageService).rejectAutoClose(eq(7L), eq(21L), eq("api"), isNull());
    }

    @Test
    void 弹窗填写的驳回原因传到服务层() throws Exception {
        when(findingTriageService.rejectAutoClose(7L, 21L, "api", "扫描器对该写法存在盲区"))
                .thenReturn(new ProjectFindingDTO());

        mockMvc.perform(post(PATH).contentType(MediaType.APPLICATION_JSON)
                        .content("{\"reason\":\"扫描器对该写法存在盲区\"}"))
                .andExpect(status().isOk());

        verify(findingTriageService).rejectAutoClose(7L, 21L, "api", "扫描器对该写法存在盲区");
    }

    @Test
    void 不在复核队列时返回400() throws Exception {
        when(findingTriageService.rejectAutoClose(7L, 21L, "api", null))
                .thenThrow(new FindingTriageService.FindingTriageException(400, "该台账不在自动关闭复核队列中"));

        mockMvc.perform(post(PATH).contentType(MediaType.APPLICATION_JSON).content("{}"))
                .andExpect(status().isBadRequest());
    }
}
