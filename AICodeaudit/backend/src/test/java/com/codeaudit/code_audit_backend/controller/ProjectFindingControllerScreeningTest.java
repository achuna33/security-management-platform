package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.ProjectFindingDTO;
import com.codeaudit.code_audit_backend.finding.FindingBackfillService;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.finding.FindingQueryService;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.finding.OpsMetricsService;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;

import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * 发现看板台账列表的甄别标记：当页台账行是否「需 LLM 鉴别的 SAST 候选」按 findingId 回查漏洞类型补记，
 * 并随响应下发项目 AI 审计开关——前端据此决定候选与未鉴别条目是否展示。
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
    private VulnerabilityRepository vulnerabilityRepository;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new ProjectFindingController(
                opsMetricsService, findingDiffService, findingQueryService, findingTriageService,
                findingBackfillService, findingMergeService, projectConfigService,
                vulnerabilityRepository)).build();
    }

    @Test
    void listFindingsCarriesScreeningFlagAndAiAuditSwitch() throws Exception {
        when(findingQueryService.listFindings(PROJECT_ID, null, null, null, 0, 20))
                .thenReturn(page(finding(1L), finding(2L), finding(3L)));
        // SAST 来源（存量行来源为空）的控制范式行命中；巡检来源的同类行与污点型不命中
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(new HashSet<>(Arrays.asList(1L, 2L, 3L))))
                .thenReturn(Arrays.asList(
                        new Object[]{1L, "IDOR — 越权访问漏洞", null},
                        new Object[]{2L, "IDOR", "LLM"},
                        new Object[]{3L, "SQL_INJECTION", "SAST"}));
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setAiAuditEnabled(Boolean.FALSE);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);

        mockMvc.perform(get("/api/projects/7/findings").param("page", "0").param("size", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aiAuditEnabled").value(false))
                .andExpect(jsonPath("$.items[0].requiresLlmScreening").value(true))
                .andExpect(jsonPath("$.items[1].requiresLlmScreening").value(false))
                .andExpect(jsonPath("$.items[2].requiresLlmScreening").value(false));
    }

    @Test
    void anyChainRowOfAFindingMarksTheFinding() throws Exception {
        // 同一台账下多条链路行：任一链路行属控制范式 SAST 候选，整条台账即标记
        when(findingQueryService.listFindings(PROJECT_ID, null, null, null, 0, 20))
                .thenReturn(page(finding(4L)));
        when(vulnerabilityRepository.findScreeningRowsByFindingIds(
                new HashSet<>(Collections.singletonList(4L))))
                .thenReturn(Arrays.asList(
                        new Object[]{4L, "XSS", "SAST"},
                        new Object[]{4L, "AUTH_BYPASS", "SAST"}));

        mockMvc.perform(get("/api/projects/7/findings").param("page", "0").param("size", "20"))
                .andExpect(status().isOk())
                // 项目配置缺省（null）按开启
                .andExpect(jsonPath("$.aiAuditEnabled").value(true))
                .andExpect(jsonPath("$.items[0].requiresLlmScreening").value(true));
    }

    @Test
    void emptyPageSkipsTheVulnerabilityLookup() throws Exception {
        when(findingQueryService.listFindings(PROJECT_ID, null, null, null, 0, 20))
                .thenReturn(page());

        mockMvc.perform(get("/api/projects/7/findings").param("page", "0").param("size", "20"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items").isEmpty());

        verify(vulnerabilityRepository, never()).findScreeningRowsByFindingIds(anyCollection());
    }

    private static Map<String, Object> page(ProjectFindingDTO... items) {
        Map<String, Object> body = new HashMap<String, Object>();
        body.put("projectId", PROJECT_ID);
        body.put("page", 0);
        body.put("size", 20);
        body.put("total", items.length);
        body.put("items", new java.util.ArrayList<>(Arrays.asList(items)));
        return body;
    }

    private static ProjectFindingDTO finding(Long id) {
        ProjectFindingDTO dto = new ProjectFindingDTO();
        dto.setId(id);
        dto.setProjectId(PROJECT_ID);
        dto.setStatus("open");
        return dto;
    }
}
