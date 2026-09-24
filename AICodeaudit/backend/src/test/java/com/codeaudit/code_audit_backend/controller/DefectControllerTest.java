package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.component.ComponentScanQueryService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(MockitoExtension.class)
class DefectControllerTest {

    private static final Long PROJECT_ID = 7L;
    private static final Long TASK_ID = 31L;

    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private ComponentScanQueryService componentScanQueryService;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private com.codeaudit.code_audit_backend.repository.AuditTaskRepository auditTaskRepository;

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders.standaloneSetup(new DefectController(
                vulnerabilityService, componentScanQueryService, projectConfigService,
                auditTaskRepository)).build();
    }

    @Test
    void returnsFindingEngineDegradationAndEntryReachAlongsideTaskEngine() throws Exception {
        VulnerabilityDTO defect = new VulnerabilityDTO();
        defect.setId(101L);
        defect.setProjectId(PROJECT_ID);
        defect.setType("injection");
        defect.setSeverity("high");
        defect.setEngine(AnalysisEngineCodes.INTERNAL);
        defect.setDegradationReason("worker unavailable");
        Map<String, Object> chain = new LinkedHashMap<>();
        chain.put("entryType", "http");
        chain.put("nodes", Arrays.asList("entry-handler", "sink-method"));
        defect.setEntryReach(Collections.singletonList(chain));

        when(vulnerabilityService.getVulnerabilitiesByFilter(
                PROJECT_ID, TASK_ID, AnalysisEngineCodes.GO_DEEP, null, null))
                .thenReturn(Collections.singletonList(defect));
        when(componentScanQueryService.getComponentSummary(
                PROJECT_ID, TASK_ID, AnalysisEngineCodes.GO_DEEP))
                .thenReturn(Collections.emptyMap());

        mockMvc.perform(get("/api/defects")
                        .param("projectId", "7")
                        .param("taskId", "31")
                        .param("engine", "go-deep"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.taskId").value(31))
                .andExpect(jsonPath("$.engine").value("GO_DEEP"))
                .andExpect(jsonPath("$.defects[0].engine").value("INTERNAL"))
                .andExpect(jsonPath("$.defects[0].degradationReason").value("worker unavailable"))
                .andExpect(jsonPath("$.defects[0].entryReach[0].entryType").value("http"))
                .andExpect(jsonPath("$.defects[0].entryReach[0].nodes[1]").value("sink-method"));
    }
}
