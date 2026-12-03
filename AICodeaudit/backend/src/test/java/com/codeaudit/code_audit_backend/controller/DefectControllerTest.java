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

    // ── 前端内存整改 P2：分页行剥离 aiAuditResult / audit-detail 按需端点（§5.1）──────

    @Test
    void pagedRowsStripAiAuditResultButKeepLightConclusionFields() throws Exception {
        VulnerabilityDTO defect = new VulnerabilityDTO();
        defect.setId(102L);
        defect.setProjectId(PROJECT_ID);
        defect.setType("injection");
        defect.setSeverity("high");
        defect.setAiAuditResult("{\"is_vulnerable\":\"true\",\"review_reason_code\":\"GUARD_LOW_CONFIDENCE\"}");
        defect.setAiAuditConclusion("存在漏洞");

        when(componentScanQueryService.getComponentSummary(PROJECT_ID, null, AnalysisEngineCodes.INTERNAL))
                .thenReturn(Collections.emptyMap());
        when(vulnerabilityService.getVulnerabilityPage(
                PROJECT_ID, null, AnalysisEngineCodes.INTERNAL, 0, 500))
                .thenReturn(pagedResult(defect));

        mockMvc.perform(get("/api/defects")
                        .param("projectId", "7")
                        .param("page", "0")
                        .param("size", "500"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.defects[0].aiAuditConclusion").value("存在漏洞"))
                .andExpect(jsonPath("$.defects[0].reviewReasonCode").value("GUARD_LOW_CONFIDENCE"))
                .andExpect(jsonPath("$.defects[0].aiAuditResult").doesNotExist())
                .andExpect(jsonPath("$.defects[0].callGraph").doesNotExist());
    }

    @Test
    void fullModeStillCarriesAiAuditResult() throws Exception {
        VulnerabilityDTO defect = new VulnerabilityDTO();
        defect.setId(103L);
        defect.setProjectId(PROJECT_ID);
        defect.setType("injection");
        defect.setSeverity("high");
        defect.setAiAuditResult("{\"is_vulnerable\":\"true\"}");

        when(componentScanQueryService.getComponentSummary(PROJECT_ID, null, AnalysisEngineCodes.INTERNAL))
                .thenReturn(Collections.emptyMap());
        when(vulnerabilityService.getVulnerabilitiesByFilter(
                PROJECT_ID, null, AnalysisEngineCodes.INTERNAL, null, null))
                .thenReturn(Collections.singletonList(defect));

        mockMvc.perform(get("/api/defects").param("projectId", "7"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.defects[0].aiAuditResult").exists())
                .andExpect(jsonPath("$.defects[0].reviewReasonCode").doesNotExist());
    }

    @Test
    void auditDetailEndpointReturnsBigFieldsOnDemand() throws Exception {
        VulnerabilityDTO detail = new VulnerabilityDTO();
        detail.setId(102L);
        detail.setAiAuditResult("```json\n{\"is_vulnerable\":\"true\"}\n```");
        detail.setAiAuditConclusion("存在漏洞");
        Map<String, Object> packet = new LinkedHashMap<>();
        packet.put("method", "POST");
        detail.setHttpRequests(Collections.singletonList(packet));

        when(vulnerabilityService.getVulnerabilityDetail(102L)).thenReturn(detail);

        mockMvc.perform(get("/api/defects/102/audit-detail"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(102))
                .andExpect(jsonPath("$.aiAuditResult").isNotEmpty())
                .andExpect(jsonPath("$.aiAuditConclusion").value("存在漏洞"))
                .andExpect(jsonPath("$.httpRequests[0].method").value("POST"));
    }

    @Test
    void auditDetailEndpoint404OnMissingDefect() throws Exception {
        when(vulnerabilityService.getVulnerabilityDetail(999L))
                .thenThrow(new RuntimeException("not found"));
        mockMvc.perform(get("/api/defects/999/audit-detail"))
                .andExpect(status().isNotFound());
    }

    // ── 漏洞甄别口径：行级 requiresLlmScreening 与项目开关 aiAuditEnabled ──

    @Test
    void rowsCarryScreeningFlagAndResponseCarriesAiAuditSwitch() throws Exception {
        VulnerabilityDTO idor = new VulnerabilityDTO();
        idor.setId(103L);
        idor.setProjectId(PROJECT_ID);
        idor.setType("IDOR — 越权访问漏洞");
        VulnerabilityDTO patrolIdor = new VulnerabilityDTO();
        patrolIdor.setId(104L);
        patrolIdor.setProjectId(PROJECT_ID);
        patrolIdor.setType("IDOR");
        patrolIdor.setDiscoverySource("LLM");
        VulnerabilityDTO sqli = new VulnerabilityDTO();
        sqli.setId(105L);
        sqli.setProjectId(PROJECT_ID);
        sqli.setType("SQL_INJECTION");

        when(componentScanQueryService.getComponentSummary(PROJECT_ID, null, AnalysisEngineCodes.INTERNAL))
                .thenReturn(Collections.emptyMap());
        when(vulnerabilityService.getVulnerabilityPage(
                PROJECT_ID, null, AnalysisEngineCodes.INTERNAL, 0, 500))
                .thenReturn(pagedResult(idor, patrolIdor, sqli));
        com.codeaudit.code_audit_backend.dto.ProjectConfigDTO config =
                new com.codeaudit.code_audit_backend.dto.ProjectConfigDTO();
        config.setAiAuditEnabled(Boolean.FALSE);
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);

        // 接口层只打标记不过滤：三类行照常下发，由展示页面按开关决定隐藏
        mockMvc.perform(get("/api/defects")
                        .param("projectId", "7")
                        .param("page", "0")
                        .param("size", "500"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aiAuditEnabled").value(false))
                .andExpect(jsonPath("$.defects.length()").value(3))
                .andExpect(jsonPath("$.defects[0].requiresLlmScreening").value(true))
                .andExpect(jsonPath("$.defects[1].requiresLlmScreening").value(false))
                .andExpect(jsonPath("$.defects[2].requiresLlmScreening").value(false));
    }

    @Test
    void missingProjectConfigCountsAsAiAuditEnabled() throws Exception {
        VulnerabilityDTO idor = new VulnerabilityDTO();
        idor.setId(106L);
        idor.setProjectId(PROJECT_ID);
        idor.setType("AUTH_BYPASS");
        when(componentScanQueryService.getComponentSummary(PROJECT_ID, null, AnalysisEngineCodes.INTERNAL))
                .thenReturn(Collections.emptyMap());
        when(vulnerabilityService.getVulnerabilityPage(
                PROJECT_ID, null, AnalysisEngineCodes.INTERNAL, 0, 500))
                .thenReturn(pagedResult(idor));

        // 项目配置缺省（mock 返回 null）按开启：NULL 按开启，与开关门禁同口径
        mockMvc.perform(get("/api/defects")
                        .param("projectId", "7")
                        .param("page", "0")
                        .param("size", "500"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.aiAuditEnabled").value(true))
                .andExpect(jsonPath("$.defects[0].requiresLlmScreening").value(true));
    }

    private com.codeaudit.code_audit_backend.dto.VulnerabilityPageDTO pagedResult(VulnerabilityDTO... items) {
        // VulnerabilityPageDTO 为简单聚合体，反射构造避免测试对 orch 模块内部构造器的硬依赖
        try {
            com.codeaudit.code_audit_backend.dto.VulnerabilityPageDTO dto =
                    com.codeaudit.code_audit_backend.dto.VulnerabilityPageDTO.class.getDeclaredConstructor().newInstance();
            java.lang.reflect.Field itemsField = com.codeaudit.code_audit_backend.dto.VulnerabilityPageDTO.class
                    .getDeclaredField("items");
            itemsField.setAccessible(true);
            itemsField.set(dto, new java.util.ArrayList<>(Arrays.asList(items)));
            java.lang.reflect.Field totalField = com.codeaudit.code_audit_backend.dto.VulnerabilityPageDTO.class
                    .getDeclaredField("total");
            totalField.setAccessible(true);
            totalField.setLong(dto, items.length);
            return dto;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void callGraphWithSiblingChainsMarksTruncatedWhenMoreExist() throws Exception {
        VulnerabilityDTO detail = new VulnerabilityDTO();
        detail.setId(16654L);
        detail.setCallGraph("{\"relationship\":\"a->b\"}");
        when(vulnerabilityService.getVulnerabilityDetail(16654L)).thenReturn(detail);
        when(vulnerabilityService.findSiblingCallGraphs(16654L, 20))
                .thenReturn(Arrays.asList("{\"relationship\":\"c->d\"}"));
        when(vulnerabilityService.countSiblingCallGraphs(16654L)).thenReturn(67L);

        mockMvc.perform(get("/api/defects/16654/callGraph").param("includeSiblingChains", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.callGraph").value(
                        org.hamcrest.Matchers.containsString("\"truncated\":true")))
                .andExpect(jsonPath("$.callGraph").value(
                        org.hamcrest.Matchers.containsString("\"total\":68")));
    }

    @Test
    void callGraphWithSiblingChainsNotTruncatedWhenAllFit() throws Exception {
        VulnerabilityDTO detail = new VulnerabilityDTO();
        detail.setId(16679L);
        detail.setCallGraph("{\"relationship\":\"a->b\"}");
        when(vulnerabilityService.getVulnerabilityDetail(16679L)).thenReturn(detail);
        when(vulnerabilityService.findSiblingCallGraphs(16679L, 20))
                .thenReturn(Arrays.asList("{\"relationship\":\"c->d\"}"));
        when(vulnerabilityService.countSiblingCallGraphs(16679L)).thenReturn(1L);

        mockMvc.perform(get("/api/defects/16679/callGraph").param("includeSiblingChains", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.callGraph").value(
                        org.hamcrest.Matchers.containsString("\"truncated\":false")))
                .andExpect(jsonPath("$.callGraph").value(
                        org.hamcrest.Matchers.containsString("\"total\":2")));
    }
}
