package com.codeaudit.code_audit_backend.audit.ai.debrief;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentOutcome;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentRuntime;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 11-跨缺陷复盘：服务编排（无结论 400 / LLM 失败 500 语义 / 结构化解析透出）与解析器。
 */
class AuditDebriefServiceTest {

    private VulnerabilityService vulnerabilityService;
    private ProjectConfigService projectConfigService;
    private AiAuditLogService logService;
    private NativeAgentRuntime runtime;
    private AuditDebriefService service;

    @BeforeEach
    void setUp() {
        vulnerabilityService = mock(VulnerabilityService.class);
        projectConfigService = mock(ProjectConfigService.class);
        logService = mock(AiAuditLogService.class);
        runtime = mock(NativeAgentRuntime.class);
        service = new AuditDebriefService(vulnerabilityService, logService, runtime, projectConfigService);
    }

    private static final Long PROJECT_ID = 7L;

    /** 桩：不带引擎口径的项目行（回退路径）；带结论的行即已审集合。 */
    private void projectRows(List<VulnerabilityDTO> all) {
        when(vulnerabilityService.getVulnerabilitiesByProjectId(PROJECT_ID)).thenReturn(all);
    }

    @Test
    void debriefFollowsTheLedgerScopeOfTheProjectEngine() {
        // 与批次报告、台账同范围：项目配置引擎的最近一次成功扫描任务；不落到其它引擎的任务上
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setEngine(AnalysisEngineCodes.NODE_SAST);
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);
        when(vulnerabilityService.getVulnerabilitiesByProjectId(7L, AnalysisEngineCodes.NODE_SAST)).thenReturn(
                new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(9L, null, null), vuln(2L, "误报", "同净化器已证"))));
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        outcome.setFullAnswer("```json\n{\"summary\":\"台账口径\",\"patterns\":[]}\n```");
        when(runtime.run(any(), isNull())).thenReturn(outcome);

        assertTrue(service.debrief(7L).containsKey("summary"));
        verify(vulnerabilityService, never()).getVulnerabilitiesByProjectId(7L);
    }

    private static VulnerabilityDTO vuln(long id, String conclusion, String result) {
        VulnerabilityDTO v = new VulnerabilityDTO();
        v.setId(id);
        v.setType("XXE");
        v.setFile("com/flux/Foo.class");
        v.setMethodName("run");
        v.setAiAuditConclusion(conclusion);
        v.setAiAuditResult(result);
        return v;
    }

    @Test
    void noAuditedDefectsRejected() {
        projectRows(new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(1L, null, null))));
        assertThrows(IllegalArgumentException.class, () -> service.debrief(7L));
    }

    @Test
    void emptyAnswerSurfacesErrorAndRecordsFailure() {
        projectRows(new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(1L, "误报", null))));
        NativeAgentOutcome empty = new NativeAgentOutcome();
        empty.setFullAnswer("");
        empty.setError("model down");
        when(runtime.run(any(), isNull())).thenReturn(empty);

        assertThrows(IllegalStateException.class, () -> service.debrief(7L));
        verify(logService).record(any());
    }

    @Test
    void structuredAnswerParsedAndExposed() {
        projectRows(new ArrayList<VulnerabilityDTO>(Arrays.asList(
                        vuln(1L, "误报", "同净化器已证"),
                        vuln(2L, "确认为漏洞", "无净化直达"))));
        NativeAgentOutcome outcome = new NativeAgentOutcome();
        outcome.setFullAnswer("```json\n{\"summary\":\"MD5 相关聚类\",\"patterns\":[{\"title\":\"同根因：弱哈希工具类\","
                + "\"severity\":\"medium\",\"analysis\":\"三处共用\",\"suggestion\":\"统一替换\",\"affectedDefectIds\":[1,2]}],"
                + "\"falsePositiveSuspects\":[{\"defectId\":1,\"reason\":\"净化在所有路径生效\"}]}\n```");
        outcome.setModel("deepseek-v4-flash");
        when(runtime.run(any(), isNull())).thenReturn(outcome);

        Map<String, Object> body = service.debrief(7L);
        assertEquals("MD5 相关聚类", body.get("summary"));
        List<Map<String, Object>> patterns = (List<Map<String, Object>>) body.get("patterns");
        assertEquals(1, patterns.size());
        assertEquals("同根因：弱哈希工具类", patterns.get(0).get("title"));
        assertEquals(Arrays.asList(1L, 2L), patterns.get(0).get("affectedDefectIds"));
        List<Map<String, Object>> suspects = (List<Map<String, Object>>) body.get("falsePositiveSuspects");
        assertEquals(Long.valueOf(1L), suspects.get(0).get("defectId"));
        assertEquals(Boolean.TRUE, body.get("structured"));
        ArgumentCaptor<com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord> captor =
                ArgumentCaptor.forClass(com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord.class);
        verify(logService).record(captor.capture());
        assertTrue(captor.getValue().getEventType().endsWith("DEBRIEF_COMPLETED")
                || "DEBRIEF_COMPLETED".equals(captor.getValue().getEventType()));
    }

    @Test
    void parserToleratesMissingJson() {
        DebriefAnswer answer = DebriefAnswerParser.parse("模型自由发挥没有结构化输出");
        assertEquals(false, answer.isJsonPresent());
        assertTrue(answer.getPatterns().isEmpty());
    }
}
