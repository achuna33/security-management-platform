package com.codeaudit.code_audit_backend.audit.ai.report;

import com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService;
import com.codeaudit.code_audit_backend.audit.ai.debrief.AuditDebriefService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 12-批次审计报告：模型组装——一句话结论分档、明细行（链路径/判定中文/链处置）、
 * 覆盖统计对账、Markdown 渲染一致性、复盘段可跳过。
 */
class BatchAuditReportServiceTest {

    private VulnerabilityService vulnerabilityService;
    private AuditChainStoreService chainStoreService;
    private AuditDebriefService debriefService;
    private JdbcTemplate jdbc;
    private BatchAuditReportService service;

    @BeforeEach
    void setUp() {
        vulnerabilityService = mock(VulnerabilityService.class);
        chainStoreService = mock(AuditChainStoreService.class);
        debriefService = mock(AuditDebriefService.class);
        jdbc = mock(JdbcTemplate.class);
        service = new BatchAuditReportService(vulnerabilityService, chainStoreService, debriefService, jdbc);
    }

    private static VulnerabilityDTO vuln(long id, String conclusion, String severity, String aggregate) {
        VulnerabilityDTO v = new VulnerabilityDTO();
        v.setId(id);
        v.setType("XXE");
        v.setSeverity(severity);
        v.setFile("com/flux/Foo.class");
        v.setMethodName("run");
        v.setAiAuditConclusion(conclusion);
        v.setAiAuditResult(aggregate);
        return v;
    }

    @Test
    void headerClassifiesVerdictsAndRendersLine() {
        when(vulnerabilityService.getVulnerabilitiesByProjectId(7L)).thenReturn(new ArrayList<VulnerabilityDTO>(
                Arrays.asList(
                        vuln(1L, "确认为漏洞", "高危", null),
                        vuln(2L, "需要人工复核", "中危", null),
                        vuln(3L, "不是漏洞！", "低危", null))));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());

        Map<String, Object> report = service.buildReport(7L, false);
        Map<?, ?> header = (Map<?, ?>) report.get("header");
        assertEquals(Integer.valueOf(1), header.get("confirmed"));
        assertEquals(Integer.valueOf(1), header.get("falsePositive"));
        assertEquals(Integer.valueOf(1), header.get("needsReview"));
        assertEquals(Integer.valueOf(1), header.get("confirmedHigh"));
        assertTrue(String.valueOf(header.get("verdictLine")).contains("确认 1"));
        assertTrue(String.valueOf(header.get("verdictLine")).contains("误报 1"));
    }

    @Test
    void defectRowsCarryPathAndChainSummary() {
        VulnerabilityDTO v = vuln(9L, "不是漏洞！", "中危",
                "{\"decision\":\"ALL_PATHS_NOT_VULNERABLE\",\"pathResults\":[{"
                        + "\"relationship\":\"a->b\","
                        + "\"callGraphJson\":\"{\\\"relationship\\\":\\\"a->b\\\","
                        + "\\\"a\\\":{\\\"properties\\\":{\\\"className\\\":\\\"com.foo.Entry\\\",\\\"name\\\":\\\"run\\\"}},"
                        + "\\\"b\\\":{\\\"properties\\\":{\\\"className\\\":\\\"javax.xml.parsers.DocumentBuilder\\\",\\\"name\\\":\\\"parse\\\"}}}"
                        + "\"}]}");
        when(vulnerabilityService.getVulnerabilitiesByProjectId(7L))
                .thenReturn(new ArrayList<VulnerabilityDTO>(Arrays.asList(v)));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());
        Map<String, Integer> chainSummary = new LinkedHashMap<String, Integer>();
        chainSummary.put("total", 2);
        chainSummary.put("CONFIRMED", 0);
        chainSummary.put("REFUTED", 2);
        chainSummary.put("INCONCLUSIVE", 0);
        chainSummary.put("undisposed", 0);
        when(chainStoreService.verdictSummary(9L)).thenReturn(chainSummary);

        Map<String, Object> report = service.buildReport(7L, false);
        List<?> defects = (List<?>) report.get("defects");
        assertEquals(1, defects.size());
        Map<?, ?> row = (Map<?, ?>) defects.get(0);
        assertEquals("所有路径均判定非漏洞", row.get("decision"));
        assertEquals("Entry.run → DocumentBuilder.parse", row.get("path"));
        assertEquals(chainSummary, row.get("chainSummary"));
        // Markdown 与页面字段一致
        String md = String.valueOf(report.get("markdown"));
        assertTrue(md.contains("# 批次审计报告"));
        assertTrue(md.contains("Entry.run → DocumentBuilder.parse"));
        assertTrue(md.contains("否决 2"));
    }

    @Test
    void withoutDebriefSkipsLlmSection() {
        when(vulnerabilityService.getVulnerabilitiesByProjectId(7L))
                .thenReturn(new ArrayList<VulnerabilityDTO>());
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());

        Map<String, Object> report = service.buildReport(7L, false);
        assertNull(report.get("debrief"));
        assertFalse(String.valueOf(report.get("markdown")).contains("系统性发现"));
    }

    @Test
    void debriefFailureDoesNotFailReport() {
        when(vulnerabilityService.getVulnerabilitiesByProjectId(7L))
                .thenReturn(new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(1L, "误报", "低危", null))));
        when(jdbc.queryForList(anyString(), eq(Object.class.cast(7L)))).thenReturn(new ArrayList<Map<String, Object>>());
        when(debriefService.debrief(7L)).thenThrow(new IllegalArgumentException("无已审判定"));

        Map<String, Object> report = service.buildReport(7L, true);
        assertEquals(Boolean.TRUE, report.get("success"));
        assertTrue(String.valueOf(report.get("debriefError")).contains("无已审判定"));
    }
}
