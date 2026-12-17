package com.codeaudit.code_audit_backend.audit.ai.report;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 批次报告 / 复盘的取数口径（2026-12-17 H2）：与台账同范围——项目配置引擎的最近一次成功扫描任务；
 * 引擎口径取不到时回退到不带引擎；已审 = 有结论的行、最新在前、受条数上限约束。
 */
class AuditedDefectScopeTest {

    private VulnerabilityService vulnerabilityService;
    private ProjectConfigService projectConfigService;

    @BeforeEach
    void setUp() {
        vulnerabilityService = mock(VulnerabilityService.class);
        projectConfigService = mock(ProjectConfigService.class);
    }

    private static VulnerabilityDTO vuln(long id, String conclusion) {
        VulnerabilityDTO v = new VulnerabilityDTO();
        v.setId(id);
        v.setType("SQL_INJECTION");
        v.setAiAuditConclusion(conclusion);
        return v;
    }

    @Test
    void rowsFollowTheProjectEngineTaskLikeTheLedger() {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setEngine("java_deep");
        when(projectConfigService.getProjectConfigByProjectId(64L)).thenReturn(config);
        List<VulnerabilityDTO> engineRows = new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(1L, "存在漏洞！"), vuln(2L, null)));
        when(vulnerabilityService.getVulnerabilitiesByProjectId(64L, AnalysisEngineCodes.JAVA_DEEP)).thenReturn(engineRows);

        List<VulnerabilityDTO> rows = AuditedDefectScope.rows(vulnerabilityService, projectConfigService, 64L);

        assertEquals(2, rows.size());
        // 不落到其它引擎的任务上（不带引擎的解析会取到别的任务）
        verify(vulnerabilityService, never()).getVulnerabilitiesByProjectId(anyLong());
    }

    @Test
    void fallsBackToAnyEngineWhenTheEngineTaskIsMissingOrConfigUnreadable() {
        // ① 项目配置引擎没有成功扫描任务（引擎口径返回空）
        when(projectConfigService.getProjectConfigByProjectId(64L))
                .thenAnswer(inv -> configOf(AnalysisEngineCodes.GO_DEEP));
        when(vulnerabilityService.getVulnerabilitiesByProjectId(64L, AnalysisEngineCodes.GO_DEEP))
                .thenReturn(new ArrayList<VulnerabilityDTO>());
        when(vulnerabilityService.getVulnerabilitiesByProjectId(64L))
                .thenReturn(new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(7L, "误报"))));

        assertEquals(1, AuditedDefectScope.rows(vulnerabilityService, projectConfigService, 64L).size());

        // ② 配置读取抛错：不让整份报告失败，退回不带引擎的口径
        when(projectConfigService.getProjectConfigByProjectId(65L)).thenThrow(new RuntimeException("db down"));
        when(vulnerabilityService.getVulnerabilitiesByProjectId(65L))
                .thenReturn(new ArrayList<VulnerabilityDTO>(Arrays.asList(vuln(8L, "误报"))));

        assertEquals(1, AuditedDefectScope.rows(vulnerabilityService, projectConfigService, 65L).size());
        // ② 这次没有按引擎解析，直接用了不带引擎的口径
        verify(vulnerabilityService, never()).getVulnerabilitiesByProjectId(eq(65L), anyString());
    }

    @Test
    void noConfigServiceMeansNoEngineResolution() {
        assertNull(AuditedDefectScope.resolveEngine(null, 64L));
        // 没有配置行时与台账同一缺省：内置引擎
        assertEquals(AnalysisEngineCodes.INTERNAL, AuditedDefectScope.resolveEngine(projectConfigService, 64L));
    }

    @Test
    void auditedKeepsOnlyConcludedRowsNewestFirstWithinLimit() {
        List<VulnerabilityDTO> rows = Arrays.asList(
                vuln(3L, "存在漏洞！"), vuln(9L, "  "), vuln(7L, "误报"), null, vuln(5L, "需要人工复核"));

        List<VulnerabilityDTO> all = AuditedDefectScope.auditedOf(rows, Integer.MAX_VALUE);
        List<Long> ids = new ArrayList<Long>();
        for (VulnerabilityDTO v : all) {
            ids.add(v.getId());
        }
        assertEquals(Arrays.asList(7L, 5L, 3L), ids);

        assertEquals(2, AuditedDefectScope.auditedOf(rows, 2).size());
        assertTrue(AuditedDefectScope.auditedOf(null, 5).isEmpty());
    }

    private static ProjectConfigDTO configOf(String engine) {
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setEngine(engine);
        return config;
    }
}
