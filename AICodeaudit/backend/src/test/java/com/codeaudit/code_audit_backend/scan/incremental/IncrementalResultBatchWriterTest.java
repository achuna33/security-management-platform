package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.core.namedparam.SqlParameterSource;

import java.time.LocalDateTime;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class IncrementalResultBatchWriterTest {

    @Mock
    private NamedParameterJdbcTemplate jdbcTemplate;
    @Mock
    private IncrementalScanRuntimeMetrics runtimeMetrics;

    private IncrementalResultBatchWriter writer;

    @BeforeEach
    void setUp() {
        writer = new IncrementalResultBatchWriter(jdbcTemplate, runtimeMetrics, 2);
    }

    @Test
    void insertSastSplitsRowsIntoConfiguredBatchesAndKeepsExtendedFields() {
        Vulnerability first = vulnerability(1L, 10L, "one");
        first.setMethodName("query");
        first.setColumnNumber(7);
        first.setAiAuditModelAudit("audit-model");
        first.setAiAuditModelRagProvider("rag-provider");

        int inserted = writer.insertSast(Arrays.asList(
                first,
                vulnerability(1L, 10L, "two"),
                vulnerability(1L, 10L, "three")));

        assertEquals(3, inserted);
        ArgumentCaptor<SqlParameterSource[]> captor =
                ArgumentCaptor.forClass(SqlParameterSource[].class);
        verify(jdbcTemplate, times(2)).batchUpdate(anyString(), captor.capture());
        assertEquals(2, captor.getAllValues().get(0).length);
        assertEquals(1, captor.getAllValues().get(1).length);
        MapSqlParameterSource parameters =
                (MapSqlParameterSource) captor.getAllValues().get(0)[0];
        assertEquals("query", parameters.getValue("methodName"));
        assertEquals(7, parameters.getValue("columnNumber"));
        assertEquals("audit-model", parameters.getValue("aiAuditModelAudit"));
        assertEquals("rag-provider", parameters.getValue("aiAuditModelRagProvider"));
        verify(runtimeMetrics).recordResultBatch(2);
        verify(runtimeMetrics).recordResultBatch(1);
    }

    @Test
    void insertScaKeepsUnifiedVulnerabilityAndAiFields() {
        ComponentVulnerability row = componentVulnerability(1L, 10L, 20L);
        row.setVulnerabilityId(99L);
        row.setAiAuditResult("confirmed");
        row.setAiAuditConclusion("fixed");

        writer.insertSca(Arrays.asList(row));

        ArgumentCaptor<SqlParameterSource[]> captor =
                ArgumentCaptor.forClass(SqlParameterSource[].class);
        verify(jdbcTemplate).batchUpdate(anyString(), captor.capture());
        MapSqlParameterSource parameters =
                (MapSqlParameterSource) captor.getValue()[0];
        assertEquals(99L, parameters.getValue("vulnerabilityId"));
        assertEquals("confirmed", parameters.getValue("aiAuditResult"));
        assertEquals("fixed", parameters.getValue("aiAuditConclusion"));
    }

    private Vulnerability vulnerability(Long projectId, Long taskId, String file) {
        Vulnerability row = new Vulnerability();
        row.setProject(project(projectId));
        row.setAuditTask(task(taskId));
        row.setFile(file);
        row.setDetectedTime(LocalDateTime.now());
        row.setDiffStatus("unchanged");
        return row;
    }

    private ComponentVulnerability componentVulnerability(
            Long projectId,
            Long taskId,
            Long componentId) {
        ComponentVulnerability row = new ComponentVulnerability();
        row.setProject(project(projectId));
        row.setAuditTask(task(taskId));
        ProjectComponent component = new ProjectComponent();
        component.setId(componentId);
        row.setComponent(component);
        row.setVulnId("CVE-2026-0001");
        row.setDetectedTime(LocalDateTime.now());
        row.setDiffStatus("unchanged");
        return row;
    }

    private Project project(Long id) {
        Project project = new Project();
        project.setId(id);
        return project;
    }

    private AuditTask task(Long id) {
        AuditTask task = new AuditTask();
        task.setId(id);
        return task;
    }
}
