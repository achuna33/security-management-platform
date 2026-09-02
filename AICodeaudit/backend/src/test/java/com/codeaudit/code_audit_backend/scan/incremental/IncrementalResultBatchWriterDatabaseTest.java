package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class IncrementalResultBatchWriterDatabaseTest {

    private JdbcTemplate jdbcTemplate;
    private IncrementalResultBatchWriter writer;

    @BeforeEach
    void setUp() {
        DriverManagerDataSource dataSource = new DriverManagerDataSource();
        dataSource.setDriverClassName("org.h2.Driver");
        dataSource.setUrl("jdbc:h2:mem:incremental_batch;MODE=MySQL;DB_CLOSE_DELAY=-1");
        dataSource.setUsername("sa");
        dataSource.setPassword("");
        jdbcTemplate = new JdbcTemplate(dataSource);
        jdbcTemplate.execute("drop table if exists vulnerabilities");
        jdbcTemplate.execute("drop table if exists component_vulnerabilities");
        jdbcTemplate.execute("create table vulnerabilities ("
                + "id bigint auto_increment primary key, project_id bigint, audit_task_id bigint, "
                + "file varchar(512), line varchar(32), method_name varchar(255), column_number int, "
                + "type varchar(255), severity varchar(32), name varchar(255), description clob, recommendation clob, "
                + "status varchar(32), detected_time timestamp, source_link varchar(512), call_graph clob, "
                + "hit boolean, proof_status varchar(32), confidence_score double, finding_fingerprint varchar(64), "
                + "slink clob, ai_audit_result clob, ai_audit_conclusion clob, "
                + "ai_audit_model_audit varchar(255), ai_audit_model_audit_provider varchar(255), "
                + "ai_audit_model_rag varchar(255), ai_audit_model_rag_provider varchar(255), "
                + "finding_id bigint, diff_status varchar(32))");
        jdbcTemplate.execute("create table component_vulnerabilities ("
                + "id bigint auto_increment primary key, project_id bigint, audit_task_id bigint, component_id bigint, "
                + "vuln_id varchar(64), severity varchar(20), summary clob, cvss_score double, affected_versions clob, "
                + "details_url varchar(512), intel_entry_id bigint, data_source varchar(16), "
                + "match_confidence varchar(16), match_status varchar(32), status varchar(20), reachable boolean, "
                + "vulnerability_id bigint, ai_audit_result clob, ai_audit_conclusion clob, detected_time timestamp, "
                + "finding_id bigint, diff_status varchar(32))");
        writer = new IncrementalResultBatchWriter(
                new NamedParameterJdbcTemplate(dataSource),
                new IncrementalScanRuntimeMetrics(),
                10);
    }

    @Test
    void insertsSastAndScaRowsUsingActualParameterizedSql() {
        Project project = new Project();
        project.setId(7L);
        AuditTask task = new AuditTask();
        task.setId(20L);

        Vulnerability sast = new Vulnerability();
        sast.setProject(project);
        sast.setAuditTask(task);
        sast.setFile("src/Main.java");
        sast.setLine("42");
        sast.setMethodName("query");
        sast.setColumnNumber(8);
        sast.setType("SQL_INJECTION");
        sast.setStatus("open");
        sast.setDetectedTime(LocalDateTime.now());
        sast.setHit(true);
        sast.setProofStatus("PROVEN");
        sast.setConfidenceScore(0.95d);
        sast.setFindingFingerprint("fp-1");
        sast.setAiAuditModelAudit("audit-model");
        sast.setFindingId(100L);
        sast.setDiffStatus("unchanged");

        ProjectComponent component = new ProjectComponent();
        component.setId(30L);
        ComponentVulnerability sca = new ComponentVulnerability();
        sca.setProject(project);
        sca.setAuditTask(task);
        sca.setComponent(component);
        sca.setVulnId("CVE-2026-0001");
        sca.setStatus("open");
        sca.setDetectedTime(LocalDateTime.now());
        sca.setVulnerabilityId(200L);
        sca.setAiAuditConclusion("confirmed");
        sca.setDiffStatus("unchanged");

        writer.insertSast(Collections.singletonList(sast));
        writer.insertSca(Collections.singletonList(sca));

        assertEquals(1, jdbcTemplate.queryForObject(
                "select count(*) from vulnerabilities", Integer.class).intValue());
        assertEquals("query", jdbcTemplate.queryForObject(
                "select method_name from vulnerabilities", String.class));
        assertEquals("audit-model", jdbcTemplate.queryForObject(
                "select ai_audit_model_audit from vulnerabilities", String.class));
        assertEquals("PROVEN", jdbcTemplate.queryForObject(
                "select proof_status from vulnerabilities", String.class));
        assertEquals(200L, jdbcTemplate.queryForObject(
                "select vulnerability_id from component_vulnerabilities", Long.class).longValue());
        assertEquals("confirmed", jdbcTemplate.queryForObject(
                "select ai_audit_conclusion from component_vulnerabilities", String.class));
    }

    @Test
    void rollsBackEarlierBatchesWhenALaterBatchFails() {
        DriverManagerDataSource dataSource = (DriverManagerDataSource) jdbcTemplate.getDataSource();
        IncrementalResultBatchWriter singleRowBatchWriter = new IncrementalResultBatchWriter(
                new NamedParameterJdbcTemplate(dataSource),
                new IncrementalScanRuntimeMetrics(),
                1);
        TransactionTemplate transactionTemplate =
                new TransactionTemplate(new DataSourceTransactionManager(dataSource));

        Project project = new Project();
        project.setId(7L);
        AuditTask task = new AuditTask();
        task.setId(20L);
        ProjectComponent component = new ProjectComponent();
        component.setId(30L);

        ComponentVulnerability valid = componentVulnerability(project, task, component, "CVE-2026-0001");
        ComponentVulnerability invalid = componentVulnerability(project, task, component, null);

        jdbcTemplate.execute("alter table component_vulnerabilities alter column vuln_id set not null");

        assertThrows(DataIntegrityViolationException.class, () ->
                transactionTemplate.executeWithoutResult(status ->
                        singleRowBatchWriter.insertSca(Arrays.asList(valid, invalid))));
        assertEquals(0, jdbcTemplate.queryForObject(
                "select count(*) from component_vulnerabilities", Integer.class).intValue());
    }

    private ComponentVulnerability componentVulnerability(
            Project project,
            AuditTask task,
            ProjectComponent component,
            String vulnId) {
        ComponentVulnerability row = new ComponentVulnerability();
        row.setProject(project);
        row.setAuditTask(task);
        row.setComponent(component);
        row.setVulnId(vulnId);
        row.setStatus("open");
        row.setDetectedTime(LocalDateTime.now());
        return row;
    }
}
