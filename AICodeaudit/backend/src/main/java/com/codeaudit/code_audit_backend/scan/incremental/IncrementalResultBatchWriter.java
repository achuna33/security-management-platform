package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.jdbc.core.namedparam.SqlParameterSource;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
public class IncrementalResultBatchWriter {

    private static final String INSERT_SAST =
            "insert into vulnerabilities ("
                    + "project_id, audit_task_id, file, line, method_name, column_number, type, severity, name, "
                    + "description, recommendation, status, detected_time, source_link, call_graph, hit, "
                    + "proof_status, confidence_score, finding_fingerprint, slink, "
                    + "ai_audit_result, ai_audit_conclusion, ai_audit_model_audit, ai_audit_model_audit_provider, "
                    + "ai_audit_model_rag, ai_audit_model_rag_provider, finding_id, diff_status"
                    + ") values ("
                    + ":projectId, :auditTaskId, :file, :line, :methodName, :columnNumber, :type, :severity, :name, "
                    + ":description, :recommendation, :status, :detectedTime, :sourceLink, :callGraph, :hit, "
                    + ":proofStatus, :confidenceScore, :findingFingerprint, :slink, "
                    + ":aiAuditResult, :aiAuditConclusion, :aiAuditModelAudit, :aiAuditModelAuditProvider, "
                    + ":aiAuditModelRag, :aiAuditModelRagProvider, :findingId, :diffStatus"
                    + ")";

    private static final String INSERT_SCA =
            "insert into component_vulnerabilities ("
                    + "project_id, audit_task_id, component_id, vuln_id, severity, summary, cvss_score, "
                    + "affected_versions, details_url, intel_entry_id, data_source, match_confidence, match_status, "
                    + "status, reachable, vulnerability_id, ai_audit_result, ai_audit_conclusion, detected_time, "
                    + "finding_id, diff_status"
                    + ") values ("
                    + ":projectId, :auditTaskId, :componentId, :vulnId, :severity, :summary, :cvssScore, "
                    + ":affectedVersions, :detailsUrl, :intelEntryId, :dataSource, :matchConfidence, :matchStatus, "
                    + ":status, :reachable, :vulnerabilityId, :aiAuditResult, :aiAuditConclusion, :detectedTime, "
                    + ":findingId, :diffStatus"
                    + ")";

    private final NamedParameterJdbcTemplate jdbcTemplate;
    private final IncrementalScanRuntimeMetrics runtimeMetrics;
    private final int batchSize;

    public IncrementalResultBatchWriter(
            NamedParameterJdbcTemplate jdbcTemplate,
            IncrementalScanRuntimeMetrics runtimeMetrics,
            @Value("${scan.incremental.result-merge-batch-size:100}") int batchSize) {
        this.jdbcTemplate = jdbcTemplate;
        this.runtimeMetrics = runtimeMetrics;
        this.batchSize = Math.max(1, Math.min(1000, batchSize));
    }

    public int insertSast(List<Vulnerability> rows) {
        return writeBatches(INSERT_SAST, rows, true);
    }

    public int insertSca(List<ComponentVulnerability> rows) {
        return writeBatches(INSERT_SCA, rows, false);
    }

    private int writeBatches(String sql, List<?> rows, boolean sast) {
        if (rows == null || rows.isEmpty()) {
            return 0;
        }
        for (int offset = 0; offset < rows.size(); offset += batchSize) {
            int end = Math.min(rows.size(), offset + batchSize);
            SqlParameterSource[] batch = new SqlParameterSource[end - offset];
            for (int index = offset; index < end; index++) {
                Object row = rows.get(index);
                batch[index - offset] = sast
                        ? sastParameters((Vulnerability) row)
                        : scaParameters((ComponentVulnerability) row);
            }
            jdbcTemplate.batchUpdate(sql, batch);
            runtimeMetrics.recordResultBatch(batch.length);
        }
        return rows.size();
    }

    private SqlParameterSource sastParameters(Vulnerability row) {
        return new MapSqlParameterSource()
                .addValue("projectId", row.getProject() != null ? row.getProject().getId() : null)
                .addValue("auditTaskId", row.getAuditTask() != null ? row.getAuditTask().getId() : null)
                .addValue("file", row.getFile())
                .addValue("line", row.getLine())
                .addValue("methodName", row.getMethodName())
                .addValue("columnNumber", row.getColumnNumber())
                .addValue("type", row.getType())
                .addValue("severity", row.getSeverity())
                .addValue("name", row.getName())
                .addValue("description", row.getDescription())
                .addValue("recommendation", row.getRecommendation())
                .addValue("status", row.getStatus())
                .addValue("detectedTime", row.getDetectedTime())
                .addValue("sourceLink", row.getSourceLink())
                .addValue("callGraph", row.getCallGraph())
                .addValue("hit", row.getHit())
                .addValue("proofStatus", row.getProofStatus())
                .addValue("confidenceScore", row.getConfidenceScore())
                .addValue("findingFingerprint", row.getFindingFingerprint())
                .addValue("slink", row.getSlink())
                .addValue("aiAuditResult", row.getAiAuditResult())
                .addValue("aiAuditConclusion", row.getAiAuditConclusion())
                .addValue("aiAuditModelAudit", row.getAiAuditModelAudit())
                .addValue("aiAuditModelAuditProvider", row.getAiAuditModelAuditProvider())
                .addValue("aiAuditModelRag", row.getAiAuditModelRag())
                .addValue("aiAuditModelRagProvider", row.getAiAuditModelRagProvider())
                .addValue("findingId", row.getFindingId())
                .addValue("diffStatus", row.getDiffStatus());
    }

    private SqlParameterSource scaParameters(ComponentVulnerability row) {
        return new MapSqlParameterSource()
                .addValue("projectId", row.getProject() != null ? row.getProject().getId() : null)
                .addValue("auditTaskId", row.getAuditTask() != null ? row.getAuditTask().getId() : null)
                .addValue("componentId", row.getComponent() != null ? row.getComponent().getId() : null)
                .addValue("vulnId", row.getVulnId())
                .addValue("severity", row.getSeverity())
                .addValue("summary", row.getSummary())
                .addValue("cvssScore", row.getCvssScore())
                .addValue("affectedVersions", row.getAffectedVersions())
                .addValue("detailsUrl", row.getDetailsUrl())
                .addValue("intelEntryId", row.getIntelEntryId())
                .addValue("dataSource", row.getDataSource())
                .addValue("matchConfidence", row.getMatchConfidence())
                .addValue("matchStatus", row.getMatchStatus())
                .addValue("status", row.getStatus())
                .addValue("reachable", row.getReachable())
                .addValue("vulnerabilityId", row.getVulnerabilityId())
                .addValue("aiAuditResult", row.getAiAuditResult())
                .addValue("aiAuditConclusion", row.getAiAuditConclusion())
                .addValue("detectedTime", row.getDetectedTime())
                .addValue("findingId", row.getFindingId())
                .addValue("diffStatus", row.getDiffStatus());
    }
}
