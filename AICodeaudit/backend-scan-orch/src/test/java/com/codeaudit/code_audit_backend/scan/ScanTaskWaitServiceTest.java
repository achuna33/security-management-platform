package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanTaskWaitServiceTest {

    @Test
    void extractEngineResultIsEmptyWhenSummaryOmitsEngineResult() {
        ScanTaskWaitService service = new ScanTaskWaitService(null, new ObjectMapper());
        AuditTaskDTO task = new AuditTaskDTO();
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("ruleGroupCount", 1);
        summary.put("totalVulnerabilities", 4);
        task.setResultSummary(summary);

        Map<Long, List<Map<String, Object>>> extracted = service.extractEngineResult(task);
        assertTrue(extracted.isEmpty());
    }

    @Test
    void extractEngineResultIsEmptyWhenSummaryMissing() {
        ScanTaskWaitService service = new ScanTaskWaitService(null, new ObjectMapper());
        AuditTaskDTO task = new AuditTaskDTO();
        task.setResultSummary(null);
        assertTrue(service.extractEngineResult(task).isEmpty());
        assertTrue(service.extractEngineResult(task).equals(Collections.emptyMap())
                || service.extractEngineResult(task).isEmpty());
    }
}
