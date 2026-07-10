package com.codeaudit.code_audit_backend.export;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import org.junit.jupiter.api.Test;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SarifExportServiceTest {

    private final SarifExportService service = new SarifExportService();

    @Test
    void buildDocument_shouldContainSarifVersionAndResult() {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setId(10L);
        dto.setType("injection");
        dto.setSeverity("HIGH");
        dto.setFile("src/Main.java");
        dto.setLine("42");
        dto.setName("SQL Injection");
        dto.setDescription("Unsafe SQL concatenation");

        Map<String, Object> document = service.buildDocument(Collections.singletonList(dto), 1001L, "AICodeaudit");

        assertEquals("2.1.0", document.get("version"));
        assertTrue(document.containsKey("runs"));

        List<?> runs = (List<?>) document.get("runs");
        Map<?, ?> run = (Map<?, ?>) runs.get(0);
        Map<?, ?> tool = (Map<?, ?>) run.get("tool");
        Map<?, ?> driver = (Map<?, ?>) tool.get("driver");
        assertEquals("AICodeaudit", driver.get("name"));

        List<?> results = (List<?>) run.get("results");
        Map<?, ?> result = (Map<?, ?>) results.get(0);
        assertEquals("injection", result.get("ruleId"));
        assertEquals("error", result.get("level"));
    }
}
