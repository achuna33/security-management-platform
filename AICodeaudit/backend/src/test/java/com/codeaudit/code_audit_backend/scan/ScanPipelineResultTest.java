package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.component.ComponentScanResult;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanPipelineResultTest {

    @Test
    void fromCombined_serializesIntelSnapshotWithLocalDateTime() throws Exception {
        Map<String, Object> intelSnapshot = new LinkedHashMap<String, Object>();
        intelSnapshot.put("lastSuccessSyncAt", LocalDateTime.of(2026, 6, 1, 12, 30, 0));

        ComponentScanResult componentScan = ComponentScanResult.builder()
                .status(ComponentScanResult.STATUS_SUCCESS)
                .totalComponents(3)
                .vulnerableComponents(1)
                .totalComponentVulns(2)
                .dataSource("local")
                .warnings(Collections.emptyList())
                .byEcosystem(Collections.singletonMap("Maven", 3L))
                .intelSnapshot(intelSnapshot)
                .build();

        ScanPipelineResult result = assertDoesNotThrow(() ->
                ScanPipelineResult.fromCombined(Collections.emptyMap(), componentScan));

        assertTrue(result.getResultSummaryJson().contains("2026-06-01"));
    }
}
