package com.codeaudit.code_audit_backend.audit.cpg.taintv2;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintFindingKeys;
import com.codeaudit.code_audit_backend.audit.cpg.taint.TaintTrackingReport;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.scan.ScanStageExecutorService;
import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class StainTrackingEngineV2DetailedTest {

    @TempDir
    Path tempDir;

    @Test
    void missingClassSourceIsInconclusiveInsteadOfNotReachable() throws Exception {
        Path artifact = tempDir.resolve("artifact.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("placeholder.txt"));
            output.write("placeholder".getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }

        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid(artifact.getFileName().toString());
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);

        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(1);
        StainTrackingEngineV2 engine = new StainTrackingEngineV2(
                projectConfigService,
                mock(CPGFlowService.class),
                properties,
                mock(ClassDecompileCacheService.class),
                mock(ScanStageExecutorService.class));
        ReflectionTestUtils.setField(engine, "uploadFilePath", tempDir.toString());

        TaintTrackingReport report = engine.parseDetailed(7, relationships());

        String key = "app.Missing:entry:12";
        assertEquals(FindingVerdict.INCONCLUSIVE, report.lookupVerdict(11L, key));
        assertNull(TaintFindingKeys.lookup(report.getLegacyVerdicts(), 11L, key));
        assertTrue(report.lookupReason(11L, key).contains("app.Missing.entry"));
    }

    private static Map<Long, List<Map<String, Object>>> relationships() {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "x->y");
        row.put("x", node("app.Missing", "entry", "12", "app.Missing.entry"));
        row.put("y", node("java.lang.Runtime", "exec", "44", "java.lang.Runtime.exec"));

        Map<Long, List<Map<String, Object>>> relationships =
                new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Collections.singletonList(row));
        return relationships;
    }

    private static Map<String, Object> node(String className,
                                            String methodName,
                                            String line,
                                            String logicalId) {
        HashMap<String, Object> properties = new HashMap<String, Object>();
        properties.put("className", className);
        properties.put("name", methodName);
        properties.put("line", line);
        properties.put("logicalId", logicalId);

        HashMap<String, Object> node = new HashMap<String, Object>();
        node.put("properties", properties);
        return node;
    }
}
