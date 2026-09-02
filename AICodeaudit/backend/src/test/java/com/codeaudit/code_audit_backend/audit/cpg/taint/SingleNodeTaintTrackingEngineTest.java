package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.audit.cpg.CPGFlowService;
import com.codeaudit.code_audit_backend.audit.cpg.StainTrackingEngine;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.StainTrackingEngineV2;
import com.codeaudit.code_audit_backend.audit.cpg.taintv2.TaintTrackingProperties;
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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SingleNodeTaintTrackingEngineTest {

    @TempDir
    Path tempDir;

    @Test
    void v2AnalyzesSingleNodeInsteadOfDroppingIt() throws Exception {
        Fixture fixture = fixture();
        StainTrackingEngineV2 engine = new StainTrackingEngineV2(
                fixture.projectConfigService, mock(CPGFlowService.class), fixture.properties,
                mock(ClassDecompileCacheService.class), mock(ScanStageExecutorService.class));
        ReflectionTestUtils.setField(engine, "uploadFilePath", tempDir.toString());

        TaintTrackingReport report = engine.parseDetailed(7, fixture.relationships);

        assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(11L, "app.Demo:run:4"),
                report.lookupReason(11L, "app.Demo:run:4"));
        assertEquals("PROVEN", fixture.relationships.get(11L).get(0).get("localTaintVerdict"));
        assertEquals(Integer.valueOf(6), fixture.relationships.get(11L).get(0).get("localSinkLine"));
    }

    @Test
    void v1UsesSameConservativeSingleNodeAnalyzer() throws Exception {
        Fixture fixture = fixture();
        StainTrackingEngine engine = new StainTrackingEngine(
                fixture.projectConfigService, mock(CPGFlowService.class), fixture.properties,
                mock(ClassDecompileCacheService.class), mock(ScanStageExecutorService.class));
        ReflectionTestUtils.setField(engine, "uploadFilePath", tempDir.toString());

        TaintTrackingReport report = engine.parseDetailed(7, fixture.relationships);

        assertEquals(FindingVerdict.PROVEN, report.lookupVerdict(11L, "app.Demo:run:4"),
                report.lookupReason(11L, "app.Demo:run:4"));
        assertEquals("PROVEN", fixture.relationships.get(11L).get(0).get("localTaintVerdict"));
    }

    private Fixture fixture() throws Exception {
        Path artifact = tempDir.resolve("single-node.zip");
        String source = "package app;\n"
                + "import javax.servlet.http.HttpServletRequest;\n"
                + "class Demo {\n"
                + "  void run(HttpServletRequest request) throws Exception {\n"
                + "    String command = request.getParameter(\"cmd\");\n"
                + "    Runtime.getRuntime().exec(command);\n"
                + "  }\n"
                + "}\n";
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("app/Demo.java"));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }

        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid(artifact.getFileName().toString());
        ProjectConfigService projectConfigService = mock(ProjectConfigService.class);
        when(projectConfigService.getProjectConfigByProjectId(7L)).thenReturn(config);

        TaintTrackingProperties properties = new TaintTrackingProperties();
        properties.setParallelism(1);
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("relationship", "a");
        row.put("a", node());
        row.put("sinkPattern", "(?:java\\.lang\\.Runtime\\.exec).*");
        row.put("sanitizerPattern", "validateCommand");
        Map<Long, List<Map<String, Object>>> relationships =
                new HashMap<Long, List<Map<String, Object>>>();
        relationships.put(11L, Collections.singletonList(row));
        return new Fixture(projectConfigService, properties, relationships);
    }

    private Map<String, Object> node() {
        Map<String, Object> properties = new HashMap<String, Object>();
        properties.put("className", "app.Demo");
        properties.put("name", "run");
        properties.put("line", "4");
        properties.put("logicalId", "app.Demo.run(Ljavax/servlet/http/HttpServletRequest;)V");
        Map<String, Object> node = new HashMap<String, Object>();
        node.put("properties", properties);
        return node;
    }

    private static final class Fixture {
        private final ProjectConfigService projectConfigService;
        private final TaintTrackingProperties properties;
        private final Map<Long, List<Map<String, Object>>> relationships;

        private Fixture(ProjectConfigService projectConfigService,
                        TaintTrackingProperties properties,
                        Map<Long, List<Map<String, Object>>> relationships) {
            this.projectConfigService = projectConfigService;
            this.properties = properties;
            this.relationships = relationships;
        }
    }
}
