package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Field;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 方案 S1-5：CLI 参数数组化（路径含空格不断词）+ 旧模板兼容 + 注入面校验。 */
class AiMemCliAuditorTest {

    @TempDir
    Path tempDir;

    @Test
    void jsonArrayArgsKeepSpaceContainingPathAsSingleArgument() throws Exception {
        AiMemEngineProperties properties = properties("/bin/echo",
                "[\"--project\",\"{project}\",\"--target\",\"{target}\",\"--out\",\"{out}\"]");
        AiMemCliAuditor auditor = new AiMemCliAuditor(properties);
        Path artifact = Paths.get(tempDir.toString(), "my project dir");
        List<String> command = auditor.buildCommand(request(7L), artifact, null,
                Paths.get(tempDir.toString(), "out.json"));

        assertEquals("/bin/echo", command.get(0));
        assertEquals("--project", command.get(1));
        assertEquals("7", command.get(2));
        assertEquals("--target", command.get(3));
        // 核心断言：含空格的绝对路径保持为单个参数
        assertEquals(artifact.toAbsolutePath().toString(), command.get(4));
        assertEquals(7, command.size());
    }

    @Test
    void legacyTemplateFallsBackAndSplitsOnSpaces() throws Exception {
        AiMemEngineProperties properties = properties("/bin/echo", "");
        AiMemCliAuditor auditor = new AiMemCliAuditor(properties);
        Path artifact = Paths.get(tempDir.toString(), "my project dir");
        List<String> command = auditor.buildCommand(request(7L), artifact, null,
                Paths.get(tempDir.toString(), "out.json"));

        // 兼容路径（保留一个版本）：空白 split 会把含空格路径拆散——本测试固化该已知缺陷
        assertTrue(command.size() > 4);
        boolean pathSplit = false;
        for (String part : command) {
            if ("my".equals(part) || "project".equals(part) || "dir".equals(part)) {
                pathSplit = true;
            }
        }
        assertTrue(pathSplit, "旧模板路径应按空白拆分（已知缺陷，迁移 cli.args 后消除）");
    }

    @Test
    void commandWithShellMetacharactersIsRejected() throws Exception {
        AiMemEngineProperties properties = properties("/bin/sh -c", "[]");
        AiMemCliAuditor auditor = new AiMemCliAuditor(properties);
        assertThrows(IllegalArgumentException.class, () ->
                auditor.buildCommand(request(7L), tempDir, null, Paths.get(tempDir.toString(), "out.json")));
    }

    @Test
    void runWithEchoExecutableProducesEmptyFindings() throws Exception {
        AiMemEngineProperties properties = properties("/bin/echo", "[\"hello\"]");
        propertiesField(properties, "cliTimeoutSeconds", 30);
        AiMemCliAuditor auditor = new AiMemCliAuditor(properties);
        AiMemRunContext context = new AiMemRunContext(0L, 0L);

        List<UnifiedFinding> findings = auditor.run(request(7L), tempDir, null, context);

        assertNotNull(findings);
        assertTrue(findings.isEmpty());
    }

    @Test
    void parseJsonArrayArgsHandlesValidInvalidAndEmpty() {
        assertEquals(3, AiMemCliAuditor.parseJsonArrayArgs("[\"a\",\"b\",\"c\"]").size());
        assertEquals(null, AiMemCliAuditor.parseJsonArrayArgs(""));
        assertEquals(null, AiMemCliAuditor.parseJsonArrayArgs("not-json"));
        assertTrue(AiMemCliAuditor.parseJsonArrayArgs("[]").isEmpty());
    }

    private static AnalysisRequest request(Long projectId) {
        return AnalysisRequest.builder()
                .analysisRunId("run-cli-" + projectId)
                .projectId(projectId)
                .artifactPath(tempDirPlaceholder())
                .build();
    }

    private static String tempDirPlaceholder() {
        return "/tmp/ai-mem-test";
    }

    private static AiMemEngineProperties properties(String command, String cliArgs) throws Exception {
        AiMemEngineProperties properties = new AiMemEngineProperties();
        propertiesField(properties, "cliCommand", command);
        propertiesField(properties, "cliArgs", cliArgs);
        return properties;
    }

    private static void propertiesField(AiMemEngineProperties target, String name, Object value) throws Exception {
        Field field = AiMemEngineProperties.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
