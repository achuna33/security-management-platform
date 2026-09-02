package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDeepRuleCompatibilityTest {

    private static final String RUNTIME_SINK = "Runtime\\.getRuntime\\(\\)\\.exec";
    private static final String EXECUTE_SINK =
            "(?:\\bStatement\\b|\\b[A-Za-z_$][A-Za-z0-9_$]*\\b)\\s*\\.\\s*execute\\s*\\(";

    @TempDir
    Path tempDir;

    @Test
    void migratedRuntimeDescriptorProducesValidatedProofAndWarning() throws Exception {
        Map<String, Object> migration = migrationOptions("java.lang.Runtime", "exec");
        AnalysisResult result = analyze(
                "class Demo {\n"
                        + "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")\n"
                        + "  void run(String cmd) throws Exception {\n"
                        + "    Runtime.getRuntime().exec(cmd);\n"
                        + "  }\n"
                        + "}",
                RUNTIME_SINK,
                migration);

        Map<String, Object> finding = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", finding.get("proofStatus"));
        assertEquals("VALIDATED", finding.get("sinkOwnerValidation"));
        assertEquals("SOURCE_DESCRIPTOR_VALIDATED", finding.get("sinkDescriptorValidation"));
        assertTrue(String.valueOf(finding.get("dataFlowEvidence"))
                .contains("descriptorValidation=SOURCE_DESCRIPTOR_VALIDATED"));
        assertTrue(hasWarning(result, "LEGACY_DESCRIPTOR_MIGRATED"));
    }

    @Test
    void rejectsSinkOverloadWhenJvmDescriptorDoesNotMatch() throws Exception {
        Map<String, Object> migration = migrationOptions("OverloadedSink", "execute");
        migration.put("expectedSinkDescriptor", "(Ljava/io/File;)V");
        AnalysisResult result = analyze(
                "class OverloadedSink {\n"
                        + "  void execute(String value) {}\n"
                        + "  void execute(java.io.File value) {}\n"
                        + "}\n"
                        + "class Demo {\n"
                        + "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")\n"
                        + "  void run(String value) {\n"
                        + "    OverloadedSink sink = new OverloadedSink();\n"
                        + "    sink.execute(value);\n"
                        + "  }\n"
                        + "}",
                "(?:OverloadedSink|sink)\\s*\\.\\s*execute\\s*\\(",
                migration);

        assertTrue(result.getLegacyRuleResults() == null || result.getLegacyRuleResults().isEmpty());
    }

    @Test
    void rejectsExplicitProjectOwnerMismatch() throws Exception {
        AnalysisResult result = analyze(
                "class SafeExecutor {\n"
                        + "  void execute(String value) {}\n"
                        + "}\n"
                        + "class Demo {\n"
                        + "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")\n"
                        + "  void run(String sql) {\n"
                        + "    SafeExecutor executor = new SafeExecutor();\n"
                        + "    executor.execute(sql);\n"
                        + "  }\n"
                        + "}",
                EXECUTE_SINK,
                migrationOptions("java.sql.Statement", "execute"));

        assertFalse(result.getLegacyRuleResults().containsKey(1001L));
    }

    @Test
    void downgradesUnresolvedOwnerToCandidate() throws Exception {
        AnalysisResult result = analyze(
                "class Demo {\n"
                        + "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")\n"
                        + "  void run(String sql) {\n"
                        + "    Object mystery = provider();\n"
                        + "    Statement.audit(); mystery.execute(sql);\n"
                        + "  }\n"
                        + "  Object provider() { return null; }\n"
                        + "}",
                EXECUTE_SINK,
                migrationOptions("java.sql.Statement", "execute"));

        Map<String, Object> finding = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("CANDIDATE", finding.get("proofStatus"));
        assertEquals("UNRESOLVED", finding.get("sinkOwnerValidation"));
    }

    @Test
    void usesArtifactHierarchyToValidateMigratedReceiverOwner() throws Exception {
        Map<String, byte[]> classes = new LinkedHashMap<String, byte[]>();
        classes.put("example/Executor.class", typeBytes(
                "example/Executor", Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE));
        classes.put("example/RealExecutor.class", typeBytes(
                "example/RealExecutor", Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT, "example/Executor"));
        Files.write(tempDir.resolve("types.jar"), jar(classes));
        Files.writeString(
                tempDir.resolve("Demo.java"),
                "class Demo {\n"
                        + "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")\n"
                        + "  void run(String value) {\n"
                        + "    example.RealExecutor executor = provider();\n"
                        + "    executor.execute(value);\n"
                        + "  }\n"
                        + "  example.RealExecutor provider() { return null; }\n"
                        + "}",
                StandardCharsets.UTF_8);

        AnalysisResult result = analyzeDirectory(
                EXECUTE_SINK,
                migrationOptions("example.Executor", "execute"));

        Map<String, Object> finding = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", finding.get("proofStatus"));
        assertEquals("VALIDATED", finding.get("sinkOwnerValidation"));
    }

    @Test
    void rejectsMigratedReceiverMismatchKnownOnlyFromArtifactClasspath() throws Exception {
        Files.write(tempDir.resolve("types.jar"), jar(Collections.singletonMap(
                "example/SafeExecutor.class",
                typeBytes("example/SafeExecutor", Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT))));
        Files.writeString(
                tempDir.resolve("Demo.java"),
                "class Demo {\n"
                        + "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")\n"
                        + "  void run(String value) {\n"
                        + "    example.SafeExecutor executor = provider();\n"
                        + "    executor.execute(value);\n"
                        + "  }\n"
                        + "  example.SafeExecutor provider() { return null; }\n"
                        + "}",
                StandardCharsets.UTF_8);

        AnalysisResult result = analyzeDirectory(
                EXECUTE_SINK,
                migrationOptions("java.sql.Statement", "execute"));

        assertFalse(result.getLegacyRuleResults().containsKey(1001L));
    }

    @Test
    void skipsInvalidRegexAndReturnsWarning() throws Exception {
        AnalysisResult result = analyze(
                "class Demo { void run(String value) {} }",
                "Runtime[",
                Collections.<String, Object>emptyMap());

        assertTrue(result.getLegacyRuleResults().isEmpty());
        assertTrue(hasWarning(result, "INVALID_RULE_PATTERN"));
    }

    private AnalysisResult analyze(String code,
                                   String sinkPattern,
                                   Map<String, Object> ruleOptions) throws Exception {
        Map<String, Object> analyzerOptions = analyzerOptions(sinkPattern, ruleOptions);
        Map<String, Object> inline = new HashMap<String, Object>();
        inline.put("path", "Demo.java");
        inline.put("content", code);
        analyzerOptions.put("inlineTextArtifacts", Collections.singletonList(inline));

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:rule-compatibility");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setAnalyzerOptions(analyzerOptions);
        return new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
    }

    private AnalysisResult analyzeDirectory(String sinkPattern,
                                            Map<String, Object> ruleOptions) throws Exception {
        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("test:JAVA_DEEP:artifact-rule-compatibility");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        Map<String, Object> options = analyzerOptions(sinkPattern, ruleOptions);
        options.put("scanComponentVulnerabilities", Boolean.TRUE);
        request.setAnalyzerOptions(options);
        return new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
    }

    private Map<String, Object> analyzerOptions(String sinkPattern, Map<String, Object> ruleOptions) {
        Map<String, Object> rule = new HashMap<String, Object>();
        rule.put("ruleCode", "sast:1001");
        rule.put("name", "test rule");
        rule.put("severity", "HIGH");
        rule.put("type", "injection");
        rule.put("kind", "SINK_TAINT");
        rule.put("sinkPatterns", Collections.singletonList(sinkPattern));
        rule.put("options", ruleOptions);

        Map<String, Object> rulePack = new HashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "compatibility-test");
        rulePack.put("rules", Collections.singletonList(rule));

        Map<String, Object> analyzerOptions = new HashMap<String, Object>();
        analyzerOptions.put("rulePack", rulePack);
        return analyzerOptions;
    }

    private Map<String, Object> migrationOptions(String owner, String method) {
        Map<String, Object> options = new HashMap<String, Object>();
        options.put("descriptorMigrated", true);
        options.put("legacyDescriptorPattern", owner + "." + method + "(Ljava/lang/String;)V");
        options.put("expectedSinkOwner", owner);
        options.put("expectedSinkMethod", method);
        options.put("expectedSinkDescriptor", "(Ljava/lang/String;)V");
        options.put("sinkConstructor", false);
        return options;
    }

    private byte[] typeBytes(String internalName, int access, String... interfaces) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V17, access, internalName, null, "java/lang/Object", interfaces);
        writer.visitEnd();
        return writer.toByteArray();
    }

    private byte[] jar(Map<String, byte[]> entries) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (JarOutputStream jar = new JarOutputStream(bytes)) {
            for (Map.Entry<String, byte[]> entry : entries.entrySet()) {
                jar.putNextEntry(new JarEntry(entry.getKey()));
                jar.write(entry.getValue());
                jar.closeEntry();
            }
        }
        return bytes.toByteArray();
    }

    @SuppressWarnings("unchecked")
    private boolean hasWarning(AnalysisResult result, String code) {
        List<Object> warnings = result.getWarnings();
        if (warnings == null) {
            return false;
        }
        for (Object warning : warnings) {
            if (warning instanceof Map && code.equals(((Map<String, Object>) warning).get("code"))) {
                return true;
            }
        }
        return false;
    }
}
