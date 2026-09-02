package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Label;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDeepSemanticArtifactPipelineTest {

    @TempDir
    Path tempDir;

    @Test
    @SuppressWarnings("unchecked")
    void analyzesRealBootJarThroughExtractionClasspathAndSemanticEvidenceStages() throws Exception {
        String source = "package app;\n"
                + "class Demo {\n"
                + "  @org.springframework.web.bind.annotation.GetMapping(\"/run\")\n"
                + "  void run(String cmd) throws Exception {\n"
                + "    new Test().helper(cmd);\n"
                + "  }\n"
                + "  class Test {\n"
                + "    void helper(String value) throws Exception {\n"
                + "      Runtime.getRuntime().exec(value);\n"
                + "    }\n"
                + "    void helper(Object value) {\n"
                + "    }\n"
                + "  }\n"
                + "}";
        Map<String, byte[]> entries = new LinkedHashMap<String, byte[]>();
        entries.put("BOOT-INF/classes/app/Demo.class", demoClass());
        entries.put("BOOT-INF/classes/app/Demo$Test.class", innerClass());
        entries.put("BOOT-INF/classes/app/Demo.java", source.getBytes(StandardCharsets.UTF_8));
        Path artifact = tempDir.resolve("semantic-demo.jar");
        Files.write(artifact, jar(entries));

        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("semantic-artifact-pipeline");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(artifact.toString());
        request.setAnalyzerOptions(rulePackOptions());

        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor())
                .analyze(request);

        assertEquals(1, result.getArtifacts().get("textArtifactCount"));
        assertEquals(2, result.getArtifacts().get("classFileCount"));
        assertEquals(4, result.getArtifacts().get("jvmInvocationSiteCount"));
        assertEquals("COMPLETE", result.getArtifacts().get("classpathResolutionStatus"));
        assertFalse(result.getLegacyRuleResults().isEmpty());
        Map<String, Object> finding = result.getLegacyRuleResults().get(1001L).get(0);
        assertEquals("PROVEN", finding.get("proofStatus"));
        List<Map<String, Object>> evidence =
                (List<Map<String, Object>>) finding.get("dataFlowEvidence");
        assertEquals("FRAMEWORK_HANDLER_BINDING", evidence.get(0).get("provenance"));
        assertEquals("HTTP_REQUEST", evidence.get(0).get("trustBoundary"));
        assertTrue(((List<?>) finding.get("sinkCriticalSlots")).contains("argument:0"));
        assertEquals(Boolean.TRUE, finding.get("sinkSlotModelComplete"));
        assertEquals(Boolean.TRUE, finding.get("targetSetComplete"));
        Map<String, Object> call = evidence.stream()
                .filter(step -> "dataflow_call".equals(step.get("kind")))
                .findFirst().orElseThrow();
        assertEquals("app.Demo$Test", call.get("owner"));
        assertEquals("helper", call.get("methodName"));
        assertEquals("(Ljava/lang/String;)V", call.get("descriptor"));
        assertEquals("JVM_OWNER_NAME_DESCRIPTOR", call.get("targetResolutionReason"));
    }

    private Map<String, Object> rulePackOptions() {
        Map<String, Object> sinkOptions = new LinkedHashMap<String, Object>();
        sinkOptions.put("sinkArgumentIndices", Collections.singletonList(0));
        sinkOptions.put("securityContext", "COMMAND_EXECUTION");

        Map<String, Object> rule = new LinkedHashMap<String, Object>();
        rule.put("ruleCode", "sast:1001");
        rule.put("name", "command injection");
        rule.put("severity", "HIGH");
        rule.put("type", "command_injection");
        rule.put("kind", "SINK_TAINT");
        rule.put("sinkPatterns", Collections.singletonList("Runtime\\.getRuntime\\(\\)\\.exec"));
        rule.put("options", sinkOptions);

        Map<String, Object> rulePack = new LinkedHashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "semantic-artifact-pipeline/v1");
        rulePack.put("rules", Collections.singletonList(rule));

        Map<String, Object> options = new LinkedHashMap<String, Object>();
        options.put("rulePack", rulePack);
        options.put("scanComponentVulnerabilities", Boolean.FALSE);
        return options;
    }

    private byte[] demoClass() {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "app/Demo", null, "java/lang/Object", null);
        MethodVisitor constructor = writer.visitMethod(
                Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.visitCode();
        constructor.visitVarInsn(Opcodes.ALOAD, 0);
        constructor.visitMethodInsn(
                Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        constructor.visitInsn(Opcodes.RETURN);
        constructor.visitMaxs(1, 1);
        constructor.visitEnd();
        MethodVisitor run = writer.visitMethod(
                Opcodes.ACC_PUBLIC, "run", "(Ljava/lang/String;)V", null,
                new String[]{"java/lang/Exception"});
        run.visitCode();
        Label callLine = new Label();
        run.visitLabel(callLine);
        run.visitLineNumber(5, callLine);
        run.visitTypeInsn(Opcodes.NEW, "app/Demo$Test");
        run.visitInsn(Opcodes.DUP);
        run.visitMethodInsn(Opcodes.INVOKESPECIAL, "app/Demo$Test", "<init>", "()V", false);
        run.visitVarInsn(Opcodes.ALOAD, 1);
        run.visitMethodInsn(
                Opcodes.INVOKEVIRTUAL, "app/Demo$Test", "helper", "(Ljava/lang/String;)V", false);
        run.visitInsn(Opcodes.RETURN);
        run.visitMaxs(3, 2);
        run.visitEnd();
        writer.visitEnd();
        return writer.toByteArray();
    }

    private byte[] innerClass() {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC, "app/Demo$Test", null, "java/lang/Object", null);
        MethodVisitor constructor = writer.visitMethod(
                Opcodes.ACC_PUBLIC, "<init>", "()V", null, null);
        constructor.visitCode();
        constructor.visitVarInsn(Opcodes.ALOAD, 0);
        constructor.visitMethodInsn(
                Opcodes.INVOKESPECIAL, "java/lang/Object", "<init>", "()V", false);
        constructor.visitInsn(Opcodes.RETURN);
        constructor.visitMaxs(1, 1);
        constructor.visitEnd();
        MethodVisitor stringHelper = writer.visitMethod(
                Opcodes.ACC_PUBLIC, "helper", "(Ljava/lang/String;)V", null,
                new String[]{"java/lang/Exception"});
        stringHelper.visitCode();
        stringHelper.visitInsn(Opcodes.RETURN);
        stringHelper.visitMaxs(0, 2);
        stringHelper.visitEnd();
        MethodVisitor objectHelper = writer.visitMethod(
                Opcodes.ACC_PUBLIC, "helper", "(Ljava/lang/Object;)V", null, null);
        objectHelper.visitCode();
        objectHelper.visitInsn(Opcodes.RETURN);
        objectHelper.visitMaxs(0, 2);
        objectHelper.visitEnd();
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
}
