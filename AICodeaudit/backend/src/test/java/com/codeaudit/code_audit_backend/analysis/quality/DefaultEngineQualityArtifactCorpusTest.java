package com.codeaudit.code_audit_backend.analysis.quality;

import com.codeaudit.code_audit_backend.scan.CallGraphArtifactSplit;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.tools.JavaCompiler;
import javax.tools.StandardJavaFileManager;
import javax.tools.ToolProvider;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DefaultEngineQualityArtifactCorpusTest {

    @TempDir
    Path tempDir;

    @Test
    void materializesSourceClassJarWarNestedJarAndMixedArtifactsFromCorpus() throws Exception {
        DefaultEngineQualityBaselineManifest manifest;
        try (InputStream input = resource("default-engine-quality/v1/manifest.json")) {
            manifest = new ObjectMapper().readValue(input, DefaultEngineQualityBaselineManifest.class);
        }
        Map<String, DefaultEngineQualityBaselineCase> byKind = new LinkedHashMap<String, DefaultEngineQualityBaselineCase>();
        for (DefaultEngineQualityBaselineCase baselineCase : manifest.getCases()) {
            byKind.putIfAbsent(baselineCase.getArtifactKind(), baselineCase);
        }

        byte[] source = readBytes(byKind.get("SOURCE").getFixturePath());
        byte[] classFile = compile(byKind.get("CLASS"));
        byte[] jar = archive("baseline/Fixture.class", classFile);
        byte[] war = archive("WEB-INF/classes/baseline/Fixture.class", classFile);
        byte[] nestedJar = archive("BOOT-INF/lib/baseline-fixture.jar", jar);

        assertTrue(source.length > 0);
        assertTrue(classFile.length > 0);
        assertArchiveContains(jar, "baseline/Fixture.class");
        assertArchiveContains(war, "WEB-INF/classes/baseline/Fixture.class");
        assertArchiveContains(nestedJar, "BOOT-INF/lib/baseline-fixture.jar");

        Map<String, byte[]> mixedEntries = new LinkedHashMap<String, byte[]>();
        mixedEntries.put("src/main/java/baseline/Fixture.java", source);
        mixedEntries.put("BOOT-INF/classes/baseline/Fixture.class", classFile);
        CallGraphArtifactSplit split = CallGraphArtifactSplit.split(mixedEntries, "java源码");
        assertEquals(CallGraphArtifactSplit.Mode.MIXED, split.getMode());
        assertEquals(1, split.getJavaFiles().size());
        assertEquals(1, split.getClassFiles().size());
    }

    private byte[] compile(DefaultEngineQualityBaselineCase baselineCase) throws Exception {
        String sourceText = new String(readBytes(baselineCase.getFixturePath()), StandardCharsets.UTF_8);
        String publicClassName = simpleName(baselineCase.getFixturePath());
        sourceText = sourceText.replace("package baseline.positive;", "package baseline;")
                .replace("class " + publicClassName, "public class Fixture")
                .replace("interface CommandRunner", "interface FixtureCommandRunner")
                .replace("CommandRunner", "FixtureCommandRunner")
                .replace("javax.servlet.http.HttpServletRequest request", "String request")
                .replace("request.getParameter(\"command\")", "request");
        Path sourceDir = tempDir.resolve("src/baseline");
        Path classesDir = tempDir.resolve("classes");
        Files.createDirectories(sourceDir);
        Files.createDirectories(classesDir);
        Path sourceFile = sourceDir.resolve("Fixture.java");
        Files.write(sourceFile, sourceText.getBytes(StandardCharsets.UTF_8));

        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        assertNotNull(compiler, "JDK compiler is required");
        StandardJavaFileManager manager = compiler.getStandardFileManager(null, null, StandardCharsets.UTF_8);
        Boolean success = compiler.getTask(null, manager, null,
                Arrays.asList("-source", "8", "-target", "8", "-d", classesDir.toString()),
                null, manager.getJavaFileObjects(sourceFile.toFile())).call();
        manager.close();
        assertTrue(Boolean.TRUE.equals(success));
        Path classPath = classesDir.resolve("baseline/Fixture.class");
        assertTrue(Files.exists(classPath));
        return Files.readAllBytes(classPath);
    }

    private static byte[] archive(String entryName, byte[] bytes) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (JarOutputStream jar = new JarOutputStream(output)) {
            jar.putNextEntry(new JarEntry(entryName));
            jar.write(bytes);
            jar.closeEntry();
        }
        return output.toByteArray();
    }

    private static void assertArchiveContains(byte[] archive, String expectedEntry) throws Exception {
        try (java.util.zip.ZipInputStream input = new java.util.zip.ZipInputStream(
                new java.io.ByteArrayInputStream(archive))) {
            java.util.zip.ZipEntry entry;
            while ((entry = input.getNextEntry()) != null) {
                if (expectedEntry.equals(entry.getName())) {
                    return;
                }
            }
        }
        throw new AssertionError("archive entry missing: " + expectedEntry);
    }

    private static String simpleName(String path) {
        String name = path.substring(path.lastIndexOf('/') + 1);
        return name.substring(0, name.length() - ".java".length());
    }

    private static byte[] readBytes(String path) throws Exception {
        try (InputStream input = resource(path)) {
            ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) >= 0) {
                output.write(buffer, 0, read);
            }
            return output.toByteArray();
        }
    }

    private static InputStream resource(String path) {
        InputStream input = Thread.currentThread().getContextClassLoader().getResourceAsStream(path);
        if (input == null) {
            throw new IllegalArgumentException("missing classpath fixture: " + path);
        }
        return input;
    }
}
