package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Opcodes;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArtifactTextExtractorTest {

    @TempDir
    Path tempDir;

    @Test
    void marksInvocationIndexIncompleteWhenLimitIsReached() {
        ArtifactExtractionResult extraction = new ArtifactExtractionResult();
        extraction.addJvmInvocationSite(new JvmInvocationSite(
                "app.Demo", "run", "()V", 3, Opcodes.INVOKEVIRTUAL,
                "app.Service", "execute", "(Ljava/lang/String;)V", false), 1);
        extraction.addJvmInvocationSite(new JvmInvocationSite(
                "app.Demo", "run", "()V", 4, Opcodes.INVOKEVIRTUAL,
                "app.Service", "other", "()V", false), 1);

        assertEquals(1, extraction.getJvmInvocationSites().size());
        assertTrue(extraction.isScanTruncated());
        assertTrue(hasWarning(extraction.getWarnings(), "JVM_INVOCATION_LIMIT_REACHED"));
    }

    @Test
    void indexesBootInfClassesAndNestedDependencyJars() throws Exception {
        byte[] dependencyJar = jar(Collections.singletonMap(
                "dep/Helper.class",
                classBytes("dep/Helper", Collections.<String>emptyList())));
        byte[] applicationClass = classBytes(
                "app/Main",
                List.of(
                        "run(Ldep/Helper;)Ljava/lang/String;",
                        "run(Ljava/lang/String;)Ljava/lang/String;"));

        Path applicationJar = tempDir.resolve("application.jar");
        Files.write(applicationJar, jar(Map.of(
                "BOOT-INF/classes/app/Main.class", applicationClass,
                "BOOT-INF/classes/app/Main.java", "class Main {}".getBytes(StandardCharsets.UTF_8),
                "BOOT-INF/lib/dependency.jar", dependencyJar)));

        AnalysisRequest request = request(applicationJar);
        request.setAnalyzerOptions(Collections.<String, Object>singletonMap(
                "scanComponentVulnerabilities", Boolean.TRUE));
        ArtifactExtractionResult extraction = new ArtifactTextExtractor().extractDetailed(request);

        String archive = applicationJar.toAbsolutePath().normalize().toString();
        assertEquals(1, extraction.getTextArtifacts().size());
        assertEquals(2, extraction.getClassFileCount());
        assertEquals(1, extraction.getNestedArchiveCount());
        assertTrue(extraction.getClasspathEntries().contains(archive + "!/BOOT-INF/classes"));
        assertTrue(extraction.getClasspathEntries().contains(archive + "!/BOOT-INF/lib/dependency.jar"));
        assertTrue(extraction.getDeclaredClassNames().contains("app.Main"));
        assertTrue(extraction.getDeclaredClassNames().contains("dep.Helper"));
        assertTrue(extraction.getJvmMethodSignatures().contains(
                "app.Main#run(Ldep/Helper;)Ljava/lang/String;"));
        assertTrue(extraction.getJvmMethodSignatures().contains(
                "app.Main#run(Ljava/lang/String;)Ljava/lang/String;"));
        assertTrue(extraction.getUnresolvedClassNames().isEmpty());
        assertNotNull(extraction.getClasspathFingerprint());

        AnalysisResult analysis = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor())
                .analyze(request);
        assertEquals("COMPLETE", analysis.getArtifacts().get("classpathResolutionStatus"));
        assertEquals(2, analysis.getArtifacts().get("jvmMethodCount"));
        assertFalse(hasWarning(analysis.getWarnings(), "ANALYSIS_CLASSPATH_INCOMPLETE"));
    }

    @Test
    void skipsNestedDependencyJarsWhenComponentScanDisabled() throws Exception {
        byte[] dependencyJar = jar(Collections.singletonMap(
                "dep/Helper.class",
                classBytes("dep/Helper", Collections.<String>emptyList())));
        byte[] applicationClass = classBytes(
                "app/Main",
                Collections.singletonList("run(Ldep/Helper;)Ljava/lang/String;"));

        Path applicationJar = tempDir.resolve("application-no-deps.jar");
        Files.write(applicationJar, jar(Map.of(
                "BOOT-INF/classes/app/Main.class", applicationClass,
                "BOOT-INF/lib/dependency.jar", dependencyJar)));

        AnalysisRequest request = request(applicationJar);
        request.setAnalyzerOptions(Collections.<String, Object>singletonMap(
                "scanComponentVulnerabilities", Boolean.FALSE));
        ArtifactExtractionResult extraction = new ArtifactTextExtractor().extractDetailed(request);

        String archive = applicationJar.toAbsolutePath().normalize().toString();
        assertEquals(1, extraction.getClassFileCount());
        assertEquals(0, extraction.getNestedArchiveCount());
        assertTrue(extraction.getClasspathEntries().contains(archive + "!/BOOT-INF/classes"));
        assertFalse(extraction.getClasspathEntries().contains(archive + "!/BOOT-INF/lib/dependency.jar"));
        assertTrue(extraction.getDeclaredClassNames().contains("app.Main"));
        assertFalse(extraction.getDeclaredClassNames().contains("dep.Helper"));
        assertTrue(extraction.getUnresolvedClassNames().contains("dep.Helper"));
    }

    @Test
    void skipsNestedJarOutsideKnownDependencyDirectoriesWhenComponentScanDisabled() throws Exception {
        byte[] dependencyJar = jar(Collections.singletonMap(
                "thirdparty/Helper.class",
                classBytes("thirdparty/Helper", Collections.<String>emptyList())));
        Path sourceBundle = tempDir.resolve("source-bundle.zip");
        Files.write(sourceBundle, jar(Map.of(
                "src/main/java/app/Main.java", "class Main {}".getBytes(StandardCharsets.UTF_8),
                "DB/update/v1/update.jar", dependencyJar)));

        AnalysisRequest request = request(sourceBundle);
        request.setAnalyzerOptions(Collections.<String, Object>singletonMap(
                "scanComponentVulnerabilities", Boolean.FALSE));
        ArtifactExtractionResult extraction = new ArtifactTextExtractor().extractDetailed(request);

        assertEquals(1, extraction.getTextArtifacts().size());
        assertEquals(0, extraction.getClassFileCount());
        assertEquals(0, extraction.getNestedArchiveCount());
        assertFalse(extraction.getDeclaredClassNames().contains("thirdparty.Helper"));
    }

    @Test
    void derivedScanDependenciesIsAuthoritativeEvenWhenScaDisabled() throws Exception {
        byte[] dependencyJar = jar(Collections.singletonMap(
                "thirdparty/Helper.class",
                classBytes("thirdparty/Helper", Collections.<String>emptyList())));
        Path sourceBundle = tempDir.resolve("derived-authoritative.zip");
        Files.write(sourceBundle, jar(Collections.singletonMap(
                "DB/update/v1/update.jar", dependencyJar)));

        // SCA 原始值 false，但派生值 scanDependencies=true（分析依赖代码开启，两开关独立）→ 包含依赖
        AnalysisRequest request = request(sourceBundle);
        Map<String, Object> analyzerOptions = new HashMap<String, Object>();
        analyzerOptions.put("scanDependencies", Boolean.TRUE);
        analyzerOptions.put("scanComponentVulnerabilities", Boolean.FALSE);
        request.setAnalyzerOptions(analyzerOptions);

        ArtifactExtractionResult extraction = new ArtifactTextExtractor().extractDetailed(request);

        assertEquals(1, extraction.getClassFileCount());
        assertEquals(1, extraction.getNestedArchiveCount());
        assertTrue(extraction.getDeclaredClassNames().contains("thirdparty.Helper"));
    }

    @Test
    void reportsIncompleteClasspathWhenReferencedDependencyIsMissing() throws Exception {
        Path applicationJar = tempDir.resolve("incomplete.jar");
        Files.write(applicationJar, jar(Collections.singletonMap(
                "app/Main.class",
                classBytes("app/Main", Collections.singletonList(
                        "run(Lmissing/Dependency;)Ljava/lang/String;")))));

        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor())
                .analyze(request(applicationJar));

        assertEquals("INCOMPLETE", result.getArtifacts().get("classpathResolutionStatus"));
        assertEquals(1, result.getArtifacts().get("unresolvedClassCount"));
        assertTrue(((List<?>) result.getArtifacts().get("sampleUnresolvedClasses"))
                .contains("missing.Dependency"));
        assertTrue(hasWarning(result.getWarnings(), "ANALYSIS_CLASSPATH_INCOMPLETE"));
    }

    @Test
    void discoversDirectoryRootsAndWebInfClasspathEntries() throws Exception {
        Path classes = tempDir.resolve("target/classes");
        Path directoryClass = classes.resolve("sample/DirectoryType.class");
        Files.createDirectories(directoryClass.getParent());
        Files.write(directoryClass, classBytes("sample/DirectoryType", Collections.<String>emptyList()));

        ArtifactExtractionResult directory = new ArtifactTextExtractor().extractDetailed(request(tempDir));
        assertTrue(directory.getClasspathEntries().contains(classes.toAbsolutePath().normalize().toString()));
        assertTrue(directory.getDeclaredClassNames().contains("sample.DirectoryType"));

        byte[] dependencyJar = jar(Collections.singletonMap(
                "web/Dependency.class",
                classBytes("web/Dependency", Collections.<String>emptyList())));
        Path war = tempDir.resolve("application.war");
        Files.write(war, jar(Map.of(
                "WEB-INF/classes/web/Application.class",
                classBytes("web/Application", Collections.singletonList("run(Lweb/Dependency;)V")),
                "WEB-INF/lib/dependency.jar",
                dependencyJar)));

        AnalysisRequest webRequest = request(war);
        webRequest.setAnalyzerOptions(Collections.<String, Object>singletonMap(
                "scanComponentVulnerabilities", Boolean.TRUE));
        ArtifactExtractionResult web = new ArtifactTextExtractor().extractDetailed(webRequest);
        String archive = war.toAbsolutePath().normalize().toString();
        assertTrue(web.getClasspathEntries().contains(archive + "!/WEB-INF/classes"));
        assertTrue(web.getClasspathEntries().contains(archive + "!/WEB-INF/lib/dependency.jar"));
        assertTrue(web.getUnresolvedClassNames().isEmpty());
    }

    @Test
    void reportsMissingArtifactsAndExplicitClasspathModeDegradation() throws Exception {
        AnalysisRequest request = request(tempDir.resolve("missing.jar"));
        request.setClasspathMode("hybrid");

        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor())
                .analyze(request);

        assertTrue(hasWarning(result.getWarnings(), "ANALYSIS_ARTIFACT_MISSING"));
        assertTrue(hasWarning(result.getWarnings(), "CLASSPATH_MODE_DEGRADED"));
        assertEquals("artifact", result.getArtifacts().get("effectiveClasspathMode"));
        assertEquals("NOT_AVAILABLE", result.getArtifacts().get("classpathResolutionStatus"));
    }

    @Test
    void traversesDirectoriesDeterministicallyAndReportsTextLimits() throws Exception {
        Files.writeString(tempDir.resolve("B.java"), "BBBBBB", StandardCharsets.UTF_8);
        Files.writeString(tempDir.resolve("A.java"), "AAAAAA", StandardCharsets.UTF_8);
        ArtifactTextExtractor extractor = new ArtifactTextExtractor();
        ReflectionTestUtils.setField(extractor, "maxTextFiles", 1);
        ReflectionTestUtils.setField(extractor, "maxTextFileBytes", 4);

        ArtifactExtractionResult result = extractor.extractDetailed(request(tempDir));

        assertEquals(1, result.getTextArtifacts().size());
        assertEquals("A.java", result.getTextArtifacts().get(0).getPath());
        assertEquals("AAAA", result.getTextArtifacts().get(0).getLines().get(0));
        assertTrue(result.isScanTruncated());
        assertTrue(hasWarning(result.getWarnings(), "ANALYSIS_ARTIFACT_TRUNCATED"));
        assertTrue(hasWarning(result.getWarnings(), "TEXT_FILE_LIMIT_REACHED"));
    }

    @Test
    void scanDependenciesDerivedKeyTakesPrecedenceOverRawSwitch() throws Exception {
        byte[] dependencyJar = jar(Collections.singletonMap(
                "dep/Helper.class",
                classBytes("dep/Helper", Collections.<String>emptyList())));
        byte[] applicationClass = classBytes(
                "app/Main",
                Collections.singletonList("run(Ldep/Helper;)Ljava/lang/String;"));

        Path applicationJar = tempDir.resolve("application-derived.jar");
        Files.write(applicationJar, jar(Map.of(
                "BOOT-INF/classes/app/Main.class", applicationClass,
                "BOOT-INF/lib/dependency.jar", dependencyJar)));

        // SCA 原始值 true，但 AND 派生值 scanDependencies=false（分析依赖代码开关关闭）→ 跳过依赖
        AnalysisRequest request = request(applicationJar);
        Map<String, Object> options = new HashMap<String, Object>();
        options.put("scanComponentVulnerabilities", Boolean.TRUE);
        options.put("scanDependencies", Boolean.FALSE);
        request.setAnalyzerOptions(options);
        ArtifactExtractionResult extraction = new ArtifactTextExtractor().extractDetailed(request);

        String archive = applicationJar.toAbsolutePath().normalize().toString();
        assertEquals(1, extraction.getClassFileCount());
        assertEquals(0, extraction.getNestedArchiveCount());
        assertFalse(extraction.getClasspathEntries().contains(archive + "!/BOOT-INF/lib/dependency.jar"));
    }

    @Test
    void readsArchiveWithGbkEntryNames() throws Exception {
        // 中文 Windows 压缩工具写出的形态：GBK 文件名，不打 UTF-8 标志位。JDK 默认按严格 UTF-8 解码，
        // 读到第一个中文名就抛 IllegalArgumentException（不是 ZipException），整个制品读不出来
        Path artifact = tempDir.resolve("gbk-names.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact), Charset.forName("GBK"))) {
            zip(output, "src/main/App.java", "class App {}");
            zip(output, "src/main/主类.java", "class Main {}");
        }

        ArtifactExtractionResult extraction = new ArtifactTextExtractor().extractDetailed(request(artifact));

        List<String> paths = new ArrayList<>();
        for (TextArtifact text : extraction.getTextArtifacts()) {
            paths.add(text.getPath());
        }
        assertEquals(List.of("src/main/App.java", "src/main/主类.java"), paths);
        assertFalse(hasWarning(extraction.getWarnings(), "ANALYSIS_ARTIFACT_CORRUPTED"));
    }

    private void zip(ZipOutputStream output, String name, String content) throws Exception {
        output.putNextEntry(new ZipEntry(name));
        output.write(content.getBytes(StandardCharsets.UTF_8));
        output.closeEntry();
    }

    private AnalysisRequest request(Path path) {
        AnalysisRequest request = new AnalysisRequest();
        request.setAnalysisRunId("artifact-index-test");
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(path.toString());
        request.setAnalyzerOptions(Collections.<String, Object>emptyMap());
        return request;
    }

    @Test
    void skipsComponentIgnoredJarAndDirectoryFromOptions() throws Exception {
        byte[] ignoredJar = jar(Collections.singletonMap(
                "dep/Helper.class",
                classBytes("dep/Helper", Collections.<String>emptyList())));
        byte[] applicationClass = classBytes(
                "app/Main",
                Collections.singletonList("run(Ljava/lang/String;)Ljava/lang/String;"));

        Path applicationJar = tempDir.resolve("application-ignored.jar");
        Files.write(applicationJar, jar(Map.of(
                "BOOT-INF/classes/app/Main.class", applicationClass,
                "BOOT-INF/classes/app/Main.java", "class Main {}".getBytes(StandardCharsets.UTF_8),
                "node_modules/lodash/src/x.java", "var x".getBytes(StandardCharsets.UTF_8),
                "BOOT-INF/lib/spring-core-5.3.20.jar", ignoredJar,
                "BOOT-INF/lib/keep.jar", ignoredJar)));

        Map<String, Object> options = new HashMap<String, Object>();
        options.put("scanComponentVulnerabilities", Boolean.TRUE);
        options.put("unzipFileBlacklist", "node_modules/lodash/");
        options.put("componentIgnoreJarStems", List.of("spring-core"));
        AnalysisRequest request = request(applicationJar);
        request.setAnalyzerOptions(options);
        ArtifactExtractionResult extraction = new ArtifactTextExtractor().extractDetailed(request);

        String archive = applicationJar.toAbsolutePath().normalize().toString();
        // Main.java 存活；node_modules/lodash/src/x.java 被名单前缀跳过
        assertEquals(1, extraction.getTextArtifacts().size());
        // app.Main + keep.jar 内 dep.Helper；spring-core jar 未下钻不重复计入
        assertEquals(2, extraction.getClassFileCount());
        // spring-core 被名单忽略（不下钻）；keep.jar 正常进入类路径
        assertEquals(1, extraction.getNestedArchiveCount());
        assertTrue(extraction.getClasspathEntries().contains(archive + "!/BOOT-INF/lib/keep.jar"));
        assertFalse(extraction.getClasspathEntries().contains(archive + "!/BOOT-INF/lib/spring-core-5.3.20.jar"));
        assertTrue(extraction.getDeclaredClassNames().contains("app.Main"));
    }

    private boolean hasWarning(List<?> warnings, String code) {
        if (warnings == null) {
            return false;
        }
        for (Object warning : warnings) {
            if (warning instanceof Map && code.equals(((Map<?, ?>) warning).get("code"))) {
                return true;
            }
        }
        return false;
    }

    private byte[] classBytes(String internalName, List<String> methods) {
        ClassWriter writer = new ClassWriter(0);
        writer.visit(
                Opcodes.V17,
                Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                internalName,
                null,
                "java/lang/Object",
                null);
        for (String method : methods) {
            int descriptorStart = method.indexOf('(');
            String name = method.substring(0, descriptorStart);
            String descriptor = method.substring(descriptorStart);
            writer.visitMethod(
                    Opcodes.ACC_PUBLIC | Opcodes.ACC_ABSTRACT,
                    name,
                    descriptor,
                    null,
                    null).visitEnd();
        }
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
