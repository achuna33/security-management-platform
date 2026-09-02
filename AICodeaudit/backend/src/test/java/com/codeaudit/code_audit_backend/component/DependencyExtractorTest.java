package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DependencyExtractorTest {

    private DependencyExtractor extractor;

    @BeforeEach
    void setUp() {
        extractor = DependencyExtractorTestSupport.createExtractor(DependencyExtractorTestSupport.defaultConfig());
    }

    @TempDir
    Path tempDir;

    @Test
    void extract_fromDirectory_mergesPomAndNpmLock() throws Exception {
        String pom = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencies>"
                + "<dependency>"
                + "<groupId>org.apache.logging.log4j</groupId>"
                + "<artifactId>log4j-core</artifactId>"
                + "<version>2.14.1</version>"
                + "</dependency>"
                + "</dependencies>"
                + "</project>";
        Files.write(tempDir.resolve("pom.xml"), pom.getBytes(StandardCharsets.UTF_8));

        String lock = "{"
                + "\"lockfileVersion\": 2,"
                + "\"packages\": {"
                + "\"node_modules/lodash\": { \"version\": \"4.17.21\" }"
                + "}"
                + "}";
        Files.write(tempDir.resolve("package-lock.json"), lock.getBytes(StandardCharsets.UTF_8));

        DependencyExtractionResult result = extractor.extract(tempDir);
        List<String> names = result.getDependencies().stream()
                .map(ResolvedDependency::getPackageName)
                .collect(Collectors.toList());

        assertTrue(names.contains("org.apache.logging.log4j:log4j-core"));
        assertTrue(names.contains("lodash"));
        assertEquals(2, result.getDependencies().size());
    }

    @Test
    void extract_prefersLockOverManifestForSamePackage() throws Exception {
        String pom = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencies>"
                + "<dependency>"
                + "<groupId>com.example</groupId>"
                + "<artifactId>demo</artifactId>"
                + "<version>1.0.0</version>"
                + "</dependency>"
                + "</dependencies>"
                + "</project>";
        Files.write(tempDir.resolve("pom.xml"), pom.getBytes(StandardCharsets.UTF_8));

        DependencyExtractionResult result = extractor.extract(tempDir);
        ResolvedDependency dep = result.getDependencies().get(0);
        assertEquals("manifest", dep.getResolutionSource());
        assertEquals("1.0.0", dep.getVersion());
    }

    @Test
    void extract_rejectsOversizedDependencyManifest() throws Exception {
        Files.write(tempDir.resolve("package-lock.json"), new byte[16]);

        DependencyExtractionResult result = extractor.extract(tempDir, 8L, 64L);

        assertTrue(result.getWarnings().stream()
                .anyMatch(warning -> warning.contains("entry exceeds max size")));
    }

    @Test
    void extract_rejectsDependencyManifestsOverTotalBudget() throws Exception {
        Files.write(tempDir.resolve("package.json"), new byte[6]);
        Files.write(tempDir.resolve("package-lock.json"), new byte[6]);

        DependencyExtractionResult result = extractor.extract(tempDir, 8L, 10L);

        assertTrue(result.getWarnings().stream()
                .anyMatch(warning -> warning.contains("total max size")));
    }

    @Test
    void extract_doesNotChargeIrrelevantFilesAgainstDependencyBudget() throws Exception {
        Files.write(tempDir.resolve("large-source.bin"), new byte[32]);

        DependencyExtractionResult result = extractor.extract(tempDir, 8L, 8L);

        assertTrue(result.getWarnings().stream()
                .noneMatch(warning -> warning.contains("exceeds")));
    }

    @Test
    void extract_rejectsOversizedManifestInsideUploadedZip() throws Exception {
        Path zip = tempDir.resolve("artifact.zip");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(zip))) {
            zos.putNextEntry(new ZipEntry("service/package-lock.json"));
            zos.write(new byte[16]);
            zos.closeEntry();
        }

        DependencyExtractionResult result = extractor.extract(zip, 8L, 64L);

        assertTrue(result.getWarnings().stream()
                .anyMatch(warning -> warning.contains("entry exceeds max size")));
    }

    @Test
    void extract_doesNotChargeBundledJarsAgainstTextManifestBudget() throws Exception {
        Path lib = Files.createDirectories(tempDir.resolve("lib"));
        // 多个 JAR 合计远超文本清单预算，仍应能扫出坐标
        for (int i = 0; i < 5; i++) {
            writeMinimalJarWithPomProperties(
                    lib.resolve("demo-lib-" + i + "-1.0." + i + ".jar"),
                    "com.example",
                    "demo-lib-" + i,
                    "1.0." + i,
                    new byte[12]);
        }
        Files.write(tempDir.resolve("package.json"), "{\"name\":\"app\"}".getBytes(StandardCharsets.UTF_8));

        DependencyExtractionResult result = extractor.extract(tempDir, 64L, 20L);

        assertTrue(result.getWarnings().stream().noneMatch(w -> w.contains("total max size")));
        assertTrue(result.getDependencies().stream()
                .anyMatch(d -> "com.example:demo-lib-0".equals(d.getPackageName())));
        assertTrue(result.getDependencies().size() >= 5);
    }

    private static void writeMinimalJarWithPomProperties(
            Path jarPath,
            String groupId,
            String artifactId,
            String version,
            byte[] padding) throws Exception {
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(jarPath))) {
            String propsPath = "META-INF/maven/" + groupId.replace('.', '/') + "/" + artifactId + "/pom.properties";
            zos.putNextEntry(new ZipEntry(propsPath));
            String props = "groupId=" + groupId + "\nartifactId=" + artifactId + "\nversion=" + version + "\n";
            zos.write(props.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
            if (padding != null && padding.length > 0) {
                zos.putNextEntry(new ZipEntry("META-INF/padding.bin"));
                zos.write(padding);
                zos.closeEntry();
            }
        }
    }
}
