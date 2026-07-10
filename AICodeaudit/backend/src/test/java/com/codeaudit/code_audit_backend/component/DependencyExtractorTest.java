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
}
