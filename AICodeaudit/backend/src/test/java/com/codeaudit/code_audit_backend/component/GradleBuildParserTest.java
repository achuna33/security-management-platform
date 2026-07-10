package com.codeaudit.code_audit_backend.component;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GradleBuildParserTest {

    private final GradleBuildParser parser = new GradleBuildParser(new MavenPomParser());

    @Test
    void parse_extractsQuotedCoordinates() {
        String gradle = "dependencies {\n"
                + "  implementation(\"org.apache.logging.log4j:log4j-core:2.14.1\")\n"
                + "  testImplementation 'junit:junit:4.13.2'\n"
                + "}\n";
        List<ResolvedDependency> deps = parser.parse(gradle.getBytes(StandardCharsets.UTF_8), "build.gradle.kts");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d ->
                "org.apache.logging.log4j:log4j-core".equals(d.getPackageName()) && "2.14.1".equals(d.getVersion())));
    }

    @Test
    void parse_resolvesPlatformBomVersions(@TempDir Path root) throws Exception {
        String bom = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<project xmlns=\"http://maven.apache.org/POM/4.0.0\">"
                + "<dependencyManagement><dependencies>"
                + "<dependency>"
                + "<groupId>org.example</groupId><artifactId>starter-web</artifactId><version>2.7.0</version>"
                + "</dependency>"
                + "</dependencies></dependencyManagement>"
                + "</project>";
        Path bomPath = root.resolve("org/example/bom/1.0.0/bom-1.0.0.pom");
        Files.createDirectories(bomPath.getParent());
        Files.write(bomPath, bom.getBytes(StandardCharsets.UTF_8));

        ScaExtractionContext context = ScaExtractionContext.forDirectory(root);
        String gradle = "dependencies {\n"
                + "  implementation platform('org.example:bom:1.0.0')\n"
                + "  implementation 'org.example:starter-web'\n"
                + "}\n";
        List<ResolvedDependency> deps = parser.parse(
                gradle.getBytes(StandardCharsets.UTF_8), "build.gradle", null, context);
        assertEquals(1, deps.size());
        assertEquals("org.example:starter-web", deps.get(0).getPackageName());
        assertEquals("2.7.0", deps.get(0).getVersion());
        assertTrue(deps.get(0).isVersionResolved());
    }

    @Test
    void parse_resolvesProjectModuleDependencies() {
        ScaExtractionContext context = ScaExtractionContext.none();
        context.ingestGradleSettings("include 'api'\n".getBytes(StandardCharsets.UTF_8));
        context.cacheGradleBuildFile(
                "api/build.gradle",
                "dependencies { implementation 'org.slf4j:slf4j-api:2.0.7' }\n".getBytes(StandardCharsets.UTF_8));

        String rootGradle = "dependencies {\n  implementation project(':api')\n}\n";
        List<ResolvedDependency> deps = parser.parse(
                rootGradle.getBytes(StandardCharsets.UTF_8), "build.gradle", null, context);
        assertEquals(1, deps.size());
        assertEquals("org.slf4j:slf4j-api", deps.get(0).getPackageName());
        assertEquals("2.0.7", deps.get(0).getVersion());
    }

    @Test
    void parse_resolvesLibsCatalogReference() {
        GradleVersionCatalogRegistry catalog = new GradleVersionCatalogRegistry();
        catalog.ingest(("[versions]\n"
                + "guava = \"31.1-jre\"\n\n"
                + "[libraries]\n"
                + "guava = { group = \"com.google.guava\", name = \"guava\", version.ref = \"guava\" }\n")
                .getBytes(StandardCharsets.UTF_8));
        String gradle = "dependencies {\n  implementation(libs.guava)\n}\n";
        List<ResolvedDependency> deps = parser.parse(
                gradle.getBytes(StandardCharsets.UTF_8), "build.gradle.kts", catalog);
        assertEquals(1, deps.size());
        assertEquals("com.google.guava:guava", deps.get(0).getPackageName());
        assertEquals("31.1-jre", deps.get(0).getVersion());
    }
}
