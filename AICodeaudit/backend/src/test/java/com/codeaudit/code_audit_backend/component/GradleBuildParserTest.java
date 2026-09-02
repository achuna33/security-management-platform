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

    @Test
    void parse_resolvesLibsBundlesAndModuleCoordinates() {
        GradleVersionCatalogRegistry catalog = new GradleVersionCatalogRegistry();
        catalog.ingest(("[versions]\n"
                + "jackson = \"2.15.2\"\n"
                + "slf4j = \"2.0.7\"\n\n"
                + "[libraries]\n"
                + "jackson-core = { module = \"com.fasterxml.jackson.core:jackson-core\", version.ref = \"jackson\" }\n"
                + "jackson-databind = { module = \"com.fasterxml.jackson.core:jackson-databind\", version.ref = \"jackson\" }\n"
                + "slf4j-api = { module = \"org.slf4j:slf4j-api\", version.ref = \"slf4j\" }\n\n"
                + "[bundles]\n"
                + "jackson = [\"jackson-core\", \"jackson-databind\"]\n")
                .getBytes(StandardCharsets.UTF_8));
        String gradle = "dependencies {\n"
                + "  implementation(libs.bundles.jackson)\n"
                + "  implementation(libs.slf4j.api)\n"
                + "}\n";
        List<ResolvedDependency> deps = parser.parse(
                gradle.getBytes(StandardCharsets.UTF_8), "build.gradle.kts", catalog);
        assertEquals(3, deps.size());
        assertTrue(deps.stream().anyMatch(d ->
                "com.fasterxml.jackson.core:jackson-core".equals(d.getPackageName())
                        && "2.15.2".equals(d.getVersion())));
        assertTrue(deps.stream().anyMatch(d ->
                "com.fasterxml.jackson.core:jackson-databind".equals(d.getPackageName())));
        assertTrue(deps.stream().anyMatch(d ->
                "org.slf4j:slf4j-api".equals(d.getPackageName()) && "2.0.7".equals(d.getVersion())));
    }

    @Test
    void parse_resolvesSimpleVersionVariables() {
        String gradle = "ext {\n"
                + "  fastjsonVersion = '1.2.83'\n"
                + "}\n"
                + "dependencies {\n"
                + "  implementation \"com.alibaba:fastjson:$fastjsonVersion\"\n"
                + "  implementation \"org.slf4j:slf4j-api:${slf4jVersion}\"\n"
                + "}\n"
                + "slf4jVersion = \"2.0.9\"\n";
        List<ResolvedDependency> deps = parser.parse(
                gradle.getBytes(StandardCharsets.UTF_8), "build.gradle");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d ->
                "com.alibaba:fastjson".equals(d.getPackageName()) && "1.2.83".equals(d.getVersion())));
        assertTrue(deps.stream().anyMatch(d ->
                "org.slf4j:slf4j-api".equals(d.getPackageName()) && "2.0.9".equals(d.getVersion())));
    }

    @Test
    void parse_supportsKspAndRuntimeOnlyApi() {
        String gradle = "dependencies {\n"
                + "  ksp 'com.google.dagger:dagger-compiler:2.48'\n"
                + "  runtimeOnlyApi 'com.google.code.gson:gson:2.10.1'\n"
                + "}\n";
        List<ResolvedDependency> deps = parser.parse(
                gradle.getBytes(StandardCharsets.UTF_8), "build.gradle");
        assertEquals(2, deps.size());
        assertTrue(deps.stream().anyMatch(d -> "com.google.dagger:dagger-compiler".equals(d.getPackageName())));
        assertTrue(deps.stream().anyMatch(d -> "com.google.code.gson:gson".equals(d.getPackageName())));
    }
}
