package com.codeaudit.code_audit_backend.component;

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

class JavaScaUniversalExtractionTest {

    private DependencyExtractor extractor;

    @BeforeEach
    void setUp() {
        extractor = DependencyExtractorTestSupport.createExtractor(DependencyExtractorTestSupport.defaultConfig());
    }

    @TempDir
    Path tempDir;

    @Test
    void war_webInfLib_extractsNestedJarDependencies() throws Exception {
        byte[] war = buildWarWithWebInfLib("org.apache.logging.log4j", "log4j-core", "2.14.1");
        Path warPath = tempDir.resolve("app.war");
        Files.write(warPath, war);

        List<ResolvedDependency> deps = extractor.extract(warPath).getDependencies();
        assertEquals(1, deps.size());
        assertEquals("org.apache.logging.log4j:log4j-core", deps.get(0).getPackageName());
        assertEquals("2.14.1", deps.get(0).getVersion());
    }

    @Test
    void explodedWebInfLib_extractsJarsWithoutPomProperties() throws Exception {
        Path lib = Files.createDirectories(tempDir.resolve("WEB-INF/lib"));
        writeJarWithOnlyManifest(lib.resolve("antlr-2.7.6.jar"), "antlr", "2.7.6");
        writeEmptyJar(lib.resolve("activation.jar"));

        List<ResolvedDependency> deps = extractor.extract(tempDir).getDependencies();
        assertTrue(deps.stream().anyMatch(d ->
                "antlr".equals(d.getPackageName()) && "2.7.6".equals(d.getVersion())));
        assertTrue(deps.stream().anyMatch(d -> "activation".equals(d.getPackageName())));
    }

    private static void writeEmptyJar(Path jarPath) throws Exception {
        try (java.util.zip.ZipOutputStream zos =
                     new java.util.zip.ZipOutputStream(Files.newOutputStream(jarPath))) {
            zos.putNextEntry(new java.util.zip.ZipEntry("META-INF/"));
            zos.closeEntry();
        }
    }

    private static void writeJarWithOnlyManifest(Path jarPath, String title, String version) throws Exception {
        try (java.util.zip.ZipOutputStream zos =
                     new java.util.zip.ZipOutputStream(Files.newOutputStream(jarPath))) {
            zos.putNextEntry(new java.util.zip.ZipEntry("META-INF/MANIFEST.MF"));
            String mf = "Manifest-Version: 1.0\r\n"
                    + "Implementation-Title: " + title + "\r\n"
                    + "Implementation-Version: " + version + "\r\n\r\n";
            zos.write(mf.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
    }

    @Test
    void bazelModule_extractsMavenInstallArtifacts() throws Exception {
        String module = "module(name = \"demo\")\n"
                + "maven = use_extension(\"@rules_jvm_external//:extensions.bzl\", \"maven\")\n"
                + "maven.install(artifacts = [\"com.google.guava:guava:32.1.3-jre\"])\n";
        Files.write(tempDir.resolve("MODULE.bazel"), module.getBytes(StandardCharsets.UTF_8));

        List<ResolvedDependency> deps = extractor.extract(tempDir).getDependencies();
        assertEquals(1, deps.size());
        assertEquals("com.google.guava:guava", deps.get(0).getPackageName());
        assertEquals("32.1.3-jre", deps.get(0).getVersion());
    }

    @Test
    void mavenLockfileJson_extractsDependencies() throws Exception {
        String lock = "{"
                + "\"dependencies\": ["
                + "{\"groupId\": \"org.apache.logging.log4j\", \"artifactId\": \"log4j-core\", \"version\": \"2.17.1\"}"
                + "]"
                + "}";
        Files.write(tempDir.resolve("lockfile.json"), lock.getBytes(StandardCharsets.UTF_8));

        List<ResolvedDependency> deps = extractor.extract(tempDir).getDependencies();
        assertEquals(1, deps.size());
        assertEquals("lock", deps.get(0).getResolutionSource());
        assertEquals("2.17.1", deps.get(0).getVersion());
    }

    @Test
    void syftJson_extractsFromArtifacts() throws Exception {
        String syft = "{"
                + "\"artifacts\": [{"
                + "\"name\": \"log4j-core\","
                + "\"version\": \"2.14.1\","
                + "\"type\": \"java-archive\","
                + "\"purl\": \"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1\""
                + "}]"
                + "}";
        Files.write(tempDir.resolve("sbom.syft.json"), syft.getBytes(StandardCharsets.UTF_8));

        List<ResolvedDependency> deps = extractor.extract(tempDir).getDependencies();
        assertEquals(1, deps.size());
        assertEquals("sbom", deps.get(0).getResolutionSource());
        assertEquals("org.apache.logging.log4j:log4j-core", deps.get(0).getPackageName());
    }

    @Test
    void gradleBuild_extractsImplementationDependency() throws Exception {
        String gradle = "plugins { id 'java' }\n"
                + "dependencies {\n"
                + "  implementation 'org.apache.logging.log4j:log4j-core:2.14.1'\n"
                + "  testImplementation 'junit:junit:4.13.2'\n"
                + "}\n";
        Files.write(tempDir.resolve("build.gradle"), gradle.getBytes(StandardCharsets.UTF_8));

        List<ResolvedDependency> deps = extractor.extract(tempDir).getDependencies();
        assertTrue(deps.stream().anyMatch(d ->
                "org.apache.logging.log4j:log4j-core".equals(d.getPackageName())
                        && "2.14.1".equals(d.getVersion())));
        assertTrue(deps.stream().anyMatch(d ->
                "junit:junit".equals(d.getPackageName()) && "test".equals(d.getScope())));
    }

    @Test
    void ivyXml_extractsDependencies() throws Exception {
        String ivy = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<ivy-module version=\"2.0\">"
                + "<dependencies>"
                + "<dependency org=\"commons-io\" name=\"commons-io\" rev=\"2.11.0\" conf=\"compile->default\"/>"
                + "</dependencies>"
                + "</ivy-module>";
        Files.write(tempDir.resolve("ivy.xml"), ivy.getBytes(StandardCharsets.UTF_8));

        List<String> names = extractor.extract(tempDir).getDependencies().stream()
                .map(ResolvedDependency::getPackageName)
                .collect(Collectors.toList());
        assertTrue(names.contains("commons-io:commons-io"));
    }

    static byte[] buildWarWithWebInfLib(String groupId, String artifactId, String version) throws Exception {
        java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
        java.util.zip.ZipOutputStream zos = new java.util.zip.ZipOutputStream(baos);
        String nestedJarPath = "WEB-INF/lib/" + artifactId + "-" + version + ".jar";
        zos.putNextEntry(new java.util.zip.ZipEntry(nestedJarPath));
        zos.write(ScaAccuracyIntegrationTest.buildNestedMavenJar(groupId, artifactId, version));
        zos.closeEntry();
        zos.close();
        return baos.toByteArray();
    }
}
