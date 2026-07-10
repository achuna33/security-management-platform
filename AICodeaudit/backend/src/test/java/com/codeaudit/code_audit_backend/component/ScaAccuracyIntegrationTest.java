package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.vulnintel.ComponentVersionAdvisor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScaAccuracyIntegrationTest {

    private static final List<String> LOG4J_44228_AFFECTED = Arrays.asList(
            "[2.0, 2.15.0)",
            "< 2.15.0"
    );

    private ScaRuntimeConfig scaRuntimeConfig;
    private JarManifestDependencyParser jarParser;

    @BeforeEach
    void setUp() {
        scaRuntimeConfig = DependencyExtractorTestSupport.defaultConfig();
        jarParser = new JarManifestDependencyParser(scaRuntimeConfig);
    }

    @TempDir
    Path tempDir;

    @Test
    void fatJar_log4j214_extractsRuntimeVersion() throws Exception {
        Path jar = writeFatJar("org.apache.logging.log4j", "log4j-core", "2.14.1");
        List<ResolvedDependency> deps = jarParser.parseFromArchive(Files.newInputStream(jar), jar.getFileName().toString());
        assertEquals(1, deps.size());
        ResolvedDependency dep = deps.get(0);
        assertEquals("org.apache.logging.log4j:log4j-core", dep.getPackageName());
        assertEquals("2.14.1", dep.getVersion());
        assertTrue(dep.isVersionResolved());
        assertEquals("runtime-lib", dep.getResolutionSource());
    }

    @Test
    void fatJar_log4j214_matchesCve44228AffectedRange() throws Exception {
        assertTrue(ComponentVersionAdvisor.isVersionAffected("2.14.1", LOG4J_44228_AFFECTED));
        assertEquals(Boolean.FALSE, ComponentVersionAdvisor.assessCurrentVersionSafety(
                "2.14.1", null, Arrays.asList(LOG4J_44228_AFFECTED)));
    }

    @Test
    void fatJar_log4j217_doesNotMatchCve44228AffectedRange() throws Exception {
        Path jar = writeFatJar("org.apache.logging.log4j", "log4j-core", "2.17.1");
        List<ResolvedDependency> deps = jarParser.parseFromArchive(Files.newInputStream(jar), jar.getFileName().toString());
        assertEquals("2.17.1", deps.get(0).getVersion());
        assertFalse(ComponentVersionAdvisor.isVersionAffected("2.17.1", LOG4J_44228_AFFECTED));
        assertEquals(Boolean.TRUE, ComponentVersionAdvisor.assessCurrentVersionSafety(
                "2.17.1", null, Arrays.asList(LOG4J_44228_AFFECTED)));
    }

    @Test
    void dependencyExtractor_readsFatJarFromDirectory() throws Exception {
        writeFatJar("org.apache.logging.log4j", "log4j-core", "2.14.1");
        DependencyExtractor extractor = DependencyExtractorTestSupport.createExtractor(scaRuntimeConfig);

        DependencyExtractionResult result = extractor.extract(tempDir);
        assertEquals(1, result.getDependencies().size());
        assertEquals("2.14.1", result.getDependencies().get(0).getVersion());
    }

    private Path writeFatJar(String groupId, String artifactId, String version) throws IOException {
        byte[] fatJar = buildSpringBootFatJar(groupId, artifactId, version);
        Path jarPath = tempDir.resolve(artifactId + "-" + version + ".jar");
        Files.write(jarPath, fatJar);
        return jarPath;
    }

    static byte[] buildSpringBootFatJar(String groupId, String artifactId, String version) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ZipOutputStream zos = new ZipOutputStream(baos);
        String nestedJarPath = "BOOT-INF/lib/" + artifactId + "-" + version + ".jar";
        zos.putNextEntry(new ZipEntry(nestedJarPath));
        zos.write(buildNestedMavenJar(groupId, artifactId, version));
        zos.closeEntry();
        zos.close();
        return baos.toByteArray();
    }

    static byte[] buildNestedMavenJar(String groupId, String artifactId, String version) throws IOException {
        Properties props = new Properties();
        props.setProperty("groupId", groupId);
        props.setProperty("artifactId", artifactId);
        props.setProperty("version", version);
        String pomPropsPath = "META-INF/maven/" + groupId + "/" + artifactId + "/pom.properties";

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ZipOutputStream zos = new ZipOutputStream(baos);
        zos.putNextEntry(new ZipEntry(pomPropsPath));
        ByteArrayOutputStream propsOut = new ByteArrayOutputStream();
        props.store(propsOut, null);
        zos.write(propsOut.toByteArray());
        zos.closeEntry();
        zos.close();
        return baos.toByteArray();
    }
}
