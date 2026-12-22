package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.dto.SystemVersionDTO;
import com.codeaudit.code_audit_backend.service.SystemVersionService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.CodeSource;
import java.time.LocalDateTime;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.jar.Manifest;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SystemVersionServiceImplTest {

    @TempDir
    Path tempDir;

    /** 模拟 Spring Boot 可执行 jar 里本类的来源地址 */
    private static URL fatJarCodeSource(Path jar) throws Exception {
        return new URL("jar:" + jar.toUri() + "!/BOOT-INF/classes!/");
    }

    private Path buildJar(Manifest manifest, String pomProperties) throws IOException {
        Path jar = tempDir.resolve("app.jar");
        try (OutputStream raw = Files.newOutputStream(jar);
             JarOutputStream out = manifest == null
                     ? new JarOutputStream(raw)
                     : new JarOutputStream(raw, manifest)) {
            out.putNextEntry(new JarEntry("BOOT-INF/classes/"));
            out.closeEntry();
            if (pomProperties != null) {
                out.putNextEntry(new JarEntry(SystemVersionServiceImpl.POM_PROPERTIES_PATH));
                out.write(pomProperties.getBytes(StandardCharsets.UTF_8));
                out.closeEntry();
            }
        }
        return jar;
    }

    private static Manifest manifest(String title, String version) throws IOException {
        // 与 backend/target 的可执行 jar 的 MANIFEST 同一组字段
        Manifest manifest = new Manifest();
        manifest.read(new ByteArrayInputStream((
                "Manifest-Version: 1.0\r\n"
                + "Implementation-Title: " + title + "\r\n"
                + "Implementation-Version: " + version + "\r\n"
                + "Build-Jdk-Spec: 1.8\r\n"
                + "Spring-Boot-Version: 2.7.18\r\n\r\n").getBytes(StandardCharsets.UTF_8)));
        return manifest;
    }

    @Test
    void deployedFatJarReadsArtifactAndVersionFromRootManifestAndBuildTimeFromJarFile() throws Exception {
        Path jar = buildJar(manifest("code-audit-backend", "2026.11-SNAPSHOT"), null);
        long builtAt = System.currentTimeMillis() - 3600_000L;
        assertTrue(jar.toFile().setLastModified(builtAt), "应能改 jar 的修改时间");

        SystemVersionDTO dto = SystemVersionServiceImpl.readRunningJar(fatJarCodeSource(jar));

        assertEquals("code-audit-backend", dto.getArtifact());
        assertEquals("2026.11-SNAPSHOT", dto.getVersion());
        // 构建时间取 jar 文件的修改时间（分钟精度比较，避免跨分钟抖动）
        assertEquals(LocalDateTime.now().minusHours(1).withSecond(0).withNano(0).toString().substring(0, 16),
                dto.getBuildTime().substring(0, 16));
    }

    @Test
    void fatJarWithoutManifestVersionFallsBackToRootPomProperties() throws Exception {
        Manifest noVersion = new Manifest();
        noVersion.getMainAttributes().put(Attributes.Name.MANIFEST_VERSION, "1.0");
        Path jar = buildJar(noVersion,
                "groupId=com.codeaudit\r\nartifactId=code-audit-backend\r\nversion=2026.11-POM\r\n");

        SystemVersionDTO dto = SystemVersionServiceImpl.readRunningJar(fatJarCodeSource(jar));

        assertEquals("code-audit-backend", dto.getArtifact());
        assertEquals("2026.11-POM", dto.getVersion());
        assertNotNull(dto.getBuildTime());
    }

    @Test
    void plainFileUrlAndFatJarUrlResolveToTheSameJar() throws Exception {
        Path jar = buildJar(manifest("code-audit-backend", "2026.11-PLAIN"), null);

        SystemVersionDTO fromPlain = SystemVersionServiceImpl.readRunningJar(jar.toUri().toURL());
        SystemVersionDTO fromFat = SystemVersionServiceImpl.readRunningJar(fatJarCodeSource(jar));

        assertEquals("2026.11-PLAIN", fromPlain.getVersion());
        assertEquals("2026.11-PLAIN", fromFat.getVersion());
    }

    @Test
    void fatJarWithoutAnyVersionInfoYieldsNullFieldsInsteadOfFailing() throws Exception {
        Path jar = buildJar(null, null);

        SystemVersionDTO dto = SystemVersionServiceImpl.readRunningJar(fatJarCodeSource(jar));

        assertNull(dto.getArtifact());
        assertNull(dto.getVersion());
        assertNotNull(dto.getBuildTime());
    }

    @Test
    void directoryCodeSourceFallsBackToClassPathPomProperties() throws Exception {
        Path pom = tempDir.resolve(SystemVersionServiceImpl.POM_PROPERTIES_PATH);
        Files.createDirectories(pom.getParent());
        Files.write(pom, "groupId=com.codeaudit\nartifactId=code-audit-backend\nversion=2026.11-TEST\n"
                .getBytes(StandardCharsets.UTF_8));
        long builtAt = System.currentTimeMillis() - 3600_000L;
        assertTrue(pom.toFile().setLastModified(builtAt));
        Path classes = tempDir.resolve("classes");
        Files.createDirectories(classes);

        try (URLClassLoader loader = new URLClassLoader(new URL[]{tempDir.toUri().toURL()}, null)) {
            SystemVersionDTO dto = SystemVersionServiceImpl.readClassPathPom(loader);
            assertEquals("code-audit-backend", dto.getArtifact());
            assertEquals("2026.11-TEST", dto.getVersion());
            assertNotNull(dto.getBuildTime(), "pom.properties 存在时应给出构建时间");

            // IDE / 测试形态：类来自目录而不是 jar，走同一个退路
            Thread current = Thread.currentThread();
            ClassLoader previous = current.getContextClassLoader();
            current.setContextClassLoader(loader);
            try {
                SystemVersionDTO resolved = SystemVersionServiceImpl.resolve(new CodeSource(classes.toUri().toURL(), (java.security.cert.Certificate[]) null));
                assertEquals("2026.11-TEST", resolved.getVersion());
            } finally {
                current.setContextClassLoader(previous);
            }
        }
    }

    @Test
    void returnsNullsWhenNothingIsAvailable() throws Exception {
        // 非文件协议：不尝试读取
        assertNull(SystemVersionServiceImpl.readRunningJar(new URL("http://example.invalid/app.jar")));
        assertNull(SystemVersionServiceImpl.readRunningJar(null));
        // 目录 classpath 且没有 pom.properties
        try (URLClassLoader loader = new URLClassLoader(new URL[]{tempDir.toUri().toURL()}, null)) {
            SystemVersionDTO dto = SystemVersionServiceImpl.readClassPathPom(loader);
            assertNull(dto.getArtifact());
            assertNull(dto.getVersion());
            assertNull(dto.getBuildTime());
        }
    }

    @Test
    void resolveReturnsSameResolvedValueEveryTime() {
        SystemVersionService service = new SystemVersionServiceImpl();
        assertNotNull(service.resolve());
        assertSame(service.resolve(), service.resolve());
    }
}
