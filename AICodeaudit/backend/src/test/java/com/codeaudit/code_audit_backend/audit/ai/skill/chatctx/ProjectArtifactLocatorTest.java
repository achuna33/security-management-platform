package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 制品定位/物化：zip → 幂等解压目录（单根上提），dir 直通，缺失返回 null。
 */
class ProjectArtifactLocatorTest {

    @TempDir
    Path tempDir;

    private ProjectArtifactLocator locator;

    @BeforeEach
    void setUp() {
        locator = new ProjectArtifactLocator();
        ReflectionTestUtils.setField(locator, "uploadFilePath", tempDir.toString());
    }

    private void writeZip(String name, String... entries) throws Exception {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (ZipOutputStream zip = new ZipOutputStream(buffer)) {
            for (int i = 0; i < entries.length; i += 2) {
                zip.putNextEntry(new ZipEntry(entries[i]));
                zip.write(entries[i + 1].getBytes(StandardCharsets.UTF_8));
                zip.closeEntry();
            }
        }
        Files.write(tempDir.resolve(name), buffer.toByteArray());
    }

    @Test
    void materializeZipExtractsAndLiftsSingleRoot() throws Exception {
        writeZip("demo.zip", "pkg/pom.xml", "<project/>");
        Path dir = locator.materializeDirectory("demo.zip");
        assertTrue(dir.getFileName().toString().endsWith("-extracted"), String.valueOf(dir));
        assertTrue(Files.isRegularFile(dir.resolve("pom.xml")), "单根目录应上提一层");
        // 幂等：二次物化复用同一目录
        assertEquals(dir, locator.materializeDirectory("demo.zip"));
    }

    @Test
    void materializeMultiEntryZipKeepsLayout() throws Exception {
        writeZip("multi.zip", "README.md", "hi", "jimureport-example/pom.xml", "<project/>");
        Path dir = locator.materializeDirectory("multi.zip");
        assertTrue(Files.isRegularFile(dir.resolve("README.md")));
        assertTrue(Files.isRegularFile(dir.resolve("jimureport-example/pom.xml")));
    }

    @Test
    void materializeDirectoryArtifactPassesThrough() throws Exception {
        Files.createDirectories(tempDir.resolve("plain-dir"));
        assertEquals(tempDir.resolve("plain-dir"), locator.materializeDirectory("plain-dir"));
    }

    @Test
    void materializeMissingReturnsNull() {
        assertNull(locator.materializeDirectory("no-such-artifact"));
        assertNull(locator.materializeDirectory(null));
    }
}
