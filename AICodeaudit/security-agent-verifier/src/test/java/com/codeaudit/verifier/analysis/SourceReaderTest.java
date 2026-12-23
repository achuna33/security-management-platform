package com.codeaudit.verifier.analysis;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SourceReaderTest {

    @TempDir
    Path tempDir;

    @Test
    void rejectsArtifactAboveConfiguredLimit() throws Exception {
        Path artifact = tempDir.resolve("artifact.zip");
        Files.write(artifact, "0123456789".getBytes(StandardCharsets.UTF_8));

        SourceReader reader = reader(64, 5);

        assertTrue(reader.read(artifact).isEmpty());
    }

    @Test
    void capsTotalSourceBytesAcrossDirectory() throws Exception {
        Path first = tempDir.resolve("First.java");
        Path second = tempDir.resolve("Second.java");
        Files.write(first, "12345".getBytes(StandardCharsets.UTF_8));
        Files.write(second, "67890".getBytes(StandardCharsets.UTF_8));

        SourceReader reader = reader(64, 1024);
        ReflectionTestUtils.setField(reader, "maxTotalSourceBytes", 5L);

        List<SourceReader.SourceFile> sources = reader.read(tempDir);

        assertEquals(1, sources.size());
        assertTrue("First.java".equals(sources.get(0).getPath())
                || "Second.java".equals(sources.get(0).getPath()));
    }

    @Test
    void rejectsArtifactOutsideAllowedRoot() throws Exception {
        Path artifact = tempDir.resolve("Artifact.java");
        Files.write(artifact, "class Artifact {}".getBytes(StandardCharsets.UTF_8));
        Path otherRoot = Files.createTempDirectory("security-agent-allowed-root-");

        SourceReader reader = reader(64, 1024);
        ReflectionTestUtils.setField(reader, "allowedArtifactRoots", otherRoot.toString());

        assertThrows(SecurityException.class, () -> reader.read(artifact));
    }

    @Test
    void readsArchiveWithGbkEntryNames() throws Exception {
        // 中文 Windows 压缩工具写出的形态：GBK 文件名，不打 UTF-8 标志位。JDK 默认按严格 UTF-8 解码，
        // 读到第一个中文名就抛 IllegalArgumentException，整个制品的源码都读不出来
        Path artifact = tempDir.resolve("gbk-names.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact), Charset.forName("GBK"))) {
            zip(output, "src/App.java", "class App {}");
            zip(output, "src/审核服务.java", "class Service {}");
        }

        List<SourceReader.SourceFile> sources = reader(64L * 1024, 1024 * 1024).read(artifact);

        assertEquals(2, sources.size());
        assertEquals("src/App.java", sources.get(0).getPath());
        assertEquals("src/审核服务.java", sources.get(1).getPath());
        assertEquals("class Service {}", sources.get(1).getContent());
    }

    @Test
    void readsPhpAndGoSourcesButNotBinaries() throws Exception {
        // PHP / Go 候选此前读不到源码，Verify 一律 SOURCE_NOT_FOUND；二进制 / 字节码仍不进源码集
        Path artifact = tempDir.resolve("script-project.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            zip(output, "app/JwtService.php", "<?php\\nfunction decode($token) { return $token; }\\n");
            zip(output, "internal/auth/token.go", "package auth\\n\\nfunc Decode(t string) string { return t }\\n");
            zip(output, "app/Filter.class", "\\xca\\xfe\\xba\\xbe");
            zip(output, "bin/app.exe", "MZ\\x90\\x00");
        }

        List<SourceReader.SourceFile> sources = reader(64L * 1024, 1024 * 1024).read(artifact);

        assertEquals(2, sources.size());
        assertEquals("app/JwtService.php", sources.get(0).getPath());
        assertTrue(sources.get(0).getContent().contains("function decode($token)"));
        assertEquals("internal/auth/token.go", sources.get(1).getPath());
        assertTrue(sources.get(1).getContent().contains("func Decode(t string) string"));
    }

    @Test
    void findByPathResolvesPhpAndGoCandidatesFromDirectoryArtifact() throws Exception {
        Path project = Files.createDirectories(tempDir.resolve("project"));
        Path php = Files.createDirectories(project.resolve("app")).resolve("JwtService.php");
        Path go = Files.createDirectories(project.resolve("internal/auth")).resolve("token.go");
        Files.write(php, "<?php\\nfunction decode($token) { return $token; }\\n".getBytes(StandardCharsets.UTF_8));
        Files.write(go, "package auth\\n".getBytes(StandardCharsets.UTF_8));

        SourceReader lookup = reader(64L * 1024, 1024 * 1024);
        List<SourceReader.SourceFile> sources = lookup.read(project);

        assertTrue(lookup.findByPath(sources, "app/JwtService.php") != null);
        assertTrue(lookup.findByPath(sources, "internal/auth/token.go") != null);
        assertEquals("internal/auth/token.go", lookup.findByPath(sources, "token.go").getPath());
    }

    private void zip(ZipOutputStream output, String name, String content) throws Exception {
        output.putNextEntry(new ZipEntry(name));
        output.write(content.getBytes(StandardCharsets.UTF_8));
        output.closeEntry();
    }

    private SourceReader reader(long totalBytes, long artifactBytes) {
        SourceReader reader = new SourceReader();
        ReflectionTestUtils.setField(reader, "maxSourceFiles", 100);
        ReflectionTestUtils.setField(reader, "maxSourceFileBytes", 1024L);
        ReflectionTestUtils.setField(reader, "maxTotalSourceBytes", totalBytes);
        ReflectionTestUtils.setField(reader, "maxArtifactBytes", artifactBytes);
        return reader;
    }
}
