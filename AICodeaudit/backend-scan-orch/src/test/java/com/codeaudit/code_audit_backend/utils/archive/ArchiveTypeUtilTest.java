package com.codeaudit.code_audit_backend.utils.archive;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ArchiveTypeUtilTest {

    @Test
    void detectsCompoundTarSuffixesAsTarFamily() {
        assertEquals(ArchiveFormat.TAR_GZ, ArchiveTypeUtil.detectByFilename("proj.tar.gz"));
        assertEquals(ArchiveFormat.TAR_GZ, ArchiveTypeUtil.detectByFilename("proj.TGZ"));
        assertEquals(ArchiveFormat.TAR_BZ2, ArchiveTypeUtil.detectByFilename("proj.tar.bz2"));
        assertEquals(ArchiveFormat.TAR_BZ2, ArchiveTypeUtil.detectByFilename("proj.tbz2"));
        assertEquals(ArchiveFormat.TAR_XZ, ArchiveTypeUtil.detectByFilename("proj.tar.xz"));
        assertEquals(ArchiveFormat.TAR, ArchiveTypeUtil.detectByFilename("proj.tar"));
        assertEquals(ArchiveFormat.SEVEN_Z, ArchiveTypeUtil.detectByFilename("proj.7z"));
        // 原有格式不回归
        assertEquals(ArchiveFormat.JAR, ArchiveTypeUtil.detectByFilename("app.jar"));
        assertEquals(ArchiveFormat.ZIP, ArchiveTypeUtil.detectByFilename("src.zip"));
        assertEquals(ArchiveFormat.AAR, ArchiveTypeUtil.detectByFilename("lib.aar"));
        assertEquals(ArchiveFormat.UNKNOWN, ArchiveTypeUtil.detectByFilename("note.txt"));
        assertEquals(ArchiveFormat.UNKNOWN, ArchiveTypeUtil.detectByFilename(null));
    }

    @Test
    void extractArchiveSuffixPrefersCompoundSuffix() {
        assertEquals(".tar.gz", ArchiveTypeUtil.extractArchiveSuffix("foo.tar.gz"));
        assertEquals(".tar.bz2", ArchiveTypeUtil.extractArchiveSuffix("foo.tar.bz2"));
        assertEquals(".tgz", ArchiveTypeUtil.extractArchiveSuffix("foo.tgz"));
        assertEquals(".7z", ArchiveTypeUtil.extractArchiveSuffix("foo.7z"));
        assertEquals(".zip", ArchiveTypeUtil.extractArchiveSuffix("foo.ZIP"));
        assertNull(ArchiveTypeUtil.extractArchiveSuffix("foo.txt"));
        assertNull(ArchiveTypeUtil.extractArchiveSuffix("noext"));
    }

    @Test
    void resolvableArchiveCoversAllConvertFormats() {
        assertTrue(ArchiveTypeUtil.isResolvableArchive(ArchiveFormat.RAR));
        assertTrue(ArchiveTypeUtil.isResolvableArchive(ArchiveFormat.TAR));
        assertTrue(ArchiveTypeUtil.isResolvableArchive(ArchiveFormat.TAR_GZ));
        assertTrue(ArchiveTypeUtil.isResolvableArchive(ArchiveFormat.TAR_XZ));
        assertTrue(ArchiveTypeUtil.isResolvableArchive(ArchiveFormat.SEVEN_Z));
        assertTrue(ArchiveTypeUtil.isResolvableArchive(ArchiveFormat.ZIP));
        assertFalse(ArchiveTypeUtil.isResolvableArchive(ArchiveFormat.UNKNOWN));
    }

    @Test
    void magicConflictsFlagsDisguisedExtensions(@TempDir Path tmp) throws IOException {
        // zip 内容伪装成 .tar.gz：gzip 魔数与 zip 签名冲突
        Path fakeTarGz = tmp.resolve("fake.tar.gz");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(fakeTarGz))) {
            zos.putNextEntry(new ZipEntry("a.txt"));
            zos.write("hello".getBytes(StandardCharsets.UTF_8));
        }
        assertEquals(ArchiveFormat.ZIP, ArchiveTypeUtil.detectByMagic(fakeTarGz));
        assertTrue(ArchiveTypeUtil.magicConflictsWithExtension(
                ArchiveTypeUtil.detectByMagic(fakeTarGz),
                ArchiveTypeUtil.detectByFilename("fake.tar.gz")));

        // zip 内容 + .zip 扩展名：同族不冲突
        Path realZip = tmp.resolve("real.zip");
        Files.copy(fakeTarGz, realZip);
        assertFalse(ArchiveTypeUtil.magicConflictsWithExtension(
                ArchiveTypeUtil.detectByMagic(realZip),
                ArchiveTypeUtil.detectByFilename("real.zip")));

        // 签名嗅探不出（如小文件/老式 tar）：不判冲突
        Path plain = tmp.resolve("plain.tar");
        Files.write(plain, new byte[]{'a', 'b', 'c'});
        assertEquals(ArchiveFormat.UNKNOWN, ArchiveTypeUtil.detectByMagic(plain));
        assertFalse(ArchiveTypeUtil.magicConflictsWithExtension(
                ArchiveTypeUtil.detectByMagic(plain), ArchiveFormat.TAR));
    }
}
