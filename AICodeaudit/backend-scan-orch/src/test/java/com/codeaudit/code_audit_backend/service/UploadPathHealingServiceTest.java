package com.codeaudit.code_audit_backend.service;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.common.artifact.LocalArtifactStore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 上传根漂移自愈：规范根缺失时按 DB 落库路径/legacy 候选回源并迁入本地存储根。
 */
class UploadPathHealingServiceTest {

    @TempDir
    Path canonicalDir;

    @TempDir
    Path legacyDir;

    @Test
    void canonicalHitReturnsDirectlyWithoutLookup() throws IOException {
        String filename = "11111111-1111-1111-1111-111111111111.zip";
        Files.write(canonicalDir.resolve(filename), new byte[] {1, 2, 3});
        UploadPathHealingService service = service(recordingPath -> {
            throw new AssertionError("规范根命中时不应查询台账");
        }, "");

        Path resolved = service.resolve(filename);

        assertEquals(canonicalDir.resolve(filename), resolved);
    }

    @Test
    void canonicalMissHealsFromRecordedDbPathAndMovesSource() throws IOException {
        String filename = "22222222-2222-2222-2222-222222222222.zip";
        Path legacyFile = legacyDir.resolve(filename);
        Files.write(legacyFile, new byte[] {4, 5, 6, 7});
        UploadPathHealingService service = service(
                uuid -> legacyDir.resolve(uuid + ".zip").toString(),
                "");

        Path resolved = service.resolve(filename);

        assertTrue(Files.isRegularFile(resolved), "迁移后规范根应存在");
        assertEquals(canonicalDir.resolve(filename), resolved);
        assertFalse(Files.exists(legacyFile), "move 语义应移走源文件");
        assertEquals(4, Files.size(resolved));
    }

    @Test
    void canonicalMissHealsFromConfiguredLegacyCandidate() throws IOException {
        String filename = "33333333-3333-3333-3333-333333333333.zip";
        Files.write(legacyDir.resolve(filename), new byte[] {8});
        UploadPathHealingService service = service(uuid -> null, legacyDir.toString());

        Path resolved = service.resolve(filename);

        assertTrue(Files.isRegularFile(resolved));
        assertEquals(canonicalDir.resolve(filename), resolved);
    }

    @Test
    void recordedPathWithDifferentBasenameIsIgnored() throws IOException {
        String filename = "44444444-4444-4444-4444-444444444444.zip";
        Path decoy = legacyDir.resolve("not-the-requested-file.zip");
        Files.write(decoy, new byte[] {9});
        UploadPathHealingService service = service(
                uuid -> decoy.toString(), "");

        Path resolved = service.resolve(filename);

        assertFalse(Files.exists(resolved), "文件名不一致的落库路径不得作为回源候选");
        assertTrue(Files.exists(decoy), "诱饵文件不应被动过");
    }

    @Test
    void totalMissKeepsLegacyMissSemantics() throws IOException {
        UploadPathHealingService service = service(uuid -> null, legacyDir.toString());

        Path resolved = service.resolve("55555555-5555-5555-5555-555555555555.zip");

        assertFalse(Files.exists(resolved), "全部候选缺失时返回不存在的规范路径");
        assertEquals(canonicalDir.resolve("55555555-5555-5555-5555-555555555555.zip"), resolved);
    }

    @Test
    void traversalFilenameStillRejected() {
        UploadPathHealingService service = service(uuid -> null, "");

        assertThrows(IllegalArgumentException.class, () -> service.resolve("../etc/passwd"));
        assertThrows(IllegalArgumentException.class, () -> service.resolve("../../etc/passwd.zip"));
    }

    private UploadPathHealingService service(
            java.util.function.Function<String, String> recordedPathLookup,
            String legacyCandidates) {
        LocalArtifactStore store = new LocalArtifactStore(canonicalDir);
        FileInfoService fileInfoService = new FileInfoService() {
            @Override
            public FileInfo saveFileInfo(FileInfo fileInfo) {
                return fileInfo;
            }

            @Override
            public Optional<FileInfo> getFileInfoByUuid(String fileUuid) {
                String recorded = recordedPathLookup.apply(fileUuid);
                if (recorded == null) {
                    return Optional.empty();
                }
                FileInfo info = new FileInfo();
                info.setFileUuid(fileUuid);
                info.setFilePath(recorded);
                return Optional.of(info);
            }

            @Override
            public Optional<FileInfo> getFileInfoByProjectId(Long projectId) {
                return Optional.empty();
            }

            @Override
            public List<FileInfo> getFileInfosByProjectId(Long projectId) {
                return Collections.emptyList();
            }

            @Override
            public List<FileInfo> getAllFileInfos() {
                return Collections.emptyList();
            }

            @Override
            public void deleteFileInfoByUuid(String fileUuid) {
            }

            @Override
            public void deleteFileInfoByProjectId(Long projectId) {
            }
        };
        return new UploadPathHealingService(store, canonicalDir.toString(), legacyCandidates,
                fileInfoService);
    }
}
