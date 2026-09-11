package com.codeaudit.code_audit_backend.audit.ai.codestore;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Comparator;
import java.util.stream.Stream;

/**
 * 文件后端(默认,离线兜底):{uploadFilePath}/code-store/{projectId}/{key[0:2]}/{key}。
 * 临时文件 + 原子 move;项目删除 = 删整目录;写入前检查磁盘余量。
 */
@Slf4j
@Component
public class FileBlobStore implements ContentBlobStore {

    private static final long MIN_FREE_DISK_BYTES = 5L * 1024 * 1024 * 1024;

    private final String uploadFilePath;

    public FileBlobStore(@Value("${uploadFilePath:${user.dir}/uploads/}") String uploadFilePath) {
        this.uploadFilePath = uploadFilePath;
    }

    @Override
    public String putText(long projectId, String text) {
        if (text == null) {
            throw new ContentBlobStore.BlobStoreException("text is null");
        }
        String key = SignatureKeys.sha256Hex(text);
        Path target = blobPath(projectId, key);
        try {
            if (Files.exists(target)) {
                return key;
            }
            Path dir = target.getParent();
            Files.createDirectories(dir);
            ensureDiskSpace(dir);
            Path tmp = Files.createTempFile(dir, "put-", ".tmp");
            Files.write(tmp, text.getBytes(StandardCharsets.UTF_8));
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            return key;
        } catch (IOException e) {
            throw new ContentBlobStore.BlobStoreException(
                    "file blob put failed: " + target + ": " + e.getMessage(), e);
        }
    }

    @Override
    public String getText(long projectId, String contentKey) {
        if (contentKey == null || contentKey.isEmpty()) {
            return null;
        }
        Path path = blobPath(projectId, contentKey);
        try {
            if (!Files.isRegularFile(path)) {
                return null;
            }
            return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        } catch (IOException e) {
            log.warn("file blob get failed projectId={} key={}: {}", projectId, contentKey, e.getMessage());
            return null;
        }
    }

    @Override
    public boolean containsText(long projectId, String contentKey) {
        if (contentKey == null || contentKey.isEmpty()) {
            return false;
        }
        return Files.isRegularFile(blobPath(projectId, contentKey));
    }

    @Override
    public void deleteProject(long projectId) {
        Path projectDir = Paths.get(uploadFilePath, "code-store", String.valueOf(projectId));
        if (!Files.isDirectory(projectDir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(projectDir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException e) {
                    log.warn("file blob delete failed {}: {}", p, e.getMessage());
                }
            });
        } catch (IOException e) {
            log.warn("file blob deleteProject failed projectId={}: {}", projectId, e.getMessage());
        }
    }

    @Override
    public java.util.List<String> listKeys(long projectId) {
        java.util.List<String> keys = new java.util.ArrayList<>();
        Path projectDir = Paths.get(uploadFilePath, "code-store", String.valueOf(projectId));
        if (!Files.isDirectory(projectDir)) {
            return keys;
        }
        try (Stream<Path> walk = Files.walk(projectDir)) {
            walk.filter(Files::isRegularFile).forEach(p -> {
                String name = p.getFileName().toString();
                if (name.length() == 64) {
                    keys.add(name);
                }
            });
        } catch (IOException e) {
            log.warn("file blob listKeys failed projectId={}: {}", projectId, e.getMessage());
        }
        return keys;
    }

    @Override
    public void deleteKey(long projectId, String contentKey) {
        if (contentKey == null || contentKey.length() != 64) {
            return;
        }
        try {
            Files.deleteIfExists(blobPath(projectId, contentKey));
        } catch (IOException e) {
            log.warn("file blob deleteKey failed projectId={} key={}: {}", projectId, contentKey, e.getMessage());
        }
    }

    @Override
    public String backend() {
        return "file";
    }

    private Path blobPath(long projectId, String key) {
        return Paths.get(uploadFilePath, "code-store", String.valueOf(projectId),
                key.substring(0, 2), key);
    }

    private void ensureDiskSpace(Path dir) throws IOException {
        if (dir.getFileSystem() == null
                || dir.toAbsolutePath().getRoot() == null) {
            return;
        }
        try {
            java.nio.file.FileStore store = Files.getFileStore(dir.toAbsolutePath().getRoot());
            if (store.getUsableSpace() < MIN_FREE_DISK_BYTES) {
                throw new ContentBlobStore.BlobStoreException(
                        "disk free space below guard: " + store.getUsableSpace());
            }
        } catch (java.nio.file.FileSystemException ignored) {
            // 部分文件系统不支持余量查询,放行
        }
    }
}
