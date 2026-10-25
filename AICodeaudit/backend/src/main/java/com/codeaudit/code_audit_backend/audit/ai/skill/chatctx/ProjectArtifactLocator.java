package com.codeaudit.code_audit_backend.audit.ai.skill.chatctx;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * 项目源码制品定位器：fileUuid → 本地 zip/目录路径。
 * 兼容历史无扩展名 fileUuid（前缀扫描，与 ProjectArchiveSession.resolveArtifactPath 同口径）；
 * S3/MinIO 部署下 uploads 目录即物化缓存（读路径零变化），未物化的制品返回 null（调用方失败开放）。
 */
@Component
@Slf4j
public class ProjectArtifactLocator {

    @Value("${uploadFilePath}")
    private String uploadFilePath;

    /** 定位结果：path + 形态（zip=归档文件 / dir=目录）。 */
    public static class LocatedArtifact {

        private final Path path;
        private final String kind;

        LocatedArtifact(Path path, String kind) {
            this.path = path;
            this.kind = kind;
        }

        public Path getPath() { return path; }
        /** zip | dir */
        public String getKind() { return kind; }
        public String getFileName() { return path != null ? path.getFileName().toString() : null; }
    }

    /** 按项目 fileUuid 定位本地制品；不存在返回 null。 */
    public LocatedArtifact locate(String fileUuid) {
        if (fileUuid == null || fileUuid.trim().isEmpty()) {
            return null;
        }
        try {
            Path exact = Paths.get(uploadFilePath, fileUuid.trim());
            if (Files.isDirectory(exact)) {
                return new LocatedArtifact(exact, "dir");
            }
            if (Files.isRegularFile(exact)) {
                return new LocatedArtifact(exact, "zip");
            }
            Path resolved = scanByPrefix(fileUuid.trim());
            if (resolved != null) {
                return new LocatedArtifact(resolved, Files.isDirectory(resolved) ? "dir" : "zip");
            }
        } catch (Exception e) {
            log.warn("项目制品定位失败 fileUuid={}: {}", fileUuid, e.getMessage());
        }
        return null;
    }

    /**
     * 物化为目录形态：dir 直接返回；zip 解压到 {@code <制品名>-extracted/} 幂等缓存
     * （已存在即复用，并发解压后到者复用先到者结果）。供技能脚本等"只认目录"的消费方
     * 使用；定位/解压失败返回 null（失败开放，由调用方决定回退）。
     */
    public Path materializeDirectory(String fileUuid) {
        LocatedArtifact artifact = locate(fileUuid);
        if (artifact == null) {
            return null;
        }
        if ("dir".equals(artifact.getKind())) {
            return artifact.getPath();
        }
        Path zipPath = artifact.getPath();
        String zipName = zipPath.getFileName().toString();
        String baseName = zipName.contains(".") ? zipName.substring(0, zipName.lastIndexOf('.')) : zipName;
        Path target = zipPath.getParent().resolve(baseName + "-extracted");
        if (Files.isDirectory(target)) {
            return target;
        }
        Path staging = null;
        try {
            staging = zipPath.getParent().resolve(baseName + "-extracting-" + System.nanoTime());
            com.codeaudit.code_audit_backend.utils.SafeZipExtractor.extract(zipPath, staging);
            // 唯一压缩包根目录（zip 常见布局）上提一层，脚本扫描免多包一层
            Path lifted = singleChildLift(staging);
            try {
                Files.move(lifted, target);
            } catch (Exception raced) {
                // 并发解压先到者已落位：复用其结果
                if (!Files.isDirectory(target)) {
                    throw raced;
                }
            }
            return target;
        } catch (Exception e) {
            log.warn("项目制品解压物化失败 fileUuid={} zip={}: {}", fileUuid, zipPath, e.getMessage());
            return null;
        } finally {
            if (staging != null) {
                com.codeaudit.code_audit_backend.utils.SafeZipExtractor.deleteRecursively(staging);
            }
        }
    }

    /** staging 下仅一个子目录且无散文件时上提该子目录，否则原样返回。 */
    private static Path singleChildLift(Path staging) {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(staging)) {
            Path only = null;
            for (Path p : stream) {
                if (only != null) {
                    return staging;
                }
                only = p;
            }
            return only != null && Files.isDirectory(only) ? only : staging;
        } catch (Exception e) {
            return staging;
        }
    }

    private Path scanByPrefix(String fileUuid) {
        Path root = Paths.get(uploadFilePath);
        if (!Files.isDirectory(root)) {
            return null;
        }
        final String prefix = fileUuid.endsWith(".") ? fileUuid : fileUuid + ".";
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(root)) {
            for (Path candidate : stream) {
                if (candidate.getFileName().toString().startsWith(prefix)) {
                    return candidate;
                }
            }
        } catch (Exception ignored) {
            // 统一按未找到处理
        }
        return null;
    }
}
