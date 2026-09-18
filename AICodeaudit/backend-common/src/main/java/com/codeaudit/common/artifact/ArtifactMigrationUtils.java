package com.codeaudit.common.artifact;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.UUID;

import org.slf4j.Logger;

/**
 * 把位于存储根之外的遗留制品文件迁入 {@link ArtifactStore}（上传根漂移自愈，M1）。
 *
 * <p>背景：{@code uploadFilePath} 历史默认 {@code ${user.dir}/uploads/} 随进程启动目录
 * 漂移，同一文件在不同时期可能落在不同目录。读路径发现规范根缺失、且在数据库记录的
 * 原始绝对路径/legacy 候选目录找到制品时，经本工具迁入规范根，使存储随时间收敛到
 * 单一根目录。
 *
 * <p>迁移语义（best-effort，永不抛出，失败由返回值传达）：
 * <ul>
 * <li>目标已存在：视为已迁移（可能是并发迁移先完成），不动源文件；</li>
 * <li>local 后端：优先同卷原子 move（瞬时完成）；不支持时降级为
 * "同目录临时文件 copy + 校验大小 + 原子 rename"，成功后删除源文件；</li>
 * <li>s3 后端：经 {@code openOutputStream} 写穿（对象存储为持久真身，本地缓存同步
 * 生成），成功后删除源文件。</li>
 * </ul>
 */
public final class ArtifactMigrationUtils {

    private ArtifactMigrationUtils() {
    }

    /**
     * @param store  目标存储（决定写穿语义）
     * @param key    存储键（平铺文件名）
     * @param source 存储根之外的源文件（调用方已校验为常规文件）
     * @param log    调用方 logger
     * @return true = 迁移后目标处存在可用制品
     */
    public static boolean migrateInto(ArtifactStore store, String key, Path source, Logger log) {
        if (store == null || key == null || source == null || log == null) {
            return false;
        }
        try {
            if (ArtifactStore.SCHEME_S3.equals(store.scheme())) {
                return migrateViaWriteThrough(store, key, source, log);
            }
            return migrateLocally(store, key, source, log);
        } catch (Exception e) {
            log.warn("制品迁移失败(保留源文件): key={} source={}: {}", key, source, e.getMessage());
            return false;
        }
    }

    private static boolean migrateLocally(ArtifactStore store, String key, Path source, Logger log)
            throws IOException {
        Path target = store.toLocalPath(key);
        if (Files.isRegularFile(target)) {
            return true;
        }
        Path parent = target.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE);
            return true;
        } catch (AtomicMoveNotSupportedException crossDevice) {
            // 跨卷：copy 到目标同目录临时文件，校验大小后原子转正，最后清源
            Path staging = target.resolveSibling(target.getFileName() + ".migrating-"
                    + UUID.randomUUID().toString().substring(0, 8));
            try {
                Files.copy(source, staging, StandardCopyOption.REPLACE_EXISTING);
                if (Files.size(staging) != Files.size(source)) {
                    Files.deleteIfExists(staging);
                    log.warn("制品迁移大小校验不一致(保留源文件): key={} source={}", key, source);
                    return false;
                }
                try {
                    Files.move(staging, target, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    if (Files.isRegularFile(target) && Files.size(target) == Files.size(source)) {
                        Files.deleteIfExists(staging);
                    } else {
                        Files.move(staging, target, StandardCopyOption.REPLACE_EXISTING);
                    }
                }
                Files.deleteIfExists(source);
                return Files.isRegularFile(target);
            } finally {
                Files.deleteIfExists(staging);
            }
        }
    }

    private static boolean migrateViaWriteThrough(ArtifactStore store, String key, Path source, Logger log)
            throws IOException {
        if (store.exists(key)) {
            return true;
        }
        try (InputStream in = Files.newInputStream(source);
                OutputStream out = store.openOutputStream(key)) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
        }
        if (!store.exists(key)) {
            log.warn("制品写穿后仍缺失: key={} source={}", key, source);
            return false;
        }
        Files.deleteIfExists(source);
        return true;
    }
}
