package com.codeaudit.code_audit_backend.config;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import com.codeaudit.code_audit_backend.service.UploadPathHealingService;
import com.codeaudit.common.artifact.ArtifactStore;

/**
 * 上传根漂移自愈的启动迁移（M1）：ApplicationReady 后异步把散落在历史目录的
 * 制品迁入规范根，避免只在被再次访问时才恢复。
 *
 * <p>迁移以 file_info 落库行为准（row-driven）：只动有台账记录的制品，不扫描
 * 猜测目录，不触碰 git 源缓存等非台账目录。逐行调用
 * {@link UploadPathHealingService#resolve(String)}（内含 DB/legacy 回源与并发去重），
 * 迁移成功后把 file_path 回写为规范路径，保持台账与磁盘一致。
 *
 * <p>灰度形态（scan-orch-app 最小装配）下本 bean 不在扫描范围，自动跳过；
 * 单体与执行接管后的 scan-orch 全装配形态生效。失败仅记日志，绝不阻断启动。
 */
@Component
public class UploadRootStartupMigrator {

    private static final Logger log = LoggerFactory.getLogger(UploadRootStartupMigrator.class);

    private final UploadPathHealingService healingService;
    private final FileInfoService fileInfoService;
    private final ArtifactStore artifactStore;

    @Autowired
    public UploadRootStartupMigrator(UploadPathHealingService healingService,
            FileInfoService fileInfoService, ArtifactStore artifactStore) {
        this.healingService = healingService;
        this.fileInfoService = fileInfoService;
        this.artifactStore = artifactStore;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onReady() {
        Thread worker = new Thread(this::migrateAll, "upload-root-migrator");
        worker.setDaemon(true);
        worker.start();
    }

    private void migrateAll() {
        try {
            Path root = healingService.canonicalRoot();
            log.info("上传制品存储根(生效): {} backend={} legacy候选={}",
                    root, artifactStore.scheme(), healingService.legacyRoots());
            List<FileInfo> rows = fileInfoService.getAllFileInfos();
            int ok = 0;
            int migrated = 0;
            int missing = 0;
            long migratedBytes = 0L;
            for (FileInfo row : rows) {
                String recorded = row.getFilePath();
                if (recorded == null || recorded.trim().isEmpty()) {
                    continue;
                }
                Path fileNamePath = Paths.get(recorded.trim()).getFileName();
                if (fileNamePath == null) {
                    continue;
                }
                String filename = fileNamePath.toString();
                try {
                    Path canonical = healingService.resolve(filename);
                    if (!Files.isRegularFile(canonical)) {
                        missing++;
                        log.warn("制品在规范根与所有回源候选均缺失: filename={} recorded={}",
                                filename, recorded);
                        continue;
                    }
                    if (canonical.toString().equals(Paths.get(recorded.trim()).normalize().toString())) {
                        ok++;
                        continue;
                    }
                    long bytes = Files.size(canonical);
                    if (!canonical.toString().equals(recorded.trim())) {
                        row.setFilePath(canonical.toString());
                        fileInfoService.saveFileInfo(row);
                    }
                    migrated++;
                    migratedBytes += bytes;
                } catch (IOException | RuntimeException e) {
                    missing++;
                    log.warn("制品迁移失败: filename={} recorded={}: {}",
                            filename, recorded, e.getMessage());
                }
            }
            if (migrated > 0) {
                log.warn("上传制品启动迁移完成: 台账{}行, 已在规范根={}, 本次迁入={} ({}字节), 仍缺失={}",
                        rows.size(), ok, migrated, migratedBytes, missing);
            } else {
                log.info("上传制品台账{}行均已就位(规范根缺失{})", rows.size(), missing);
            }
        } catch (Exception e) {
            log.error("上传根启动迁移异常(不阻断启动): {}", e.getMessage(), e);
        }
    }
}
