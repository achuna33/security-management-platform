package com.codeaudit.code_audit_backend.audit.ai.codestore;

import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.annotation.PreDestroy;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * 内容库旁路导入触发器(docs/supplement-code-store-design.md §5.1)。
 *
 * <p>触发点:①扫描终态(ScanPipelineWorker)②知识库构建前置(RagKnowledgeBaseService)。
 * 单线程后台执行,失败仅记日志——不阻断扫描/KB 主流程;并发触发同一项目由导入器的
 * 项目锁 + RUNNING 状态短路去重(§5.1 触发去重)。
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CodeStoreImportTrigger {

    private final ArtifactContentImporter importer;
    private final ProjectConfigService projectConfigService;

    @Value("${ai.audit.code-store-import-enabled:true}")
    private boolean importEnabled;

    private final ExecutorService executor = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "code-store-import");
        thread.setDaemon(true);
        return thread;
    });

    /** 旁路触发一次(幂等)导入;开关关/归档缺失时静默跳过。 */
    public void triggerImport(Long projectId) {
        if (!importEnabled || projectId == null || projectId <= 0) {
            return;
        }
        executor.submit(() -> {
            try {
                ProjectConfig cfg = projectConfigService.getProjectConfigEntityByProjectId(projectId);
                if (cfg == null || cfg.getFileUuid() == null || cfg.getFileUuid().trim().isEmpty()) {
                    log.debug("[CodeStore] 项目无归档,跳过导入 projectId={}", projectId);
                    return;
                }
                ArtifactContentImporter.ImportResult result =
                        importer.importProject(projectId, cfg.getFileUuid().trim());
                log.info("[CodeStore] 旁路导入完成 projectId={} status={} entries={} blocks={} skipped={}",
                        projectId, result.getStatus(), result.getEntryCount(),
                        result.getBlockCount(), result.isSkipped());
            } catch (Exception e) {
                log.warn("[CodeStore] 旁路导入失败 projectId={}: {}", projectId, e.getMessage());
            }
        });
    }

    @PreDestroy
    void shutdown() {
        executor.shutdown();
        try {
            executor.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
