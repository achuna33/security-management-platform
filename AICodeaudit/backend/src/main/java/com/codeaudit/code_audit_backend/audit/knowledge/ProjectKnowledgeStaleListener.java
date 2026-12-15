package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import javax.annotation.PreDestroy;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 项目知识指纹失效（PR-4）：扫描成功后判断制品是否变化，变化时逐行重定位证据。
 *
 * <ol>
 *   <li>快速通道：比较本次任务与该项目上一次成功扫描任务的 {@code audit_tasks.artifact_sha256}，相同即返回。
 *       AI 审计发起前的前置扫描也会发这个事件，快速通道保证它不产生实际开销。</li>
 *   <li>SHA-256 不同时，对每条带证据的 ACTIVE 行用 {@link KnowledgeEvidenceResolver} 重新定位
 *       （同一会话、带缓存），指纹不符或定位不到即置 STALE；DETERMINISTIC 汇总行随制品变化置 STALE。</li>
 * </ol>
 *
 * <p>失效检查是加速器的维护动作：任何失败只记日志，不影响扫描与审计主流程。</p>
 */
@Component
@Slf4j
public class ProjectKnowledgeStaleListener {

    static final String SCENE_KNOWLEDGE_STALE = "knowledge_stale";

    private final ProjectKnowledgeService projectKnowledgeService;
    private final ProjectKnowledgeRepository projectKnowledgeRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final AiAuditLogService aiAuditLogService;

    @Value("${uploadFilePath:}")
    private String uploadFilePath;

    private final ExecutorService executor = Executors.newSingleThreadExecutor(new NamedThreadFactory());
    private volatile boolean shuttingDown;

    @Autowired
    public ProjectKnowledgeStaleListener(
            @Autowired(required = false) ProjectKnowledgeService projectKnowledgeService,
            @Autowired(required = false) ProjectKnowledgeRepository projectKnowledgeRepository,
            @Autowired(required = false) AuditTaskRepository auditTaskRepository,
            @Autowired(required = false) AiAuditLogService aiAuditLogService) {
        this.projectKnowledgeService = projectKnowledgeService;
        this.projectKnowledgeRepository = projectKnowledgeRepository;
        this.auditTaskRepository = auditTaskRepository;
        this.aiAuditLogService = aiAuditLogService;
    }

    @PreDestroy
    public void shutdown() {
        shuttingDown = true;
        executor.shutdownNow();
    }

    @EventListener
    public void onScanTaskSucceeded(ScanTaskSucceededEvent event) {
        if (event == null || event.getProjectId() == null || event.getTaskId() == null || shuttingDown
                || projectKnowledgeService == null || projectKnowledgeRepository == null
                || auditTaskRepository == null) {
            return;
        }
        final Long projectId = event.getProjectId();
        final Long taskId = event.getTaskId();
        try {
            executor.execute(() -> checkStale(projectId, taskId));
        } catch (RejectedExecutionException e) {
            // 检查线程繁忙：知识失效滞后到下次扫描，不影响主流程
            log.debug("[ProjectKnowledge] 失效检查排队失败 projectId={}", projectId);
        }
    }

    /** 同步执行一次检查（供事件监听与单测）。 */
    public void checkStale(Long projectId, Long taskId) {
        try {
            AuditTask current = auditTaskRepository.findById(taskId).orElse(null);
            if (current == null || !StringUtils.hasText(current.getArtifactSha256())) {
                return;
            }
            // 首次扫描没有「上一次」，不失效
            AuditTask previous = auditTaskRepository.findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                    projectId, AuditTask.TaskStatus.success, taskId).orElse(null);
            if (previous == null) {
                return;
            }
            if (current.getArtifactSha256().equals(previous.getArtifactSha256())) {
                return;
            }
            long active = projectKnowledgeRepository.countByProjectIdAndStatus(projectId,
                    com.codeaudit.code_audit_backend.model.ProjectKnowledge.Status.ACTIVE);
            if (active <= 0) {
                return;
            }
            if (!StringUtils.hasText(current.getFileUuid())) {
                log.warn("[ProjectKnowledge] 制品已变化但任务没有 fileUuid，知识失效检查跳过 projectId={}", projectId);
                return;
            }
            // 打不开制品时保持原状：宁可留一条可能过期的知识，也不在无法核对时整批失效
            try (KnowledgeEvidenceResolver resolver =
                         KnowledgeEvidenceResolver.open(uploadFilePath, current.getFileUuid())) {
                if (!resolver.isAvailable()) {
                    log.warn("[ProjectKnowledge] 制品已变化但无法打开，知识失效检查跳过 projectId={} fileUuid={}",
                            projectId, current.getFileUuid());
                    return;
                }
                int[] checked = new int[2];
                int staleCount = projectKnowledgeService.markStaleByEvidence(
                        projectId, resolver::resolveEvidenceRefsJson, checked);
                log.info("[ProjectKnowledge] 制品变化后的失效检查 projectId={} checked={} stale={}",
                        projectId, checked[0], staleCount);
                Map<String, Object> details = new LinkedHashMap<String, Object>();
                details.put("trigger", "ARTIFACT_CHANGED");
                details.put("taskId", taskId);
                details.put("previousTaskId", previous.getId());
                details.put("checked", checked[0]);
                details.put("staleCount", staleCount);
                details.put("anchorBound", checked[1]);
                record(AiAuditLogRecord.of(AiAuditLogEventType.KNOWLEDGE_STALE_MARKED,
                                AiAuditLogEventType.STATUS_SUCCESS)
                        .projectId(projectId)
                        .scene(SCENE_KNOWLEDGE_STALE), details);
            }
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 失效检查失败（忽略）projectId={} taskId={}: {}",
                    projectId, taskId, e.toString());
        }
    }

    /** 测试缝：单测指定制品目录（生产经 @Value 注入）。 */
    void setUploadFilePath(String value) {
        this.uploadFilePath = value;
    }

    private void record(AiAuditLogRecord record, Map<String, Object> details) {
        if (aiAuditLogService == null) {
            return;
        }
        try {
            for (Map.Entry<String, Object> entry : details.entrySet()) {
                record = record.detail(entry.getKey(), entry.getValue());
            }
            aiAuditLogService.record(record);
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 失效检查事件留痕失败 projectId={}：{}", record.getProjectId(), e.getMessage());
        }
    }

    private static final class NamedThreadFactory implements ThreadFactory {
        private final AtomicInteger counter = new AtomicInteger();

        @Override
        public Thread newThread(Runnable runnable) {
            Thread thread = new Thread(runnable, "knowledge-stale-" + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        }
    }
}
