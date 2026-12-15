package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 守门规则收紧后的存量回扫（PR-3）：启动后对 {@code project_knowledge} 里 ACTIVE 的行跑一遍当前的内容守门，
 * 命中的置 STALE 并记事件，不自动删除。
 *
 * <p>幂等：只看 ACTIVE 行，已是 STALE 的不再动；每次启动都跑，行数量级小。
 * 失败只记日志，不影响应用启动。</p>
 */
@Component
@Slf4j
public class KnowledgeGuardRescanService {

    private final ProjectKnowledgeService projectKnowledgeService;
    private final ProjectKnowledgeRepository projectKnowledgeRepository;
    private final AiAuditLogService aiAuditLogService;

    private final ExecutorService executor = Executors.newSingleThreadExecutor(new NamedThreadFactory());

    @Autowired
    public KnowledgeGuardRescanService(
            @Autowired(required = false) ProjectKnowledgeService projectKnowledgeService,
            @Autowired(required = false) ProjectKnowledgeRepository projectKnowledgeRepository,
            @Autowired(required = false) AiAuditLogService aiAuditLogService) {
        this.projectKnowledgeService = projectKnowledgeService;
        this.projectKnowledgeRepository = projectKnowledgeRepository;
        this.aiAuditLogService = aiAuditLogService;
    }

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        if (projectKnowledgeService == null || projectKnowledgeRepository == null) {
            return;
        }
        try {
            executor.execute(this::rescan);
        } catch (RejectedExecutionException e) {
            log.debug("[ProjectKnowledge] 存量回扫排队失败：{}", e.getMessage());
        }
    }

    /** 同步执行一次回扫（供启动钩子与单测）。返回置 STALE 的条数。 */
    public int rescan() {
        long startedAt = System.currentTimeMillis();
        int staleCount = 0;
        try {
            List<ProjectKnowledge> active = projectKnowledgeRepository
                    .findByStatusOrderByIdAsc(ProjectKnowledge.Status.ACTIVE);
            if (active == null || active.isEmpty()) {
                return 0;
            }
            staleCount = projectKnowledgeService.markStaleByGuard(active);
            log.info("[ProjectKnowledge] 守门存量回扫完成 scanned={} stale={} costMs={}",
                    active.size(), staleCount, System.currentTimeMillis() - startedAt);
            Map<String, Object> details = new LinkedHashMap<String, Object>();
            details.put("scanned", active.size());
            details.put("staleCount", staleCount);
            details.put("costMs", System.currentTimeMillis() - startedAt);
            // 没有新命中时不记事件，避免每次启动多一行噪音
            if (staleCount > 0) {
                record(AiAuditLogRecord.of(AiAuditLogEventType.KNOWLEDGE_GUARD_RESCAN,
                        AiAuditLogEventType.STATUS_SUCCESS), details);
            }
            return staleCount;
        } catch (Exception e) {
            log.warn("[ProjectKnowledge] 守门存量回扫失败：{}", e.toString());
            Map<String, Object> details = new LinkedHashMap<String, Object>();
            details.put("staleCount", staleCount);
            details.put("error", e.getMessage());
            record(AiAuditLogRecord.of(AiAuditLogEventType.KNOWLEDGE_GUARD_RESCAN,
                    AiAuditLogEventType.STATUS_FAILED).error("GUARD_RESCAN_FAILED", e.getMessage()), details);
            return staleCount;
        }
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
            log.warn("[ProjectKnowledge] 存量回扫事件留痕失败：{}", e.getMessage());
        }
    }

    private static final class NamedThreadFactory implements ThreadFactory {
        private final AtomicInteger counter = new AtomicInteger();

        @Override
        public Thread newThread(Runnable runnable) {
            Thread thread = new Thread(runnable, "knowledge-guard-rescan-" + counter.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        }
    }
}
