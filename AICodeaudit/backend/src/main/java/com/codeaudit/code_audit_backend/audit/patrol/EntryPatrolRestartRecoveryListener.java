package com.codeaudit.code_audit_backend.audit.patrol;

import lombok.RequiredArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * 重启恢复监听（gold-diff dev1 基准 2026-11-12 踩坑）：巡检批次执行是内存队列 Runnable，
 * 后端重启后 pending/running 行成死信且无自愈——ApplicationReady 后扫未终态批次做恢复
 * （pending 重入队 / running 标记失败 / 已取消落定），见
 * {@link EntryPatrolJobService#recoverInterruptedJobs()}。整体容错，不阻断启动。
 */
@Component
@RequiredArgsConstructor
public class EntryPatrolRestartRecoveryListener {

    private static final Logger log = LoggerFactory.getLogger(EntryPatrolRestartRecoveryListener.class);

    private final EntryPatrolJobService entryPatrolJobService;

    @EventListener(ApplicationReadyEvent.class)
    public void onApplicationReady() {
        try {
            Map<String, Integer> result = entryPatrolJobService.recoverInterruptedJobs();
            int touched = result.values().stream().mapToInt(Integer::intValue).sum();
            if (touched > 0) {
                log.info("[EntryPatrol] 重启恢复处理批次={} 明细={}", touched, result);
            }
        } catch (Exception ex) {
            log.warn("[EntryPatrol] 重启恢复失败（不阻断启动）: {}", ex.getMessage(), ex);
        }
    }
}
