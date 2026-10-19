package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;

/**
 * 服务启动时的遗留任务恢复（多实例互杀整治 · 2026-10）：
 *
 * 原行为：任一实例启动即把全库 pending/running 置 failed——滚动发布时新实例
 * 直接杀掉其他实例正在执行的任务（互杀）。
 *
 * 现行为：
 * 1. 启动先注册实例存活租约，再抢 recovery:scan-task 互斥锁；抢不到（其他实例
 *    持有未过期锁）→ 跳过恢复；
 * 2. 持锁者只 fail「孤儿任务」：
 *    - 集群无其他存活实例（单机部署）→ 宽限为 0，全部 pending/running 即孤儿（保持单机原语义）；
 *    - 存在其他存活实例 → 只 fail 心跳（lastHeartbeatAt）超过宽限期的任务，
 *      心跳新鲜的任务属于存活实例正在推进的执行，不得触碰。
 * 崩溃安全：租约/恢复锁均靠 TTL 过期自动可抢占，持锁实例崩溃不阻塞后续恢复。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class ScanTaskRecoveryRunner implements ApplicationRunner {

    private static final String RECOVERY_MESSAGE = "服务重启，任务已终止，请重新触发扫描";

    private final AuditTaskRepository auditTaskRepository;
    private final InstanceRegistryService instanceRegistryService;

    /** 多实例模式下 running 任务的心跳宽限（进度上报节流后长阶段间隔可达分钟级）。 */
    @Value("${scan.recovery.heartbeat-grace-seconds:600}")
    private long heartbeatGraceSeconds;

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        instanceRegistryService.registerAlive();
        if (!instanceRegistryService.tryAcquireScanRecoveryLock()) {
            log.info("Scan task recovery skipped: 其他实例持有恢复锁（其恢复已执行）instanceId={}",
                    instanceRegistryService.instanceId());
            return;
        }
        boolean othersAlive = instanceRegistryService.hasAliveOthers();
        LocalDateTime heartbeatCut = othersAlive
                ? LocalDateTime.now().minusSeconds(heartbeatGraceSeconds)
                : null; // 单机：无其他存活实例，全部 active 均为本实例孤儿

        List<AuditTask.TaskStatus> active = Arrays.asList(
                AuditTask.TaskStatus.pending,
                AuditTask.TaskStatus.running
        );
        List<AuditTask> staleTasks = auditTaskRepository.findByStatusIn(active);
        int spared = 0;
        java.util.Iterator<AuditTask> it = staleTasks.iterator();
        while (it.hasNext()) {
            AuditTask task = it.next();
            if (othersAlive && isHeartbeatFresh(task, heartbeatCut)) {
                spared++;
                it.remove();
            }
        }
        if (staleTasks.isEmpty()) {
            log.info("Scan task recovery: 无孤儿任务（跳过 {} 个心跳新鲜任务，其他实例存活={}）",
                    spared, othersAlive);
            return;
        }
        for (AuditTask task : staleTasks) {
            task.setStatus(AuditTask.TaskStatus.failed);
            task.setEndTime(LocalDateTime.now());
            task.setProgressStage(ScanStage.FAILED.name());
            task.setErrorMessage(RECOVERY_MESSAGE);
            task.setResultSummary("{\"error\":\"" + RECOVERY_MESSAGE + "\"}");
        }
        auditTaskRepository.saveAll(staleTasks);
        log.warn("Scan task recovery: marked {} stale tasks as failed (othersAlive={} sparedFresh={})",
                staleTasks.size(), othersAlive, spared);
    }

    /** 心跳新鲜 = 其他存活实例正在推进（null 视为陈旧：pending 从未执行/旧版本无心跳）。 */
    private boolean isHeartbeatFresh(AuditTask task, LocalDateTime heartbeatCut) {
        return heartbeatCut != null
                && task.getLastHeartbeatAt() != null
                && task.getLastHeartbeatAt().isAfter(heartbeatCut);
    }
}
