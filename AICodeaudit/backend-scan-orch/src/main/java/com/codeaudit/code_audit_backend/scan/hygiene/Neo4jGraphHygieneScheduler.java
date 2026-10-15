package com.codeaudit.code_audit_backend.scan.hygiene;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Neo4j 图治理定时任务（对齐 ArtifactManifestCacheCleanupScheduler 模式）。
 *
 * <p>进程归属：@EnableScheduling 仅在 backend 主进程开启，本类随 backend fat
 * 进程装配执行；scan-orch-app M1 最小装配不扫描本包，无双跑风险。</p>
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class Neo4jGraphHygieneScheduler {

    private final Neo4jGraphHygieneService hygieneService;

    @Value("${scan.graph-hygiene.enabled:true}")
    private boolean enabled;

    /** running 状态视为崩溃残留前需静默多久（分钟）。 */
    @Value("${scan.graph-hygiene.pending-stale-minutes:60}")
    private long pendingStaleMinutes;

    @Value("${scan.graph-hygiene.snapshot-retention-days:30}")
    private int snapshotRetentionDays;

    @Value("${scan.graph-hygiene.snapshot-keep-per-project:20}")
    private int snapshotKeepPerProject;

    /** 冷图驱逐阈值（天）：超过 N 天无扫描活动的项目图被驱逐归档；0 = 关闭。 */
    @Value("${scan.graph-hygiene.cold-evict-days:0}")
    private int coldEvictDays;

    @Scheduled(cron = "${scan.graph-hygiene.cron:0 15 4 * * ?}")
    public void sweep() {
        if (!enabled) {
            return;
        }
        try {
            HygieneSweepResult result = hygieneService.sweepAll(
                    pendingStaleMinutes, snapshotRetentionDays, snapshotKeepPerProject,
                    coldEvictDays);
            log.info("[GraphHygiene] 一轮图治理完成 pendingProjectsConsidered={} "
                            + "pendingProjectsSwept={} pendingBuildsRolledBack={} "
                            + "staleRunningMarkedFailed={} orphanProjectsPurged={} "
                            + "evictedProjects={} snapshotProjectsConsidered={} "
                            + "snapshotsDeleted={}",
                    result.getPendingProjectsConsidered(),
                    result.getPendingProjectsSwept(),
                    result.getPendingBuildsRolledBack(),
                    result.getStaleRunningMarkedFailed(),
                    result.getOrphanProjectsPurged(),
                    result.getEvictedProjects(),
                    result.getSnapshotProjectsConsidered(),
                    result.getSnapshotsDeleted());
        } catch (Exception ex) {
            log.warn("[GraphHygiene] 图治理调度失败: {}", ex.getMessage());
        }
    }
}
