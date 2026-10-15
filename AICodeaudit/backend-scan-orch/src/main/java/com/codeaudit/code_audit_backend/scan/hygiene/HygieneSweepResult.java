package com.codeaudit.code_audit_backend.scan.hygiene;

import lombok.Data;

/**
 * 图治理一轮清扫的计数结果（调度日志与手动触发端点共用）。
 */
@Data
public class HygieneSweepResult {

    private int pendingProjectsConsidered;
    private int pendingProjectsSwept;
    private int pendingBuildsRolledBack;
    private int staleRunningMarkedFailed;

    private int orphanProjectsPurged;
    private String orphanSweepSkippedReason;

    private int evictedProjects;

    private int snapshotProjectsConsidered;
    private int snapshotsDeleted;

    public void incrementPendingProjectsSwept() {
        pendingProjectsSwept++;
    }

    public void incrementPendingBuildsRolledBack() {
        pendingBuildsRolledBack++;
    }

    public void incrementStaleRunningMarkedFailed() {
        staleRunningMarkedFailed++;
    }

    public void incrementOrphanProjectsPurged() {
        orphanProjectsPurged++;
    }

    public void incrementEvictedProjects() {
        evictedProjects++;
    }

    public void addSnapshotsDeleted(int count) {
        snapshotsDeleted += count;
    }
}
