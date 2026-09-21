package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;

/**
 * 将进度写入 audit_tasks，并在取消时抛出异常中断流水线。
 */
public class DbScanProgressReporter implements ScanProgressReporter {

    private final Long taskId;
    private final AuditTaskServiceImpl auditTaskServiceImpl;
    private Integer lastProgressPercent;
    private String lastStage;
    private String lastDetail;
    /** 单调守卫：单次尝试内阶段序号只前进（终态阶段序号最大，天然放行）。 */
    private Integer lastStageOrdinal;

    public DbScanProgressReporter(Long taskId, AuditTaskServiceImpl auditTaskServiceImpl) {
        this.taskId = taskId;
        this.auditTaskServiceImpl = auditTaskServiceImpl;
    }

    @Override
    public synchronized void update(int progressPercent, ScanStage stage, String detailMessage) {
        String stageName = stage.name();
        int ordinal = stage.ordinal();
        // 并发阶段交错（组件扫描线程与 SAST 主线程共用同一 reporter）时，
        // 低序号阶段的回退写直接丢弃，防止进度从 81% 跳回 40%
        if (lastStageOrdinal != null && ordinal < lastStageOrdinal) {
            return;
        }
        String detail = detailMessage == null ? "" : detailMessage;
        if (lastProgressPercent != null
                && lastProgressPercent == progressPercent
                && stageName.equals(lastStage)
                && detail.equals(lastDetail)) {
            return;
        }
        auditTaskServiceImpl.updateTaskProgress(taskId, progressPercent, stageName, detailMessage);
        lastProgressPercent = progressPercent;
        lastStage = stageName;
        lastDetail = detail;
        lastStageOrdinal = ordinal;
    }

    @Override
    public void checkCancelled() {
        if (auditTaskServiceImpl.isCancelRequested(taskId)) {
            throw new ScanCancelledException("任务已请求取消");
        }
    }
}
