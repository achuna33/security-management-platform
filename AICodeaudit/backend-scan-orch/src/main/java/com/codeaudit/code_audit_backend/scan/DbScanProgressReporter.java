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

    public DbScanProgressReporter(Long taskId, AuditTaskServiceImpl auditTaskServiceImpl) {
        this.taskId = taskId;
        this.auditTaskServiceImpl = auditTaskServiceImpl;
    }

    @Override
    public synchronized void update(int progressPercent, ScanStage stage, String detailMessage) {
        String stageName = stage.name();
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
    }

    @Override
    public void checkCancelled() {
        if (auditTaskServiceImpl.isCancelRequested(taskId)) {
            throw new ScanCancelledException("任务已请求取消");
        }
    }
}
