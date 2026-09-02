package com.codeaudit.code_audit_backend.scan;

/**
 * 扫描进度上报（写入 audit_tasks）。
 */
public interface ScanProgressReporter {

    void update(int progressPercent, ScanStage stage, String detailMessage);

    void checkCancelled();
}
