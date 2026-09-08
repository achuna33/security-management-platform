package com.codeaudit.code_audit_backend.scan;

/**
 * 调用图解析阶段进度（0–100，解析子阶段内部百分比）。
 */
@FunctionalInterface
public interface CallGraphProgressListener {

    void onProgress(double parsePhasePercent, String message);
}
