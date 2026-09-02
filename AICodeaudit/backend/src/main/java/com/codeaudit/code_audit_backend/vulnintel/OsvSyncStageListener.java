package com.codeaudit.code_audit_backend.vulnintel;

/**
 * OSV 同步阶段回调（下载 / 导入）。
 */
public interface OsvSyncStageListener {

    void onStage(String ecosystem, String stage);
}
