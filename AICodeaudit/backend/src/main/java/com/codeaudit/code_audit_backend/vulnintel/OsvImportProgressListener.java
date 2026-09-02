package com.codeaudit.code_audit_backend.vulnintel;

/**
 * OSV zip 导入过程中的进度回调（在线同步与离线导入共用）。
 */
public interface OsvImportProgressListener {

    void onProgress(int filesProcessed, int entriesUpserted);
}
