package com.codeaudit.code_audit_backend.scan.incremental;

public enum IncrementalScanMode {
    /** 全量扫描（默认） */
    FULL,
    /** 影响面增量扫描：仅重算变更波及区域的调用图与 SAST */
    INCREMENTAL,
    /** 制品与基线完全一致，复用基线结果 */
    IDENTICAL
}
