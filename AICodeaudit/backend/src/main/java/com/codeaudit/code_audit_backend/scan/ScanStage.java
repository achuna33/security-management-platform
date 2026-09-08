package com.codeaudit.code_audit_backend.scan;

/**
 * 统一扫描流水线阶段（单 audit_task 内部状态）。
 */
public enum ScanStage {
    QUEUED,
    PREPARE,
    PARSE_CALLGRAPH,
    SAST_SCAN,
    /** AI 技能引擎（Pi Agent）审计，不走内置 SAST / 调用图。 */
    AI_AUDIT,
    COMPONENT_SCAN,
    PERSIST,
    COMPLETED,
    FAILED,
    TIMEOUT,
    CANCELLED
}
