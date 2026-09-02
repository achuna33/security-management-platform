package com.codeaudit.code_audit_backend.audit.ai.engine;

/** 技能引擎流式增量回调（与 Provider 无关）。 */
public interface AuditLlmStreamCallback {

    void onThinkingDelta(String delta);

    void onAnswerDelta(String delta);
}
