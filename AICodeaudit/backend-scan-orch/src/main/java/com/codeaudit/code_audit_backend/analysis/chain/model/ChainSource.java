package com.codeaudit.code_audit_backend.analysis.chain.model;

/** finding / 链的来源标记（G3 单一契约：下游只见一条流，source 区分出身）。 */
public enum ChainSource {
    SAST,
    LLM,
    HYBRID
}
