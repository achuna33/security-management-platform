package com.codeaudit.code_audit_backend.analysis.chain.model;

/** 边来源：SAST 先落图（构造保证 ⊇）或 LLM 提议（须过边级证据守门后入图，见 S4）。 */
public enum EdgeOrigin {
    SAST_SEEDED,
    LLM_PROPOSED
}
