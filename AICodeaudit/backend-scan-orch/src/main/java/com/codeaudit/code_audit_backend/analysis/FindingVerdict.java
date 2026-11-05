package com.codeaudit.code_audit_backend.analysis;

import java.util.Locale;

/** Canonical default-engine verdict. Boolean hit remains a compatibility projection only. */
public enum FindingVerdict {
    PROVEN,
    CANDIDATE,
    SANITIZED,
    NOT_REACHABLE,
    /**
     * G4（2026-11-04 复核批量排查）：结构性不可利用——Sink 调用零实参且危险位不含 receiver，
     * 不存在可污染的参数位（否定性事实，非引擎局限）。与 NOT_REACHABLE（不可达）区分：
     * 这里链路可达，但攻击载荷无承载位。evidence-only：不落漏洞行、不进 AI 审计。
     */
    UNEXPLOITABLE,
    INCONCLUSIVE;

    public boolean isProven() {
        return this == PROVEN;
    }

    public Boolean toLegacyHit() {
        if (this == PROVEN) {
            return Boolean.TRUE;
        }
        if (this == SANITIZED || this == NOT_REACHABLE || this == UNEXPLOITABLE) {
            return Boolean.FALSE;
        }
        return null;
    }

    public static FindingVerdict resolve(String value, Boolean legacyHit) {
        if (value != null && !value.trim().isEmpty()) {
            try {
                return FindingVerdict.valueOf(value.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException ignored) {
                // Fall through to the legacy projection for older rows and clients.
            }
        }
        if (Boolean.TRUE.equals(legacyHit)) {
            return PROVEN;
        }
        if (Boolean.FALSE.equals(legacyHit)) {
            return NOT_REACHABLE;
        }
        return CANDIDATE;
    }
}
