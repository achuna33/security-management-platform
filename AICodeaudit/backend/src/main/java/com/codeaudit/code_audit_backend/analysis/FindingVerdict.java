package com.codeaudit.code_audit_backend.analysis;

import java.util.Locale;

/** Canonical default-engine verdict. Boolean hit remains a compatibility projection only. */
public enum FindingVerdict {
    PROVEN,
    CANDIDATE,
    SANITIZED,
    NOT_REACHABLE,
    INCONCLUSIVE;

    public boolean isProven() {
        return this == PROVEN;
    }

    public Boolean toLegacyHit() {
        if (this == PROVEN) {
            return Boolean.TRUE;
        }
        if (this == SANITIZED || this == NOT_REACHABLE) {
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
