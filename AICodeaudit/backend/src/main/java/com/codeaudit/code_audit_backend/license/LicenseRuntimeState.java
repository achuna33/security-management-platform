package com.codeaudit.code_audit_backend.license;

import com.codeaudit.code_audit_backend.license.core.LicensePayload;
import lombok.Getter;

import java.time.Instant;

@Getter
public class LicenseRuntimeState {
    private final boolean valid;
    private final LicenseInvalidReason reason;
    private final String message;
    private final LicensePayload payload;
    private final String contentHash;
    private final Instant lastValidatedAt;

    private LicenseRuntimeState(boolean valid, LicenseInvalidReason reason, String message,
                                LicensePayload payload, String contentHash, Instant lastValidatedAt) {
        this.valid = valid;
        this.reason = reason;
        this.message = message;
        this.payload = payload;
        this.contentHash = contentHash;
        this.lastValidatedAt = lastValidatedAt;
    }

    public static LicenseRuntimeState valid(LicensePayload payload, String contentHash, Instant lastValidatedAt) {
        return new LicenseRuntimeState(true, null, null, payload, contentHash, lastValidatedAt);
    }

    public static LicenseRuntimeState invalid(LicenseInvalidReason reason, String message) {
        return new LicenseRuntimeState(false, reason, message, null, null, null);
    }
}
