package com.codeaudit.code_audit_backend.license;

import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

@Component
public class LicenseStateHolder {

    private final AtomicReference<LicenseRuntimeState> state = new AtomicReference<LicenseRuntimeState>(
            LicenseRuntimeState.invalid(LicenseInvalidReason.NOT_INSTALLED, "No license installed")
    );

    public boolean isValid() {
        return state.get().isValid();
    }

    public LicenseRuntimeState getState() {
        return state.get();
    }

    public void updateFromVerification(LicenseVerifyResult result, String contentHash, Instant lastValidatedAt) {
        if (result.isValid() && result.getPayload() != null) {
            state.set(LicenseRuntimeState.valid(result.getPayload(), contentHash, lastValidatedAt));
        } else {
            LicenseInvalidReason reason = result.getReason() != null
                    ? result.getReason() : LicenseInvalidReason.NOT_INSTALLED;
            state.set(LicenseRuntimeState.invalid(reason, result.getMessage()));
        }
    }

    public void markRevoked() {
        state.set(LicenseRuntimeState.invalid(LicenseInvalidReason.REVOKED, "License revoked"));
    }
}
