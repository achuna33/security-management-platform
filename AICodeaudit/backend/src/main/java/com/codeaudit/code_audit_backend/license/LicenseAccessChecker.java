package com.codeaudit.code_audit_backend.license;

import com.codeaudit.code_audit_backend.license.core.LicensePayload;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.time.Instant;
import java.time.format.DateTimeParseException;

/**
 * 统一 License 放行判定：过滤器与后台任务共用，避免仅依赖内存 valid 标志导致过期宽限期。
 */
@Component
public class LicenseAccessChecker {

    private final LicenseEnforcementPolicy enforcementPolicy;
    private final LicenseStateHolder stateHolder;
    private final LicenseProperties properties;
    private final LicenseService licenseService;

    public LicenseAccessChecker(LicenseEnforcementPolicy enforcementPolicy,
                                LicenseStateHolder stateHolder,
                                LicenseProperties properties,
                                LicenseService licenseService) {
        this.enforcementPolicy = enforcementPolicy;
        this.stateHolder = stateHolder;
        this.properties = properties;
        this.licenseService = licenseService;
    }

    /** HTTP 过滤器：轻量检查（不访问数据库），过期/异常时同步更新内存状态。 */
    public boolean isApiAccessAllowed() {
        if (!enforcementPolicy.isEnforcementActive()) {
            return true;
        }
        return passesRuntimeChecks(stateHolder.getState(), true);
    }

    /** 后台扫描等：强制 revalidate 后判定。 */
    public void requireValidForBackgroundWork() {
        if (!enforcementPolicy.isEnforcementActive()) {
            return;
        }
        licenseService.revalidateCurrent();
        if (!passesRuntimeChecks(stateHolder.getState(), true)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "LICENSE_REQUIRED");
        }
    }

    private boolean passesRuntimeChecks(LicenseRuntimeState state, boolean invalidateOnFailure) {
        if (state == null || !state.isValid()) {
            return false;
        }
        LicensePayload payload = state.getPayload();
        if (payload == null || payload.getExpiresAt() == null || payload.getExpiresAt().trim().isEmpty()) {
            markInvalid(state, LicenseInvalidReason.MALFORMED, "Missing license expiry", invalidateOnFailure);
            return false;
        }
        Instant now = Instant.now();
        Instant expires = parseInstant(payload.getExpiresAt());
        if (expires == null) {
            markInvalid(state, LicenseInvalidReason.MALFORMED, "Invalid license expiry", invalidateOnFailure);
            return false;
        }
        if (now.isAfter(expires)) {
            markInvalid(state, LicenseInvalidReason.EXPIRED, "License expired", invalidateOnFailure);
            return false;
        }
        if (state.getLastValidatedAt() != null) {
            long toleranceMs = properties.getClockRollbackToleranceMs();
            if (now.plusMillis(toleranceMs).isBefore(state.getLastValidatedAt())) {
                markInvalid(state, LicenseInvalidReason.CLOCK_ROLLBACK, "System clock rolled back", invalidateOnFailure);
                return false;
            }
        }
        return true;
    }

    private void markInvalid(LicenseRuntimeState state, LicenseInvalidReason reason, String message,
                             boolean invalidateOnFailure) {
        if (!invalidateOnFailure) {
            return;
        }
        stateHolder.updateFromVerification(
                LicenseVerifyResult.fail(reason, message),
                state.getContentHash(),
                state.getLastValidatedAt());
    }

    private static Instant parseInstant(String iso) {
        try {
            return Instant.parse(iso.trim());
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
