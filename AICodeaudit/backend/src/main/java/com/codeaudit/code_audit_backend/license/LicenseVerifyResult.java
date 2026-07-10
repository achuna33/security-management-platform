package com.codeaudit.code_audit_backend.license;

import com.codeaudit.code_audit_backend.license.core.LicensePayload;
import lombok.Data;

@Data
public class LicenseVerifyResult {
    private boolean valid;
    private LicenseInvalidReason reason;
    private LicensePayload payload;
    private String message;

    public static LicenseVerifyResult ok(LicensePayload payload) {
        LicenseVerifyResult r = new LicenseVerifyResult();
        r.valid = true;
        r.payload = payload;
        return r;
    }

    public static LicenseVerifyResult fail(LicenseInvalidReason reason, String message) {
        LicenseVerifyResult r = new LicenseVerifyResult();
        r.valid = false;
        r.reason = reason;
        r.message = message;
        return r;
    }
}
