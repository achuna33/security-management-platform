package com.codeaudit.code_audit_backend.scan;

import java.io.IOException;

/**
 * Indicates that an artifact detector resource limit was reached.
 *
 * <p>This is a deterministic input limitation and must not be retried as a
 * transient audit task failure.</p>
 */
public class ArtifactScanLimitExceededException extends IOException {

    public ArtifactScanLimitExceededException(String message) {
        super(message);
    }

    public ArtifactScanLimitExceededException(String message, Throwable cause) {
        super(message, cause);
    }
}
