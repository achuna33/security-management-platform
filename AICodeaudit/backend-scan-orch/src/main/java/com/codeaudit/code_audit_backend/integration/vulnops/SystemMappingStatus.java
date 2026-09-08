package com.codeaudit.code_audit_backend.integration.vulnops;

import lombok.Getter;

@Getter
public enum SystemMappingStatus {
    PENDING("pending"),
    CONFIRMED("confirmed"),
    CONFLICT("conflict"),
    DISABLED("disabled");

    private final String code;

    SystemMappingStatus(String code) {
        this.code = code;
    }

    public static SystemMappingStatus fromCode(String code) {
        if (code == null) {
            return PENDING;
        }
        for (SystemMappingStatus status : values()) {
            if (status.code.equalsIgnoreCase(code)) {
                return status;
            }
        }
        return PENDING;
    }
}
