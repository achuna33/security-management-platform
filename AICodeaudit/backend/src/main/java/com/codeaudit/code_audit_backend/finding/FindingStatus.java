package com.codeaudit.code_audit_backend.finding;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

public enum FindingStatus {
    OPEN("open"),
    CONFIRMED("confirmed"),
    FIXED_CANDIDATE("fixed_candidate"),
    FALSE_POSITIVE("false_positive"),
    RISK_ACCEPTED("risk_accepted"),
    IGNORED("ignored"),
    FIXED("fixed");

    private final String value;

    FindingStatus(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static boolean isValid(String status) {
        if (status == null || status.trim().isEmpty()) {
            return false;
        }
        String normalized = status.trim().toLowerCase(Locale.ROOT);
        for (FindingStatus fs : values()) {
            if (fs.value.equals(normalized)) {
                return true;
            }
        }
        return false;
    }

    public static String normalize(String status) {
        if (status == null || status.trim().isEmpty()) {
            return OPEN.value;
        }
        String normalized = status.trim().toLowerCase(Locale.ROOT);
        for (FindingStatus fs : values()) {
            if (fs.value.equals(normalized)) {
                return fs.value;
            }
        }
        throw new IllegalArgumentException("不支持的状态: " + status);
    }

    public static Set<String> gateExcludedDefaults() {
        return new HashSet<String>(Arrays.asList(
                FALSE_POSITIVE.value,
                RISK_ACCEPTED.value,
                IGNORED.value,
                FIXED.value,
                FIXED_CANDIDATE.value
        ));
    }

    public static boolean isClosedStatus(String status) {
        if (status == null) {
            return false;
        }
        return gateExcludedDefaults().contains(status.trim().toLowerCase(Locale.ROOT));
    }
}
