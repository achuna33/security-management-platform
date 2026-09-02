package com.audit.integration.sast;

import org.springframework.util.StringUtils;

import java.util.Locale;
import java.util.regex.Pattern;

public final class VulnNumberGenerator {

    public static final String PREFIX = "AVUL";
    public static final String KIND_MANUAL = "MANUAL";
    public static final String KIND_SAST = "SAST";
    public static final String KIND_SCA = "SCA";
    private static final Pattern VULN_NO_PATTERN = Pattern.compile("^AVUL-(SAST|SCA|MANUAL)-\\d{8}$");

    private VulnNumberGenerator() {
    }

    public static boolean isValid(String vulnNo) {
        return StringUtils.hasText(vulnNo) && VULN_NO_PATTERN.matcher(vulnNo.trim()).matches();
    }

    public static String format(String kind, Long vulnerabilityId) {
        if (vulnerabilityId == null || vulnerabilityId <= 0) {
            throw new IllegalArgumentException("vulnerabilityId 无效");
        }
        return String.format(Locale.ROOT, "%s-%s-%08d", PREFIX, normalizeKind(kind), vulnerabilityId);
    }

    public static String normalizeKind(String kind) {
        if (!StringUtils.hasText(kind)) {
            return KIND_SAST;
        }
        String normalized = kind.trim().toUpperCase(Locale.ROOT);
        if (KIND_SCA.equals(normalized)) {
            return KIND_SCA;
        }
        if (KIND_MANUAL.equals(normalized)) {
            return KIND_MANUAL;
        }
        return KIND_SAST;
    }
}
