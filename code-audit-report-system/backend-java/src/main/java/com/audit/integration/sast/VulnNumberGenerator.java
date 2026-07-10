package com.audit.integration.sast;

import org.springframework.util.StringUtils;

import java.util.Locale;
import java.util.regex.Pattern;

public final class VulnNumberGenerator {

    public static final String PREFIX = "AVUL";
    private static final Pattern VULN_NO_PATTERN = Pattern.compile("^AVUL-(SAST|SCA)-\\d{8}$");

    private VulnNumberGenerator() {
    }

    public static boolean isValid(String vulnNo) {
        return StringUtils.hasText(vulnNo) && VULN_NO_PATTERN.matcher(vulnNo.trim()).matches();
    }

    public static String normalizeKind(String kind) {
        if (!StringUtils.hasText(kind)) {
            return "SAST";
        }
        String normalized = kind.trim().toUpperCase(Locale.ROOT);
        return "SCA".equals(normalized) ? "SCA" : "SAST";
    }
}
