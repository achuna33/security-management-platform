package com.codeaudit.code_audit_backend.finding;

import org.springframework.util.StringUtils;

import java.util.Locale;
import java.util.regex.Pattern;

/**
 * 双系统统一漏洞编号：AVUL-{KIND}-{8位findingId}
 * 例：AVUL-SAST-00001042、AVUL-SCA-00000017
 */
public final class VulnNumberGenerator {

    public static final String PREFIX = "AVUL";
    private static final Pattern VULN_NO_PATTERN = Pattern.compile("^AVUL-(SAST|SCA)-\\d{8}$");

    private VulnNumberGenerator() {
    }

    public static String format(String kind, Long findingId) {
        if (findingId == null || findingId <= 0) {
            throw new IllegalArgumentException("findingId 无效");
        }
        return String.format(Locale.ROOT, "%s-%s-%08d", PREFIX, normalizeKind(kind), findingId);
    }

    public static String normalizeKind(String kind) {
        if (!StringUtils.hasText(kind)) {
            return "SAST";
        }
        String normalized = kind.trim().toUpperCase(Locale.ROOT);
        if ("SCA".equals(normalized)) {
            return "SCA";
        }
        return "SAST";
    }

    public static boolean isValid(String vulnNo) {
        return StringUtils.hasText(vulnNo) && VULN_NO_PATTERN.matcher(vulnNo.trim()).matches();
    }
}
