package com.audit.util;

import org.springframework.util.StringUtils;

/**
 * Lightweight IP detection for import sanitization (IPv4 and common IPv6 literals).
 */
public final class IpAddressUtil {
    private static final String IPV4_PATTERN = "^(?:\\d{1,3}\\.){3}\\d{1,3}$";

    private IpAddressUtil() {
    }

    public static boolean looksLikeIpAddress(String value) {
        if (!StringUtils.hasText(value)) {
            return false;
        }
        String trimmed = value.trim();
        if (trimmed.matches(IPV4_PATTERN)) {
            return isValidIpv4(trimmed);
        }
        if (trimmed.contains(":") && trimmed.matches("^[0-9a-fA-F:.]+$")) {
            return trimmed.contains("::") || trimmed.chars().filter(ch -> ch == ':').count() >= 2;
        }
        return false;
    }

    private static boolean isValidIpv4(String value) {
        String[] parts = value.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        for (String part : parts) {
            int octet;
            try {
                octet = Integer.parseInt(part);
            } catch (NumberFormatException e) {
                return false;
            }
            if (octet < 0 || octet > 255) {
                return false;
            }
        }
        return true;
    }
}
