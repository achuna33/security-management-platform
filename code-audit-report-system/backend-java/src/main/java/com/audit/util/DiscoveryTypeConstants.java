package com.audit.util;

import org.springframework.util.StringUtils;

/**
 * 漏洞发现类型仅支持代码审计与渗透测试。
 */
public final class DiscoveryTypeConstants {

    public static final String CODE_AUDIT = "代码审计";
    public static final String PENETRATION_TEST = "渗透测试";

    private DiscoveryTypeConstants() {
    }

    public static boolean isValid(String discoveryType) {
        if (!StringUtils.hasText(discoveryType)) {
            return false;
        }
        String value = discoveryType.trim();
        return CODE_AUDIT.equals(value) || PENETRATION_TEST.equals(value);
    }

    public static String requireValid(String discoveryType) {
        if (!StringUtils.hasText(discoveryType)) {
            throw new IllegalArgumentException("发现类型不能为空，仅支持「代码审计」或「渗透测试」");
        }
        String value = discoveryType.trim();
        if (!isValid(value)) {
            throw new IllegalArgumentException("发现类型只能是「代码审计」或「渗透测试」");
        }
        return value;
    }

    public static String resolveOrDefault(String discoveryType) {
        if (!StringUtils.hasText(discoveryType)) {
            return CODE_AUDIT;
        }
        return requireValid(discoveryType);
    }
}
