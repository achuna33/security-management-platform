package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.component.EcosystemNormalizer;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * ThinkPHP 5.0.x invokefunction RCE（CVE-2018-20062）情报常量与关联判定。
 * 包名仅 {@code topthink/framework}；不含 5.1.x、不映射 {@code topthink/think}。
 */
public final class ThinkPhpFrameworkCveIntel {

    public static final String CVE_ID = "CVE-2018-20062";
    public static final String ECOSYSTEM = EcosystemNormalizer.PACKAGIST;
    public static final String PACKAGE_NAME = "topthink/framework";
    public static final String AFFECTED_LABEL = "[5.0.0, 5.0.23]";
    public static final String SIGNATURE_SLINK = "php-thinkphp-invokefunction-rce";
    public static final String CORRELATED_NOTE = "correlatedRule=" + SIGNATURE_SLINK;

    private ThinkPhpFrameworkCveIntel() {
    }

    public static List<String> affectedVersionLabels() {
        return Collections.unmodifiableList(Arrays.asList(AFFECTED_LABEL));
    }

    public static String affectedVersionsJson() {
        return JSON.toJSONString(affectedVersionLabels());
    }

    public static boolean isSignatureSlink(String slink) {
        return StringUtils.hasText(slink) && SIGNATURE_SLINK.equalsIgnoreCase(slink.trim());
    }

    public static boolean hasSignature(List<Vulnerability> rows) {
        if (rows == null || rows.isEmpty()) {
            return false;
        }
        for (Vulnerability row : rows) {
            if (row != null && isSignatureSlink(row.getSlink())) {
                return true;
            }
        }
        return false;
    }

    public static boolean matchesComponentVuln(ComponentVulnerability row) {
        if (row == null) {
            return false;
        }
        if (equalsCve(row.getVulnId())) {
            return true;
        }
        return containsCve(row.getSummary());
    }

    public static boolean equalsCve(String value) {
        return StringUtils.hasText(value) && CVE_ID.equalsIgnoreCase(value.trim());
    }

    public static boolean containsCve(String value) {
        return StringUtils.hasText(value)
                && value.toUpperCase(Locale.ROOT).contains(CVE_ID);
    }
}
