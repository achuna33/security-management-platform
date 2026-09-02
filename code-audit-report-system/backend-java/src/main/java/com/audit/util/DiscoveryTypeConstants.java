package com.audit.util;

import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * 漏洞一级分类，描述漏洞的发现来源，而不是 SQL 注入、CVE 等技术类型。
 */
public final class DiscoveryTypeConstants {

    public static final String CODE_AUDIT = "代码审计";
    public static final String PENETRATION_TEST = "渗透测试";
    public static final String MONITORING_ANALYSIS = "监控分析";
    public static final String VULNERABILITY_SCAN = "漏洞扫描";
    public static final String SCA_COMPONENT = "SCA 组件漏洞";
    public static final String OTHER = "其他";

    /** 支持按资产 IP 关联主机/容器信息的发现类型 */
    public static final List<String> ASSET_LINK_DISCOVERY_TYPES = Collections.unmodifiableList(Arrays.asList(
            MONITORING_ANALYSIS,
            VULNERABILITY_SCAN));

    public static final List<String> SUPPORTED_TYPES = Collections.unmodifiableList(Arrays.asList(
            CODE_AUDIT,
            PENETRATION_TEST,
            MONITORING_ANALYSIS,
            VULNERABILITY_SCAN,
            SCA_COMPONENT,
            OTHER));

    private DiscoveryTypeConstants() {
    }

    public static boolean isValid(String discoveryType) {
        if (!StringUtils.hasText(discoveryType)) {
            return false;
        }
        return SUPPORTED_TYPES.contains(discoveryType.trim());
    }

    public static String requireValid(String discoveryType) {
        if (!StringUtils.hasText(discoveryType)) {
            throw new IllegalArgumentException("发现类型不能为空，支持：" + String.join("、", SUPPORTED_TYPES));
        }
        String value = discoveryType.trim();
        if (!isValid(value)) {
            throw new IllegalArgumentException("不支持的发现类型「" + value + "」，支持：" + String.join("、", SUPPORTED_TYPES));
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
