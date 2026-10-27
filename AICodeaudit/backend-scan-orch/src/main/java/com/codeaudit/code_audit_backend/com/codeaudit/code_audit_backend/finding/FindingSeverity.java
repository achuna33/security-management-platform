package com.codeaudit.code_audit_backend.finding;

import java.util.Locale;

public enum FindingSeverity {
    CRITICAL("CRITICAL"),
    HIGH("HIGH"),
    MEDIUM("MEDIUM"),
    LOW("LOW");

    private final String value;

    FindingSeverity(String value) {
        this.value = value;
    }

    public String getValue() {
        return value;
    }

    public static String normalize(String severity) {
        if (severity == null || severity.trim().isEmpty()) {
            throw new IllegalArgumentException("severity 不能为空");
        }
        String normalized = lenient(severity);
        for (FindingSeverity fs : values()) {
            if (fs.value.equals(normalized)) {
                return fs.value;
            }
        }
        throw new IllegalArgumentException("不支持的等级: " + severity);
    }

    /**
     * 宽松归一化（入库路径专用）：trim + 大写 + 同义词折叠（MODERATE→MEDIUM，
     * NVD/CVSS 词汇）。不校验枚举、不抛异常——外部引擎来源的未知值原样大写保留，
     * 避免扫描链路因个别非常规等级整单失败。历史 BUG：大小写原样入库导致
     * vulnerabilities 同时存在 "HIGH" 与 "low"，前端统计/展示错乱。
     */
    public static String lenient(String severity) {
        if (severity == null) {
            return null;
        }
        String trimmed = severity.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        String upper = trimmed.toUpperCase(Locale.ROOT);
        return "MODERATE".equals(upper) ? "MEDIUM" : upper;
    }
}
