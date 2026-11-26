package com.codeaudit.code_audit_backend.export.report;

import com.codeaudit.code_audit_backend.analysis.DiscoverySources;
import com.codeaudit.code_audit_backend.finding.FindingSeverity;

/**
 * 漏洞报告的展示文案。词表对齐前端：等级同 severityDisplay.ts 的 severityLabel，
 * 处理状态同 vulnerabilityStatus.ts，发现来源同 exportVulnerabilityReport.ts；
 * 未收录的值原样输出，不猜测。
 */
public final class ReportLabels {

    private ReportLabels() {
    }

    /** 危害等级中文：严重 / 高危 / 中危 / 低危；空值为「未知」。 */
    public static String severity(String raw) {
        String normalized = FindingSeverity.lenient(raw);
        if (normalized == null) {
            return "未知";
        }
        if ("CRITICAL".equals(normalized)) {
            return "严重";
        }
        if ("HIGH".equals(normalized)) {
            return "高危";
        }
        if ("MEDIUM".equals(normalized)) {
            return "中危";
        }
        if ("LOW".equals(normalized)) {
            return "低危";
        }
        return normalized;
    }

    /** 处理状态中文；空值按「待处理」（与台账默认一致）。 */
    public static String status(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return "待处理";
        }
        String value = raw.trim();
        if ("open".equals(value)) {
            return "待处理";
        }
        if ("confirmed".equals(value)) {
            return "已确认";
        }
        if ("fixed_candidate".equals(value)) {
            return "疑似已修复";
        }
        if ("false_positive".equals(value)) {
            return "误报";
        }
        if ("fixed".equals(value)) {
            return "已修复";
        }
        if ("ignored".equals(value)) {
            return "已忽略";
        }
        if ("risk_accepted".equals(value)) {
            return "风险接受";
        }
        return value;
    }

    /** 发现来源中文；空值按 SAST（与 discovery_source 列口径一致）。 */
    public static String discoverySource(String raw) {
        String resolved = DiscoverySources.resolve(raw);
        if (DiscoverySources.LLM.equals(resolved)) {
            return "LLM 巡检";
        }
        if (DiscoverySources.HYBRID.equals(resolved)) {
            return "双源合并";
        }
        return "SAST 规则";
    }

    /** 扫描引擎中文名，词表对齐前端 analysisEngine.ts 的 analysisEngineLabel；未收录的码原样输出。 */
    public static String engine(String code) {
        if (code == null || code.trim().isEmpty()) {
            return "默认引擎";
        }
        switch (code.trim().toUpperCase(java.util.Locale.ROOT)) {
            case "JAVA_DEEP":
                return "Java 深度引擎";
            case "GO_DEEP":
                return "Go AST 引擎";
            case "PHP_SAST":
                return "PHP 内置引擎";
            case "NODE_SAST":
                return "Node 内置引擎";
            case "CSHARP_SAST":
                return "C# 内置引擎";
            case "PYTHON_SAST":
                return "Python 内置引擎";
            case "CPP_SAST":
            case "CXX_SAST":
                return "C/C++ 内置引擎";
            case "AI_MEM":
                return "AI 巡检引擎";
            case "CODEQL":
                return "CodeQL 引擎（实验性）";
            case "EXTERNAL_SARIF":
                return "外部 SARIF 引擎";
            case "HYBRID":
                return "混合引擎";
            case "HYBRID_CODEQL":
                return "混合 CodeQL 引擎";
            case "INTERNAL":
            case "INTERNAL_FAST":
                return "默认引擎";
            default:
                return code.trim();
        }
    }

    /** 起止间隔的中文耗时（如「1 小时 12 分」「12 分 30 秒」）；起止缺失或倒挂返回 null。 */
    public static String formatDuration(java.time.LocalDateTime start, java.time.LocalDateTime end) {
        if (start == null || end == null || end.isBefore(start)) {
            return null;
        }
        long seconds = java.time.Duration.between(start, end).getSeconds();
        long hours = seconds / 3600;
        long minutes = (seconds % 3600) / 60;
        long rest = seconds % 60;
        if (hours > 0) {
            return minutes > 0 ? hours + " 小时 " + minutes + " 分" : hours + " 小时";
        }
        if (minutes > 0) {
            return rest > 0 ? minutes + " 分 " + rest + " 秒" : minutes + " 分";
        }
        return rest + " 秒";
    }

    /** 文件大小的可读写法（B / KB / MB / GB），保留一位小数。 */
    public static String formatBytes(long bytes) {
        if (bytes < 1024) {
            return bytes + " B";
        }
        double value = bytes;
        String[] units = {"KB", "MB", "GB", "TB"};
        String unit = "B";
        for (String candidate : units) {
            value /= 1024;
            unit = candidate;
            if (value < 1024) {
                break;
            }
        }
        return String.format(java.util.Locale.ROOT, "%.1f %s", value, unit);
    }
}
