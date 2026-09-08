package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 从 OSV 受影响版本描述中提取 fixed 版本，并计算建议安全版本（取最高 fixed）。
 */
public final class ComponentVersionAdvisor {

    private static final Pattern LT_VERSION = Pattern.compile("^<\\s*(.+)$");
    private static final Pattern LTE_VERSION = Pattern.compile("^<=\\s*(.+)$");
    private static final Pattern GTE_VERSION = Pattern.compile("^>=\\s*(.+)$");
    private static final Pattern RANGE_HALF_OPEN = Pattern.compile("^\\[\\s*([^,]+),\\s*(.+?)\\s*\\)$");
    private static final Pattern RANGE_CLOSED = Pattern.compile("^\\[\\s*([^,]+),\\s*(.+?)\\s*\\]$");

    private ComponentVersionAdvisor() {
    }

    public static String computeSafeVersion(List<String> affectedVersionLabels) {
        if (affectedVersionLabels == null || affectedVersionLabels.isEmpty()) {
            return null;
        }
        String maxFixed = null;
        for (String label : affectedVersionLabels) {
            String fixed = parseFixedVersion(label);
            if (!StringUtils.hasText(fixed)) {
                continue;
            }
            if (maxFixed == null || compareVersions(fixed, maxFixed) > 0) {
                maxFixed = fixed.trim();
            }
        }
        return maxFixed;
    }

    public static String parseFixedVersion(String label) {
        if (!StringUtils.hasText(label)) {
            return null;
        }
        String trimmed = label.trim();
        Matcher lt = LT_VERSION.matcher(trimmed);
        if (lt.matches()) {
            return lt.group(1).trim();
        }
        Matcher range = RANGE_HALF_OPEN.matcher(trimmed);
        if (range.matches()) {
            return range.group(2).trim();
        }
        return null;
    }

    /**
     * 判断指定版本是否落在受影响描述范围内；无 affected 信息时返回 true（保守保留）。
     */
    public static boolean isVersionAffected(String version, List<String> affectedVersionLabels) {
        if (!StringUtils.hasText(version)) {
            return true;
        }
        if (affectedVersionLabels == null || affectedVersionLabels.isEmpty()) {
            return true;
        }
        String normalized = version.trim();
        for (String label : affectedVersionLabels) {
            if (matchesAffectedLabel(normalized, label)) {
                return true;
            }
        }
        return false;
    }

    static boolean matchesAffectedLabel(String version, String label) {
        if (!StringUtils.hasText(label)) {
            return false;
        }
        String trimmed = label.trim();
        if (trimmed.equals(version)) {
            return true;
        }
        Matcher lt = LT_VERSION.matcher(trimmed);
        if (lt.matches()) {
            return compareVersions(version, lt.group(1).trim()) < 0;
        }
        Matcher lte = LTE_VERSION.matcher(trimmed);
        if (lte.matches()) {
            return compareVersions(version, lte.group(1).trim()) <= 0;
        }
        Matcher gte = GTE_VERSION.matcher(trimmed);
        if (gte.matches()) {
            return compareVersions(version, gte.group(1).trim()) >= 0;
        }
        Matcher halfOpen = RANGE_HALF_OPEN.matcher(trimmed);
        if (halfOpen.matches()) {
            String lower = halfOpen.group(1).trim();
            String upper = halfOpen.group(2).trim();
            return compareVersions(version, lower) >= 0 && compareVersions(version, upper) < 0;
        }
        Matcher closed = RANGE_CLOSED.matcher(trimmed);
        if (closed.matches()) {
            String lower = closed.group(1).trim();
            String upper = closed.group(2).trim();
            return compareVersions(version, lower) >= 0 && compareVersions(version, upper) <= 0;
        }
        return false;
    }

    /**
     * @return 正数表示 a &gt; b，负数表示 a &lt; b，0 表示相等或无法比较
     */
    public static int compareVersions(String a, String b) {
        if (!StringUtils.hasText(a) && !StringUtils.hasText(b)) {
            return 0;
        }
        if (!StringUtils.hasText(a)) {
            return -1;
        }
        if (!StringUtils.hasText(b)) {
            return 1;
        }
        List<Object> partsA = splitVersionParts(a.trim());
        List<Object> partsB = splitVersionParts(b.trim());
        int len = Math.max(partsA.size(), partsB.size());
        for (int i = 0; i < len; i++) {
            Object pa = i < partsA.size() ? partsA.get(i) : 0;
            Object pb = i < partsB.size() ? partsB.get(i) : 0;
            if (pa instanceof Integer && pb instanceof Integer) {
                int cmp = Integer.compare((Integer) pa, (Integer) pb);
                if (cmp != 0) {
                    return cmp;
                }
            } else {
                int cmp = pa.toString().compareToIgnoreCase(pb.toString());
                if (cmp != 0) {
                    return cmp;
                }
            }
        }
        return 0;
    }

    public static boolean isAtLeastSafe(String latestVersion, String safeVersion) {
        if (!StringUtils.hasText(safeVersion)) {
            return true;
        }
        if (!StringUtils.hasText(latestVersion)) {
            return false;
        }
        return compareVersions(latestVersion, safeVersion) >= 0;
    }

    /**
     * 评估指定版本是否安全。优先用 fixed 推导的 safeVersion；否则逐条判断是否在受影响范围内。
     *
     * @return true=可能安全，false=可能受影响，null=信息不足
     */
    public static Boolean assessCurrentVersionSafety(
            String version,
            String safeVersion,
            List<List<String>> affectedVersionsPerFinding) {
        if (!StringUtils.hasText(version)) {
            return null;
        }
        if (StringUtils.hasText(safeVersion)) {
            return isAtLeastSafe(version, safeVersion);
        }
        if (affectedVersionsPerFinding == null || affectedVersionsPerFinding.isEmpty()) {
            return null;
        }
        for (List<String> labels : affectedVersionsPerFinding) {
            if (isVersionAffected(version, labels)) {
                return Boolean.FALSE;
            }
        }
        return Boolean.TRUE;
    }

    private static List<Object> splitVersionParts(String version) {
        List<Object> parts = new ArrayList<Object>();
        String normalized = version.split("-")[0];
        for (String segment : normalized.split("\\.")) {
            if (!StringUtils.hasText(segment)) {
                continue;
            }
            try {
                parts.add(Integer.parseInt(segment.replaceAll("[^0-9].*", "")));
            } catch (NumberFormatException ex) {
                parts.add(segment);
            }
        }
        return parts;
    }
}
