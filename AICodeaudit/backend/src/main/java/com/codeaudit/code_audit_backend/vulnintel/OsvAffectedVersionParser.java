package com.codeaudit.code_audit_backend.vulnintel;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * 按 OSV 规范解析 affected 版本信息。
 * <p>
 * OSV 要求 events 数组中每个对象只含一种事件（introduced / fixed / last_affected / limit），
 * 需顺序配对，不能把 introduced 与 fixed 当作同一 event 的字段。
 */
public final class OsvAffectedVersionParser {

    private static final int MAX_LABELS = 48;

    private OsvAffectedVersionParser() {
    }

    public static List<String> extractFromAffectedItem(JSONObject affectedItem) {
        List<String> labels = new ArrayList<String>();
        if (affectedItem == null) {
            return labels;
        }
        appendVersions(labels, affectedItem.getJSONArray("versions"));
        appendRanges(labels, affectedItem.getJSONArray("ranges"));
        return trim(labels);
    }

    public static List<String> extractFromVulnForPackage(JSONObject vuln, String ecosystem, String packageName) {
        List<String> labels = new ArrayList<String>();
        if (vuln == null) {
            return labels;
        }
        JSONArray affected = vuln.getJSONArray("affected");
        if (affected == null) {
            return labels;
        }
        for (int i = 0; i < affected.size(); i++) {
            JSONObject item = affected.getJSONObject(i);
            if (item == null || !matchesPackage(item, ecosystem, packageName)) {
                continue;
            }
            labels.addAll(extractFromAffectedItem(item));
        }
        return trim(labels);
    }

    private static boolean matchesPackage(JSONObject affectedItem, String ecosystem, String packageName) {
        JSONObject packageObj = affectedItem.getJSONObject("package");
        if (packageObj == null) {
            return true;
        }
        String name = packageObj.getString("name");
        String eco = packageObj.getString("ecosystem");
        if (StringUtils.hasText(name) && StringUtils.hasText(packageName) && !name.equals(packageName)) {
            return false;
        }
        return !StringUtils.hasText(eco) || !StringUtils.hasText(ecosystem) || eco.equals(ecosystem);
    }

    private static void appendVersions(List<String> labels, JSONArray versionList) {
        if (versionList == null) {
            return;
        }
        for (int j = 0; j < versionList.size() && labels.size() < MAX_LABELS; j++) {
            String version = versionList.getString(j);
            if (StringUtils.hasText(version)) {
                labels.add(version.trim());
            }
        }
    }

    private static void appendRanges(List<String> labels, JSONArray ranges) {
        if (ranges == null) {
            return;
        }
        for (int j = 0; j < ranges.size() && labels.size() < MAX_LABELS; j++) {
            JSONObject range = ranges.getJSONObject(j);
            if (range == null) {
                continue;
            }
            String rangeType = range.getString("type");
            if ("GIT".equalsIgnoreCase(rangeType)) {
                continue;
            }
            appendRangeEvents(labels, range.getJSONArray("events"));
        }
    }

    /**
     * 顺序扫描 events：introduced 与后续 fixed/last_affected 配对成区间标签。
     */
    static void appendRangeEvents(List<String> labels, JSONArray events) {
        if (events == null) {
            return;
        }
        String introduced = null;
        for (int k = 0; k < events.size() && labels.size() < MAX_LABELS; k++) {
            JSONObject event = events.getJSONObject(k);
            if (event == null) {
                continue;
            }
            if (event.containsKey("introduced")) {
                introduced = normalizeVersionToken(event.getString("introduced"));
                continue;
            }
            if (event.containsKey("fixed")) {
                String fixed = normalizeVersionToken(event.getString("fixed"));
                if (StringUtils.hasText(fixed)) {
                    if (StringUtils.hasText(introduced)) {
                        labels.add("[" + introduced + ", " + fixed + ")");
                    } else {
                        labels.add("< " + fixed);
                    }
                    introduced = null;
                }
                continue;
            }
            if (event.containsKey("last_affected")) {
                String lastAffected = normalizeVersionToken(event.getString("last_affected"));
                if (StringUtils.hasText(lastAffected)) {
                    if (StringUtils.hasText(introduced)) {
                        labels.add("[" + introduced + ", " + lastAffected + "]");
                    } else {
                        labels.add("<= " + lastAffected);
                    }
                    introduced = null;
                }
                continue;
            }
            if (event.containsKey("limit")) {
                String limit = normalizeVersionToken(event.getString("limit"));
                if (StringUtils.hasText(limit) && StringUtils.hasText(introduced)) {
                    labels.add("[" + introduced + ", " + limit + ")");
                    introduced = null;
                }
            }
        }
        if (StringUtils.hasText(introduced) && labels.size() < MAX_LABELS) {
            labels.add(">= " + introduced);
        }
    }

    private static String normalizeVersionToken(String value) {
        return value != null ? value.trim() : null;
    }

    private static List<String> trim(List<String> labels) {
        if (labels.size() <= MAX_LABELS) {
            return labels;
        }
        return new ArrayList<String>(labels.subList(0, MAX_LABELS));
    }
}
