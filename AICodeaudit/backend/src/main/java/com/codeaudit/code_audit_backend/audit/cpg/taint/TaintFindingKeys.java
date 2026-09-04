package com.codeaudit.code_audit_backend.audit.cpg.taint;

import java.util.Map;

/** Keeps taint verdicts isolated per SAST rule while retaining legacy lookups. */
public final class TaintFindingKeys {
    private static final String RULE_SEPARATOR = "::rule=";

    private TaintFindingKeys() {
    }

    public static String qualified(Long ruleId, String findingKey) {
        return findingKey + RULE_SEPARATOR + String.valueOf(ruleId);
    }

    /**
     * 引擎记录侧与落库查找侧共用的 vulnKey 构造（M3 修复）：
     * 缺失字段一律渲染为空串，避免一侧 "" 另一侧 "null" 导致键不匹配或碰撞。
     */
    public static String vulnKey(Object location, Object methodName, Object line) {
        return text(location) + ":" + text(methodName) + ":" + text(line);
    }

    private static String text(Object value) {
        return value != null ? String.valueOf(value) : "";
    }

    public static void record(Map<String, Boolean> verdicts,
                              Long ruleId,
                              String findingKey,
                              boolean hit) {
        merge(verdicts, qualified(ruleId, findingKey), hit);
    }

    public static Boolean lookup(Map<String, Boolean> verdicts, Long ruleId, String findingKey) {
        if (verdicts == null || verdicts.isEmpty()) {
            return null;
        }
        String qualifiedKey = qualified(ruleId, findingKey);
        if (verdicts.containsKey(qualifiedKey)) {
            return verdicts.get(qualifiedKey);
        }
        return verdicts.get(findingKey);
    }

    private static void merge(Map<String, Boolean> verdicts, String key, boolean hit) {
        verdicts.merge(key, Boolean.valueOf(hit),
                (previous, current) -> Boolean.valueOf(
                        Boolean.TRUE.equals(previous) || Boolean.TRUE.equals(current)));
    }
}
