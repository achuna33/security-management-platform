package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.entity.SastRule;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/** 默认引擎规则语义的稳定版本计算，供执行指标与增量范围共用。 */
public final class SastRuleVersioning {

    private SastRuleVersioning() {
    }

    public static String ruleSetVersion(List<SastRule> rules) {
        List<SastRule> stable = rules == null
                ? new ArrayList<SastRule>()
                : new ArrayList<SastRule>(rules);
        Collections.sort(stable, Comparator.comparing(SastRuleVersioning::ruleKey));
        StringBuilder value = new StringBuilder();
        for (SastRule rule : stable) {
            if (rule == null) {
                continue;
            }
            appendField(value, ruleKey(rule));
            appendField(value, semanticVersion(rule));
        }
        return sha256(value.toString());
    }

    public static String semanticVersion(SastRule rule) {
        StringBuilder value = new StringBuilder();
        appendField(value, rule != null ? rule.getId() : null);
        appendField(value, rule != null ? rule.getRuleName() : null);
        appendField(value, rule != null ? rule.getRuleDescription() : null);
        appendField(value, rule != null ? rule.getLanguage() : null);
        appendField(value, rule != null ? rule.getSeverity() : null);
        appendField(value, rule != null ? rule.getRuleType() : null);
        appendField(value, rule != null ? rule.getPattern() : null);
        appendField(value, rule != null ? rule.getMethodSinkPattern() : null);
        appendField(value, rule != null ? rule.getSourcePattern() : null);
        appendField(value, rule != null ? rule.getSanitizerPattern() : null);
        appendField(value, rule != null ? rule.getSourceCodePattern() : null);
        appendField(value, rule != null ? rule.getRuleSchemaVersion() : null);
        appendField(value, rule != null ? rule.getCallChainLimit() : null);
        appendField(value, rule != null && rule.isEnabled());
        return sha256(value.toString());
    }

    static String ruleKey(SastRule rule) {
        if (rule == null) {
            return "null";
        }
        if (rule.getId() != null) {
            return String.valueOf(rule.getId());
        }
        return rule.getRuleName() == null ? "unnamed" : rule.getRuleName();
    }

    private static void appendField(StringBuilder target, Object value) {
        String text = value == null ? "" : String.valueOf(value);
        target.append(text.length()).append(':').append(text).append(';');
    }

    private static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte item : bytes) {
                hex.append(String.format("%02x", item & 0xff));
            }
            return hex.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }
}
