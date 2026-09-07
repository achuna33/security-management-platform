package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

@Component
public class JavaDeepRuleFieldValidator {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    public void validate(SastRule rule) {
        if (rule == null) {
            return;
        }
        if ("go".equals(LanguageCodes.normalize(rule.getLanguage()))) {
            // Go 规则（含复用 javaDeepOptionsJson 承载高级选项的自定义规则）由 GoDeepRuleFieldValidator 校验
            return;
        }
        validateOptionsJson(rule.getJavaDeepOptionsJson());
        validatePatternList("Source patterns", rule.getJavaDeepSourcePatterns());
        validatePatternList("Sink patterns", rule.getJavaDeepSinkPatterns());
        validatePatternList("Sanitizer patterns", rule.getJavaDeepSanitizerPatterns());
        String defaultSinkPattern = StringUtils.hasText(rule.getMethodSinkPattern())
                ? rule.getMethodSinkPattern() : rule.getPattern();
        if (!StringUtils.hasText(rule.getJavaDeepSinkPatterns())
                && StringUtils.hasText(defaultSinkPattern)
                && JavaDeepLegacyPatternAdapter.adapt(defaultSinkPattern) == null) {
            validateRegex("规则模式", defaultSinkPattern.trim());
        }
    }

    private void validateOptionsJson(String raw) {
        if (!StringUtils.hasText(raw)) {
            return;
        }
        JsonNode node;
        try {
            node = OBJECT_MAPPER.readTree(raw.trim());
        } catch (Exception e) {
            throw new IllegalArgumentException("JavaDeep Options JSON 必须是合法 JSON 对象");
        }
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("JavaDeep Options JSON 必须是 JSON 对象");
        }
    }

    private void validatePatternList(String fieldName, String raw) {
        if (!StringUtils.hasText(raw)) {
            return;
        }
        for (String pattern : parsePatterns(fieldName, raw)) {
            validateRegex(fieldName, pattern);
        }
    }

    private void validateRegex(String fieldName, String pattern) {
        try {
            Pattern.compile(pattern);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException(
                    "JavaDeep " + fieldName + " 包含无效正则: " + pattern + " (" + e.getDescription() + ")");
        }
    }

    private List<String> parsePatterns(String fieldName, String raw) {
        List<String> result = new ArrayList<String>();
        String trimmed = raw.trim();
        if (trimmed.startsWith("[")) {
            JsonNode node;
            try {
                node = OBJECT_MAPPER.readTree(trimmed);
            } catch (Exception e) {
                node = null;
            }
            if (node != null && node.isArray()) {
                for (JsonNode item : node) {
                    if (item != null && item.isTextual() && StringUtils.hasText(item.asText())) {
                        result.add(item.asText().trim());
                    }
                }
                return result;
            }
        }
        for (String part : trimmed.split("[\\r\\n,]+")) {
            if (StringUtils.hasText(part)) {
                result.add(part.trim());
            }
        }
        return result;
    }
}
