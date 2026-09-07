package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * Go 高精度引擎规则字段校验器。
 *
 * <p>内置检测器规则（pattern 为内置键）由 normalizeGoRule 收敛字段，无需额外校验；
 * 自定义污点规则必须提供合法的规则代码与 Method Sink 正则。正则按 RE2 语法校验
 * （re2j，与 Go worker 的 regexp 语义一致），避免"后端 Java 正则通过、worker 编译失败"
 * 的哑规则。</p>
 */
@Component
public class GoDeepRuleFieldValidator {

    /** 自定义规则代码：小写字母开头，仅小写字母/数字/连字符，3-64 位。 */
    private static final java.util.regex.Pattern RULE_CODE_PATTERN =
            java.util.regex.Pattern.compile("^[a-z][a-z0-9-]{2,63}$");

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    public void validate(SastRule rule) {
        if (rule == null || !"go".equals(LanguageCodes.normalize(rule.getLanguage()))) {
            return;
        }
        String pattern = trimToNull(rule.getPattern());
        if (pattern == null) {
            if (GoDeepRuleCatalog.findByRuleType(rule.getRuleType()) != null) {
                // normalizeGoRule 会按内置类型回填规则键
                return;
            }
            throw new IllegalArgumentException("Go自定义规则必须填写规则代码，例如 go-custom-gorm-raw");
        }
        if (GoDeepRuleCatalog.isBuiltinPattern(pattern)) {
            return;
        }
        validateRuleCode(pattern);
        List<String> sinks = parsePatternList(rule.getMethodSinkPattern());
        if (sinks.isEmpty()) {
            throw new IllegalArgumentException("Go自定义规则必须配置 Method Sink 正则（匹配调用点文本，例如 \\.Raw\\s*\\()；"
                    + "内置检测器可选值: " + GoDeepRuleCatalog.builtinPatternHint());
        }
        validatePatternList("Method Sink", sinks);
        validatePatternList("Source", parsePatternList(rule.getSourcePattern()));
        validatePatternList("Sanitizer", parsePatternList(rule.getSanitizerPattern()));
        validateOptionsJson(rule.getJavaDeepOptionsJson());
    }

    private void validateRuleCode(String pattern) {
        if (!RULE_CODE_PATTERN.matcher(pattern).matches()) {
            throw new IllegalArgumentException("Go自定义规则代码格式须为小写字母开头的字母/数字/连字符（3-64位），例如 go-custom-gorm-raw: "
                    + pattern);
        }
    }

    private void validatePatternList(String fieldName, List<String> patterns) {
        for (String pattern : patterns) {
            try {
                Pattern.compile(pattern);
            } catch (PatternSyntaxException e) {
                throw new IllegalArgumentException("Go " + fieldName + " 包含无效正则(RE2 语法，不支持 lookahead/lookbehind/反向引用): "
                        + pattern + " (" + e.getMessage() + ")");
            }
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
            throw new IllegalArgumentException("Go 规则高级选项必须是合法 JSON 对象");
        }
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("Go 规则高级选项必须是 JSON 对象");
        }
        JsonNode indices = node.get("sinkArgumentIndices");
        if (indices == null || indices.isNull()) {
            return;
        }
        if (!indices.isArray()) {
            throw new IllegalArgumentException("sinkArgumentIndices 必须是非负整数数组，例如 [1]");
        }
        for (JsonNode item : indices) {
            if (!item.isIntegralNumber() || item.asInt() < 0) {
                throw new IllegalArgumentException("sinkArgumentIndices 必须是非负整数数组，例如 [1]");
            }
        }
    }

    /**
     * 与 GoDeepRulePackService.parsePatternList 保持一致的多正则解析：
     * JSON 数组 / 换行 / 逗号分隔。
     */
    private List<String> parsePatternList(String raw) {
        List<String> result = new ArrayList<String>();
        if (!StringUtils.hasText(raw)) {
            return result;
        }
        String trimmed = raw.trim();
        if (trimmed.startsWith("[")) {
            try {
                JsonNode node = OBJECT_MAPPER.readTree(trimmed);
                if (node != null && node.isArray()) {
                    for (JsonNode item : node) {
                        if (item != null && item.isTextual() && StringUtils.hasText(item.asText())) {
                            result.add(item.asText().trim());
                        }
                    }
                    return result;
                }
            } catch (Exception ignored) {
                // Fall through to line/comma parsing.
            }
        }
        for (String part : trimmed.split("[\\r\\n,]+")) {
            if (StringUtils.hasText(part)) {
                result.add(part.trim());
            }
        }
        return result;
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
