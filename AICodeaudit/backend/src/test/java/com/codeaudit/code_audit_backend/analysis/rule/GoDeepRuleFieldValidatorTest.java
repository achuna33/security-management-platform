package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.entity.SastRule;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GoDeepRuleFieldValidatorTest {

    private final GoDeepRuleFieldValidator validator = new GoDeepRuleFieldValidator();

    @Test
    void validate_skipsBuiltinDetectorRuleWithoutSink() {
        SastRule rule = goRule("go-ssrf", null);
        assertDoesNotThrow(() -> validator.validate(rule));
    }

    @Test
    void validate_skipsBlankPatternWhenRuleTypeMapsToBuiltin() {
        SastRule rule = goRule(null, null);
        rule.setRuleType("SSRF");
        assertDoesNotThrow(() -> validator.validate(rule));
    }

    @Test
    void validate_acceptsCustomTaintRule() {
        SastRule rule = customGoRule("go-custom-gorm-raw",
                "(?s)\\.(Raw|Exec)\\s*\\(",
                "\\.FormValue\\s*\\(\nsanitize\\.Clean\\s*\\(",
                "{\"sinkArgumentIndices\":[1]}");
        assertDoesNotThrow(() -> validator.validate(rule));
    }

    @Test
    void validate_rejectsCustomRuleWithoutRuleCode() {
        SastRule rule = goRule(null, "\\.Raw\\s*\\(");
        rule.setRuleType("自定义类型");
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> validator.validate(rule));
        assertTrue(error.getMessage().contains("规则代码"));
    }

    @Test
    void validate_rejectsCustomRuleWithoutSinkPattern() {
        SastRule rule = customGoRule("go-custom-gorm-raw", "  ", null, null);
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> validator.validate(rule));
        assertTrue(error.getMessage().contains("Method Sink"));
    }

    @Test
    void validate_rejectsMalformedRuleCode() {
        SastRule rule = customGoRule("Go_Custom", "\\.Raw\\s*\\(", null, null);
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> validator.validate(rule));
        assertTrue(error.getMessage().contains("规则代码格式"));
    }

    @Test
    void validate_rejectsNonRe2RegexThatJavaPatternAccepts() {
        // Java Pattern.compile 可以接受 lookahead，但 Go worker 的 RE2 不支持
        SastRule rule = customGoRule("go-custom-sqli", "(?=select).*", null, null);
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> validator.validate(rule));
        assertTrue(error.getMessage().contains("RE2"));
    }

    @Test
    void validate_acceptsQuantifierCommasInsideOnePattern() {
        // 量词 {20,} 里的逗号不是分隔符：整段是一条约简正则，与 GoDeepRulePackService 的切分口径一致
        SastRule rule = customGoRule("go-custom-key", "os\\.Getenv\\s*\\(", "[A-Za-z0-9+/]{20,}", null);
        assertDoesNotThrow(() -> validator.validate(rule));
    }

    @Test
    void validate_rejectsInvalidSinkRegex() {
        SastRule rule = customGoRule("go-custom-sqli", "[", null, null);
        assertThrows(IllegalArgumentException.class, () -> validator.validate(rule));
    }

    @Test
    void validate_rejectsMalformedSinkArgumentIndices() {
        SastRule negative = customGoRule("go-custom-cmd", "\\bexec\\.Command\\s*\\(",
                null, "{\"sinkArgumentIndices\":[-1]}");
        assertThrows(IllegalArgumentException.class, () -> validator.validate(negative));

        SastRule nonArray = customGoRule("go-custom-cmd", "\\bexec\\.Command\\s*\\(",
                null, "{\"sinkArgumentIndices\":\"1\"}");
        assertThrows(IllegalArgumentException.class, () -> validator.validate(nonArray));

        SastRule notObject = customGoRule("go-custom-cmd", "\\bexec\\.Command\\s*\\(",
                null, "[1,2]");
        assertThrows(IllegalArgumentException.class, () -> validator.validate(notObject));
    }

    @Test
    void validate_ignoresNonGoRules() {
        SastRule rule = customGoRule("go-custom-gorm-raw", "(?=broken", null, null);
        rule.setLanguage("java");
        assertDoesNotThrow(() -> validator.validate(rule));
    }

    private SastRule goRule(String pattern, String methodSinkPattern) {
        SastRule rule = new SastRule();
        rule.setRuleName("测试Go规则");
        rule.setLanguage("go");
        rule.setRuleType("SSRF");
        rule.setSeverity("HIGH");
        rule.setPattern(pattern);
        rule.setMethodSinkPattern(methodSinkPattern);
        return rule;
    }

    private SastRule customGoRule(String pattern, String methodSinkPattern,
                                  String sourceAndSanitizer, String optionsJson) {
        SastRule rule = goRule(pattern, methodSinkPattern);
        rule.setRuleType("SQL_INJECTION");
        rule.setSourcePattern(sourceAndSanitizer);
        rule.setSanitizerPattern(sourceAndSanitizer);
        rule.setJavaDeepOptionsJson(optionsJson);
        return rule;
    }
}
