package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.entity.SastRule;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JavaDeepRuleFieldValidatorTest {

    private final JavaDeepRuleFieldValidator validator = new JavaDeepRuleFieldValidator();

    @Test
    void acceptsValidPatternLists() {
        SastRule rule = new SastRule();
        rule.setJavaDeepSourcePatterns("[\"getParameter\\\\s*\\\\(\"]");
        rule.setJavaDeepSinkPatterns("Runtime\\.exec\nProcessBuilder");
        rule.setJavaDeepSanitizerPatterns("escapeHtml");

        assertDoesNotThrow(() -> validator.validate(rule));
    }

    @Test
    void acceptsQuantifierCommasInsideOnePattern() {
        // 量词 {20,} / {0,2} 里的逗号不是分隔符：以前被切成 4 段非法正则
        SastRule rule = new SastRule();
        rule.setJavaDeepSinkPatterns("Runtime\\.exec");
        rule.setJavaDeepSourcePatterns("(?:\"[A-Za-z0-9+/]{20,}={0,2}\"|\"[A-Fa-f0-9]{32,}\")");

        assertDoesNotThrow(() -> validator.validate(rule));
    }

    @Test
    void rejectsInvalidRegex() {
        SastRule rule = new SastRule();
        rule.setJavaDeepSinkPatterns("Runtime[");

        IllegalArgumentException error = assertThrows(
                IllegalArgumentException.class,
                () -> validator.validate(rule));

        assertTrue(error.getMessage().contains("无效正则"));
    }

    @Test
    void rejectsInvalidLegacyPatternWhenNoDedicatedSinkIsConfigured() {
        SastRule rule = new SastRule();
        rule.setPattern("Runtime[");

        assertThrows(IllegalArgumentException.class, () -> validator.validate(rule));
    }

    @Test
    void rejectsMalformedPatternJson() {
        SastRule rule = new SastRule();
        rule.setJavaDeepSinkPatterns("[\"Runtime\\.exec\"");

        assertThrows(IllegalArgumentException.class, () -> validator.validate(rule));
    }
}
