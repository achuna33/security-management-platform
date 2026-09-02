package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.entity.SastRule;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SastRuleSchemaValidatorTest {

    private final SastRuleSchemaValidator validator = new SastRuleSchemaValidator();

    @Test
    void migratesKnownDefaultRuleWithoutReusingSourceRegexAsSink() {
        SastRule rule = javaRule("命令注入检测", "Runtime\\.getRuntime\\(\\)\\.exec", true);

        SastRuleSchemaValidator.Assessment assessment = validator.assess(rule);

        assertEquals(SastRuleSchemaValidator.MigrationStatus.MIGRATED, assessment.getStatus());
        assertEquals("(?:java\\.lang\\.Runtime\\.exec|java\\.lang\\.ProcessBuilder\\.(?:start|startPipeline)).*",
                assessment.getMethodSinkPattern());
    }

    @Test
    void requiresManualActionForSourceInvocationExpression() {
        SastRule rule = javaRule("自定义命令检测", "Runtime\\.getRuntime\\(\\)\\.exec", true);

        SastRuleSchemaValidator.Assessment assessment = validator.assess(rule);

        assertEquals(SastRuleSchemaValidator.MigrationStatus.MANUAL_ACTION, assessment.getStatus());
        assertEquals("Runtime\\.getRuntime\\(\\)\\.exec", assessment.getSourceCodePattern());
        assertThrows(IllegalArgumentException.class, () -> validator.prepareForWrite(rule));
    }

    @Test
    void migratesUnambiguousLogicalIdPrefixAndPreservesStructuredRegex() {
        SastRule legacy = javaRule("自定义 Sink", "java\\.lang\\.Runtime\\.exec", true);
        assertEquals("java\\.lang\\.Runtime\\.exec.*",
                validator.assess(legacy).getMethodSinkPattern());

        SastRule structured = javaRule("结构化 Sink", "compat", true);
        structured.setMethodSinkPattern("(?:java\\.lang\\.Runtime\\.exec|java\\.lang\\.ProcessBuilder\\.start).*");
        validator.prepareForWrite(structured);

        assertEquals("(?:java\\.lang\\.Runtime\\.exec|java\\.lang\\.ProcessBuilder\\.start).*",
                structured.getMethodSinkPattern());
        assertEquals(structured.getMethodSinkPattern(), structured.getPattern());
        assertEquals(Integer.valueOf(2), structured.getRuleSchemaVersion());
    }

    @Test
    void invalidStructuredFieldDisablesMigrationAssessment() {
        SastRule rule = javaRule("坏 Source", "compat", true);
        rule.setMethodSinkPattern("java\\.sql\\.Statement\\.execute.*");
        rule.setSourcePattern("[");

        assertEquals(SastRuleSchemaValidator.MigrationStatus.DISABLED,
                validator.assess(rule).getStatus());
        assertThrows(IllegalArgumentException.class, () -> validator.prepareForWrite(rule));
    }

    @Test
    void nonJavaRuleDefaultsLegacySchemaVersion() {
        SastRule rule = javaRule("Go规则", "go-ssrf", true);
        rule.setLanguage("go");
        rule.setRuleSchemaVersion(null);

        validator.prepareForWrite(rule);

        assertEquals(Integer.valueOf(1), rule.getRuleSchemaVersion());
    }

    private SastRule javaRule(String name, String pattern, boolean enabled) {
        SastRule rule = new SastRule();
        rule.setRuleName(name);
        rule.setRuleDescription(name);
        rule.setLanguage("java");
        rule.setSeverity("HIGH");
        rule.setRuleType("TEST");
        rule.setPattern(pattern);
        rule.setEnabled(enabled);
        return rule;
    }
}
