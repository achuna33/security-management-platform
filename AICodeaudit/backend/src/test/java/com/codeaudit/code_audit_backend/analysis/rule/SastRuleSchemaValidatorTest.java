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
        // Schema v3：sourceRequired（源语义强制）随版本引入
        assertEquals(Integer.valueOf(3), structured.getRuleSchemaVersion());
    }

    @Test
    void sourceRequiredRuleMustDeclareSourcePattern() {
        SastRule rule = javaRule("特定源规则", "compat", true);
        rule.setMethodSinkPattern("java\\.nio\\.file\\.Files\\.copy.*");
        rule.setSourceRequired(true);
        rule.setSourcePattern(null);

        assertThrows(IllegalArgumentException.class, () -> validator.prepareForWrite(rule));

        rule.setSourcePattern("(?:ZipEntry\\.getName|getNextEntry)");
        validator.prepareForWrite(rule);
        assertEquals(Integer.valueOf(3), rule.getRuleSchemaVersion());
    }

    /**
     * finding 22816 双报的病灶形态防呆：sourcePattern 备选混进 sinkPattern 时告警。
     */
    @Test
    void detectsSourcePatternBranchLeakingIntoSinkPattern() {
        // 旧 Zip Slip 形态：源 API 与写 API 混在 sink 正则里
        String legacySink = "(?:java\\.util\\.zip\\.ZipEntry\\.getName|java\\.util\\.jar\\.JarEntry\\.getName"
                + "|java\\.nio\\.file\\.Files\\.(?:copy|write|newOutputStream)).*";
        String sourcePattern = "(?:ZipEntry\\.getName|JarEntry\\.getName|getNextEntry)";
        String warning = SastRuleSchemaValidator.detectSourcePatternSinkLeak(sourcePattern, legacySink);
        org.junit.jupiter.api.Assertions.assertNotNull(warning);
        org.junit.jupiter.api.Assertions.assertTrue(warning.contains("ZipEntry"));

        // 收窄后的新形态：源与汇分离，不再告警
        String narrowedSink = "(?:java\\.nio\\.file\\.Files\\.(?:copy|write|newOutputStream)).*";
        org.junit.jupiter.api.Assertions.assertNull(
                SastRuleSchemaValidator.detectSourcePatternSinkLeak(sourcePattern, narrowedSink));

        // 备选只是名字撞车（方法名级）不算泄漏：getNextEntry 不在 sink 里
        org.junit.jupiter.api.Assertions.assertNull(
                SastRuleSchemaValidator.detectSourcePatternSinkLeak(
                        "(?:getNextEntry)", narrowedSink));

        // 空侧不告警
        org.junit.jupiter.api.Assertions.assertNull(
                SastRuleSchemaValidator.detectSourcePatternSinkLeak(null, narrowedSink));
        org.junit.jupiter.api.Assertions.assertNull(
                SastRuleSchemaValidator.detectSourcePatternSinkLeak(sourcePattern, null));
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
    void acceptsStructuredPatternWhoseCommasBelongToQuantifiers() {
        // 「硬编码凭据检测」的 sourcePattern：整段是一条合法正则，拆分后仍是一段
        SastRule rule = javaRule("硬编码凭据检测", "compat", true);
        rule.setMethodSinkPattern("(?:java\\.lang\\.String\\.<init>).*");
        rule.setSourcePattern("(?:\"[A-Za-z0-9+/]{20,}={0,2}\"|\"[A-Fa-f0-9]{32,}\")");

        validator.prepareForWrite(rule);

        assertEquals(SastRuleSchemaValidator.MigrationStatus.MIGRATED, validator.assess(rule).getStatus());
    }

    @Test
    void rejectsStructuredPatternThatSplitsIntoInvalidFragments() {
        // 整段是合法正则（字符类），按逗号拆开后第一段不合法——worker 加载时会丢弃，保存时就该拦下
        SastRule rule = javaRule("坏 Source 列表", "compat", true);
        rule.setMethodSinkPattern("java\\.sql\\.Statement\\.execute.*");
        rule.setSourcePattern("[{,}]");

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> validator.prepareForWrite(rule));
        org.junit.jupiter.api.Assertions.assertTrue(error.getMessage().contains("拆分后"));
        assertEquals(SastRuleSchemaValidator.MigrationStatus.DISABLED,
                validator.assess(rule).getStatus());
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
