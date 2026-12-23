package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class GoDeepRulePackServiceTest {

    @Test
    void mapsStructuredSourceSinkAndSanitizerFieldsIntoWorkerRulePack() {
        SastRule rule = new SastRule();
        rule.setRuleName("Go custom SSRF");
        rule.setLanguage("go");
        rule.setSeverity("HIGH");
        rule.setRuleType("SSRF");
        rule.setPattern("go-ssrf");
        rule.setSourcePattern("c\\.QueryParam\\s*\\(\nr\\.Header\\.Get\\s*\\(");
        rule.setMethodSinkPattern("[\"http\\\\.Get\\\\s*\\\\(\",\"client\\\\.Do\\\\s*\\\\(\"]");
        rule.setSanitizerPattern("validateOutboundURL\\s*\\(");
        rule.setCallChainLimit(5);
        rule.setJavaDeepOptionsJson("{\"sinkArgumentIndices\":[0]}");

        SastRuleService ruleService = mock(SastRuleService.class);
        when(ruleService.getEnabledRulesForLanguage("go"))
                .thenReturn(Collections.singletonList(rule));

        GoDeepRulePack pack = new GoDeepRulePackService(ruleService).buildEnabledRulePack();

        assertEquals(GoDeepRulePackService.SCHEMA_VERSION, pack.getSchemaVersion());
        assertEquals(1, pack.getRules().size());
        GoDeepRuleSpec spec = pack.getRules().get(0);
        assertEquals("go-ssrf", spec.getRuleCode());
        assertEquals(Arrays.asList("c\\.QueryParam\\s*\\(", "r\\.Header\\.Get\\s*\\("),
                spec.getSourcePatterns());
        assertEquals(Arrays.asList("http\\.Get\\s*\\(", "client\\.Do\\s*\\("),
                spec.getSinkPatterns());
        assertEquals(Collections.singletonList("validateOutboundURL\\s*\\("),
                spec.getSanitizerPatterns());
        assertEquals(5, spec.getOptions().get("callChainLimit"));
        assertTrue(spec.getOptions().containsKey("sinkArgumentIndices"));
    }

    @Test
    void defaultGoSourcesCoverCommonHttpFrameworkBindApisWithoutTreatingUrlEscapeAsPathSanitizer() {
        SastRule rule = new SastRule();
        rule.setRuleName("Go path traversal");
        rule.setLanguage("go");
        rule.setSeverity("HIGH");
        rule.setRuleType("PATH_TRAVERSAL");
        rule.setPattern("go-path-traversal");

        SastRuleService ruleService = mock(SastRuleService.class);
        when(ruleService.getEnabledRulesForLanguage("go"))
                .thenReturn(Collections.singletonList(rule));

        GoDeepRuleSpec spec = new GoDeepRulePackService(ruleService)
                .buildEnabledRulePack()
                .getRules()
                .get(0);

        assertTrue(spec.getSourcePatterns().stream().anyMatch(pattern -> pattern.contains("QueryParam")));
        assertTrue(spec.getSourcePatterns().stream().anyMatch(pattern -> pattern.contains("BodyParser")));
        assertFalse(spec.getSanitizerPatterns().stream().anyMatch(pattern -> pattern.contains("PathEscape")));
        assertFalse(spec.getSanitizerPatterns().stream().anyMatch(pattern -> pattern.contains("QueryEscape")));
    }

    @Test
    void builtinTaintRuleWithoutConfiguredSinkUsesCatalogDefaults() {
        SastRule rule = new SastRule();
        rule.setRuleName("Go SQL注入检测");
        rule.setLanguage("go");
        rule.setSeverity("CRITICAL");
        rule.setRuleType("SQL_INJECTION");
        rule.setPattern("go-sql-injection");

        SastRuleService ruleService = mock(SastRuleService.class);
        when(ruleService.getEnabledRulesForLanguage("go"))
                .thenReturn(Collections.singletonList(rule));

        GoDeepRuleSpec spec = new GoDeepRulePackService(ruleService)
                .buildEnabledRulePack()
                .getRules()
                .get(0);

        assertTrue(spec.getSinkPatterns().stream().anyMatch(p -> p.contains("Query")));
        assertTrue(spec.getSinkPatterns().stream().anyMatch(p -> p.contains("db|tx|conn")));
    }

    @Test
    void builtinPatternRuleKeepsRuleKeySinkPlaceholderAfterCatalogRefactor() {
        SastRule rule = new SastRule();
        rule.setRuleName("Go 不安全TLS配置");
        rule.setLanguage("go");
        rule.setSeverity("HIGH");
        rule.setRuleType("INSECURE_TLS_CONFIG");
        rule.setPattern("go-insecure-tls");

        SastRuleService ruleService = mock(SastRuleService.class);
        when(ruleService.getEnabledRulesForLanguage("go"))
                .thenReturn(Collections.singletonList(rule));

        GoDeepRuleSpec spec = new GoDeepRulePackService(ruleService)
                .buildEnabledRulePack()
                .getRules()
                .get(0);

        // worker 需要 sink 列表非空；模式类检测器保留规则键占位（不会匹配任何调用文本，实际由 AST 检测器生效）
        assertEquals(Collections.singletonList("go-insecure-tls"), spec.getSinkPatterns());
    }

    @Test
    void keepsQuantifierCommasInsideOnePattern() {
        // 量词里的逗号不是分隔符，其后的逗号才是
        SastRule rule = new SastRule();
        rule.setRuleName("Go custom key");
        rule.setLanguage("go");
        rule.setSeverity("HIGH");
        rule.setRuleType("CUSTOM");
        rule.setPattern("go-custom-key");
        rule.setSourcePattern("[A-Za-z0-9+/]{20,}, getParameter");
        rule.setMethodSinkPattern("os\\.Getenv\\s*\\(");

        SastRuleService ruleService = mock(SastRuleService.class);
        when(ruleService.getEnabledRulesForLanguage("go"))
                .thenReturn(Collections.singletonList(rule));

        GoDeepRuleSpec spec = new GoDeepRulePackService(ruleService)
                .buildEnabledRulePack()
                .getRules()
                .get(0);

        assertEquals(Arrays.asList("[A-Za-z0-9+/]{20,}", "getParameter"), spec.getSourcePatterns());
    }
}
