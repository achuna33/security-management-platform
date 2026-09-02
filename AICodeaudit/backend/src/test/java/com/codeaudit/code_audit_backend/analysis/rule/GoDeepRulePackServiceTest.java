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
}
