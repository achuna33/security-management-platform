package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRuleFieldValidator;
import com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRuleFieldValidator;
import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.same;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SastRuleServiceImplGoRuleTest {

    private SastRuleRepository repository;
    private SastRuleServiceImpl service;

    @BeforeEach
    void setUp() {
        repository = mock(SastRuleRepository.class);
        service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());
        when(repository.findByRuleName(anyString())).thenReturn(null);
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> invocation.getArgument(0));
    }

    @Test
    void createRule_builtinGoRuleKeepsLegacyBehavior() {
        SastRule rule = baseGoRule("go-ssrf");
        rule.setJavaDeepOptionsJson("{\"sinkArgumentIndices\":[1]}");

        SastRule saved = service.createRule(rule);

        assertEquals(1, saved.getRuleSchemaVersion());
        assertEquals("go-ssrf", saved.getPattern());
        assertEquals("SSRF", saved.getRuleType());
        assertNull(saved.getJavaDeepOptionsJson());
        assertNull(saved.getCallChainLimit());
    }

    @Test
    void createRule_blankPatternWithBuiltinTypeIsAutoRepaired() {
        SastRule rule = baseGoRule(null);
        rule.setRuleType("SSRF");

        SastRule saved = service.createRule(rule);

        assertEquals("go-ssrf", saved.getPattern());
        assertEquals(1, saved.getRuleSchemaVersion());
    }

    @Test
    void createRule_customGoRuleKeepsRegexFieldsAndOptions() {
        SastRule rule = baseGoRule("go-custom-gorm-raw");
        rule.setRuleType("SQL_INJECTION");
        rule.setMethodSinkPattern("(?s)\\.Raw\\s*\\(");
        rule.setSourcePattern("\\.FormValue\\s*\\(");
        rule.setSanitizerPattern("sanitize\\.Clean\\s*\\(");
        rule.setJavaDeepOptionsJson("{\"sinkArgumentIndices\":[1]}");
        rule.setCallChainLimit(5);

        SastRule saved = service.createRule(rule);

        assertEquals(2, saved.getRuleSchemaVersion());
        assertEquals("go-custom-gorm-raw", saved.getPattern());
        assertEquals("(?s)\\.Raw\\s*\\(", saved.getMethodSinkPattern());
        assertEquals("\\.FormValue\\s*\\(", saved.getSourcePattern());
        assertEquals("{\"sinkArgumentIndices\":[1]}", saved.getJavaDeepOptionsJson());
        assertNull(saved.getCallChainLimit());
        assertNull(saved.getJavaDeepSourcePatterns());
    }

    @Test
    void createRule_customGoRuleRequiresRuleCodeAndSink() {
        SastRule missingCode = baseGoRule(null);
        missingCode.setRuleType("自定义类型");
        assertThrows(IllegalArgumentException.class, () -> service.createRule(missingCode));

        SastRule missingSink = baseGoRule("go-custom-gorm-raw");
        missingSink.setRuleType("SQL_INJECTION");
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> service.createRule(missingSink));
        assertTrue(error.getMessage().contains("Method Sink"));
    }

    @Test
    void createRule_customGoRuleRejectsNonRe2Sink() {
        SastRule rule = baseGoRule("go-custom-sqli");
        rule.setRuleType("SQL_INJECTION");
        rule.setMethodSinkPattern("(?=select).*");

        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> service.createRule(rule));
        assertTrue(error.getMessage().contains("RE2"));
    }

    @Test
    void initializeDefaultGoRules_skipsCustomRulesAndRepairsBuiltinOnes() {
        SastRule custom = baseGoRule("go-custom-gorm-raw");
        custom.setRuleType("SQL_INJECTION");
        custom.setMethodSinkPattern("\\.Raw\\s*\\(");
        custom.setRuleSchemaVersion(2);
        SastRule brokenBuiltin = baseGoRule(null);
        brokenBuiltin.setRuleType("SSRF");
        when(repository.findByLanguageIgnoreCase("go"))
                .thenReturn(Arrays.asList(custom, brokenBuiltin));

        Boolean result = service.initializeDefaultGoRules();

        assertEquals(Boolean.TRUE, result);
        verify(repository, never()).save(same(custom));
        ArgumentCaptor<SastRule> captor = ArgumentCaptor.forClass(SastRule.class);
        verify(repository, atLeastOnce()).save(captor.capture());
        assertTrue(captor.getAllValues().stream().anyMatch(saved -> saved == brokenBuiltin
                && "go-ssrf".equals(saved.getPattern())));
    }

    @Test
    void initializeDefaultGoRules_upsertsAllBuiltinRulesWhenNoneExist() {
        when(repository.findByLanguageIgnoreCase("go"))
                .thenReturn(Collections.<SastRule>emptyList());

        Boolean result = service.initializeDefaultGoRules();

        assertEquals(Boolean.TRUE, result);
        ArgumentCaptor<SastRule> captor = ArgumentCaptor.forClass(SastRule.class);
        verify(repository, atLeastOnce()).save(captor.capture());
        assertEquals(20, captor.getAllValues().stream()
                .filter(saved -> saved.getPattern() != null && saved.getPattern().startsWith("go-"))
                .count());
    }

    @Test
    void getRulesByLanguage_enrichesDefaultSinkPatternForBuiltinTaintRulesOnly() {
        SastRule builtinSql = baseGoRule("go-sql-injection");
        builtinSql.setRuleType("SQL_INJECTION");
        SastRule builtinTls = baseGoRule("go-insecure-tls");
        builtinTls.setRuleType("INSECURE_TLS_CONFIG");
        SastRule custom = baseGoRule("go-custom-gorm-raw");
        custom.setMethodSinkPattern("\\.Raw\\s*\\(");
        when(repository.findForManagementByLanguage("go"))
                .thenReturn(Arrays.asList(builtinSql, builtinTls, custom));

        java.util.List<SastRule> rules = service.getRulesByLanguage("go");

        org.junit.jupiter.api.Assertions.assertNotNull(rules.get(0).getDefaultSinkPattern());
        org.junit.jupiter.api.Assertions.assertTrue(rules.get(0).getDefaultSinkPattern().contains("Query"));
        org.junit.jupiter.api.Assertions.assertNull(rules.get(1).getDefaultSinkPattern());
        org.junit.jupiter.api.Assertions.assertNull(rules.get(2).getDefaultSinkPattern());
    }

    private SastRule baseGoRule(String pattern) {
        SastRule rule = new SastRule();
        rule.setRuleName("测试规则-" + pattern);
        rule.setLanguage("go");
        rule.setRuleType("SSRF");
        rule.setSeverity("HIGH");
        rule.setPattern(pattern);
        return rule;
    }
}
