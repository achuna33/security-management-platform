package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpSastRuleConfigMigration;
import com.codeaudit.code_audit_backend.analysis.node.NodeSastRuleConfigMigration;
import com.codeaudit.code_audit_backend.analysis.rule.DefaultSastRuleCatalog;
import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRuleFieldValidator;
import com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRuleFieldValidator;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SastRuleServiceImplTest {

    @Test
    void enabledRulesForJavaAreFilteredByLanguageAndStatusInRepository() {
        List<String> compatibleLanguages = LanguageCodes.compatibleRuleLanguages("Java bytecode");
        assertTrue(compatibleLanguages.contains("java"));
        assertTrue(compatibleLanguages.contains("java source"));
        assertTrue(compatibleLanguages.contains("java字节码"));
        assertTrue(compatibleLanguages.contains("all"));
        assertFalse(compatibleLanguages.contains("go"));
        assertFalse(compatibleLanguages.contains("php"));

        SastRule javaRule = new SastRule();
        javaRule.setId(1L);
        javaRule.setLanguage("java");
        SastRule sharedRule = new SastRule();
        sharedRule.setId(2L);
        sharedRule.setLanguage("all");

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findEnabledByLanguages(compatibleLanguages))
                .thenReturn(java.util.Arrays.asList(javaRule, sharedRule));

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);

        List<SastRule> rules = service.getEnabledRulesForLanguage("Java bytecode");

        assertEquals(java.util.Arrays.asList(javaRule, sharedRule), rules);
        verify(repository).findEnabledByLanguages(compatibleLanguages);
        verify(repository, never()).findByEnabledTrue();
    }

    @Test
    void updateRulePreservesPatternInnerWhitespaceAndNormalizesJavaDeepFields() {
        SastRule existing = new SastRule();
        existing.setId(42L);
        existing.setRuleName("旧规则");
        existing.setPattern("old");

        SastRule update = new SastRule();
        update.setRuleName("命令执行");
        update.setRuleDescription("desc");
        update.setSeverity("HIGH");
        update.setRuleType("command_injection");
        update.setPattern("  Runtime\\.getRuntime\\(\\) \\.exec  ");
        update.setMethodSinkPattern("  java\\.lang\\.Runtime\\.exec.*  ");
        update.setJavaDeepSourcePatterns("   ");
        update.setJavaDeepSinkPatterns("  Runtime\\.getRuntime\\(\\) \\.exec  ");
        update.setJavaDeepSanitizerPatterns("\n safeCommand \n");
        update.setJavaDeepOptionsJson("  {\"callChainLimit\":3}  ");
        update.setCallChainLimit(-1);
        update.setEnabled(true);

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findById(42L)).thenReturn(Optional.of(existing));
        when(repository.findByRuleName("命令执行")).thenReturn(null);
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> invocation.getArgument(0));

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        SastRule saved = service.updateRule(42L, update);

        assertEquals("java\\.lang\\.Runtime\\.exec.*", saved.getPattern());
        assertEquals("java\\.lang\\.Runtime\\.exec.*", saved.getMethodSinkPattern());
        assertNull(saved.getJavaDeepSourcePatterns());
        assertEquals("Runtime\\.getRuntime\\(\\) \\.exec", saved.getJavaDeepSinkPatterns());
        assertEquals("safeCommand", saved.getJavaDeepSanitizerPatterns());
        assertEquals("{\"callChainLimit\":3}", saved.getJavaDeepOptionsJson());
        assertNull(saved.getCallChainLimit());
    }

    @Test
    void createRuleRejectsInvalidJavaDeepOptionsJson() {
        SastRule rule = new SastRule();
        rule.setRuleName("坏配置");
        rule.setPattern("Runtime\\.exec");
        rule.setJavaDeepOptionsJson("[1,2]");

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName("坏配置")).thenReturn(null);

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        assertThrows(IllegalArgumentException.class, () -> service.createRule(rule));
    }

    @Test
    void createJavaRuleAllowsRegexPatternStartingWithBracket() {
        SastRule rule = new SastRule();
        rule.setRuleName("字符类正则");
        rule.setLanguage("java");
        rule.setRuleType("command_injection");
        rule.setSeverity("HIGH");
        rule.setPattern("Runtime\\.exec");
        rule.setJavaDeepSinkPatterns("[Rr]untime\\.exec");

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName("字符类正则")).thenReturn(null);
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> invocation.getArgument(0));

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        SastRule saved = service.createRule(rule);

        assertEquals("[Rr]untime\\.exec", saved.getJavaDeepSinkPatterns());
        assertEquals("java", saved.getLanguage());
    }

    @Test
    void createEnabledJavaSourceTextRuleRequiresExplicitMethodSink() {
        SastRule rule = new SastRule();
        rule.setRuleName("源码 SQL 正则");
        rule.setLanguage("java");
        rule.setRuleType("injection");
        rule.setSeverity("HIGH");
        rule.setPattern("SELECT.*FROM.*WHERE");
        rule.setEnabled(true);

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName(rule.getRuleName())).thenReturn(null);
        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        assertThrows(IllegalArgumentException.class, () -> service.createRule(rule));
        verify(repository, never()).save(any(SastRule.class));
    }

    @Test
    void createJavaRuleRejectsInvalidStructuredRegex() {
        SastRule rule = new SastRule();
        rule.setRuleName("非法 Sink");
        rule.setLanguage("java");
        rule.setRuleType("injection");
        rule.setSeverity("HIGH");
        rule.setPattern("[");
        rule.setMethodSinkPattern("[");
        rule.setEnabled(true);

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName(rule.getRuleName())).thenReturn(null);
        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        assertThrows(IllegalArgumentException.class, () -> service.createRule(rule));
        verify(repository, never()).save(any(SastRule.class));
    }

    @Test
    void createGoRuleRejectsMalformedCustomRuleCode() {
        SastRule rule = new SastRule();
        rule.setRuleName("错误Go规则");
        rule.setLanguage("go");
        rule.setRuleType("CUSTOM_GO_RULE");
        rule.setSeverity("HIGH");
        rule.setPattern("Runtime\\.getRuntime\\(\\)\\.exec");
        rule.setMethodSinkPattern("\\.Exec\\s*\\(");

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName("错误Go规则")).thenReturn(null);

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> service.createRule(rule));
        assertTrue(ex.getMessage().contains("Go自定义规则代码格式"));
    }

    @Test
    void createGoRuleRepairsKnownTypeWhenPatternMissing() {
        SastRule rule = new SastRule();
        rule.setRuleName("Go SSRF自定义说明");
        rule.setLanguage("golang");
        rule.setRuleType("SSRF");
        rule.setSeverity("CRITICAL");
        rule.setPattern(null);
        rule.setJavaDeepSinkPatterns("http\\.Get\\(");
        rule.setSourcePattern("c\\.QueryParam\\s*\\(");
        rule.setMethodSinkPattern("client\\.Do\\s*\\(");
        rule.setSanitizerPattern("validateOutboundURL\\s*\\(");

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName("Go SSRF自定义说明")).thenReturn(null);
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> invocation.getArgument(0));

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        SastRule saved = service.createRule(rule);

        assertEquals("go", saved.getLanguage());
        assertEquals("SSRF", saved.getRuleType());
        assertEquals("go-ssrf", saved.getPattern());
        assertEquals("CRITICAL", saved.getSeverity());
        assertNull(saved.getJavaDeepSinkPatterns());
        assertEquals("c\\.QueryParam\\s*\\(", saved.getSourcePattern());
        assertEquals("client\\.Do\\s*\\(", saved.getMethodSinkPattern());
        assertEquals("validateOutboundURL\\s*\\(", saved.getSanitizerPattern());
    }

    @Test
    void updateRuleDefaultsBlankLanguageToJava() {
        SastRule existing = new SastRule();
        existing.setId(7L);
        existing.setRuleName("旧规则");
        existing.setLanguage("go");

        SastRule update = new SastRule();
        update.setRuleName("新规则");
        update.setRuleDescription("desc");
        update.setSeverity("HIGH");
        update.setRuleType("SSRF");
        update.setPattern("java.net.URL.openConnection");
        update.setMethodSinkPattern("java\\.net\\.URL\\.openConnection.*");
        update.setLanguage(" ");
        update.setEnabled(true);

        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findById(7L)).thenReturn(Optional.of(existing));
        when(repository.findByRuleName("新规则")).thenReturn(null);
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> invocation.getArgument(0));

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        SastRule saved = service.updateRule(7L, update);

        assertEquals("java", saved.getLanguage());
    }

    @Test
    void initializeDefaultGoRulesCreatesGoCatalog() {
        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByLanguageIgnoreCase("go")).thenReturn(Collections.emptyList());
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> invocation.getArgument(0));

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        assertTrue(service.initializeDefaultGoRules());
        verify(repository, times(20)).save(any(SastRule.class));
    }

    @Test
    void initializeDefaultJavaRulesCreatesStructuredCatalogForFreshDatabase() {
        List<SastRule> savedRules = new ArrayList<SastRule>();
        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName(any(String.class))).thenReturn(null);
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> {
            SastRule saved = invocation.getArgument(0);
            savedRules.add(saved);
            return saved;
        });

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        assertTrue(service.initializeDefaultRules());
        assertEquals(DefaultSastRuleCatalog.definitions().size(), savedRules.size());
        for (SastRule rule : savedRules) {
            assertEquals("java", rule.getLanguage());
            assertEquals(Integer.valueOf(3), rule.getRuleSchemaVersion());
            assertEquals(rule.getMethodSinkPattern(), rule.getPattern());
            assertTrue(rule.getSourceCodePattern() != null && !rule.getSourceCodePattern().isEmpty());
            Pattern.compile(rule.getMethodSinkPattern());
            Pattern.compile(rule.getSourcePattern());
            Pattern.compile(rule.getSanitizerPattern());
            Pattern.compile(rule.getSourceCodePattern());
        }
    }

    @Test
    void initializeDefaultGoRulesRepairsExistingBadPatternAndPreservesEnabled() {
        SastRule existing = new SastRule();
        existing.setId(9L);
        existing.setRuleName("Go SSRF检测");
        existing.setLanguage("go");
        existing.setRuleType("SSRF");
        existing.setSeverity("LOW");
        existing.setPattern("http\\.Get\\(");
        existing.setSourcePattern("c\\.QueryParam\\s*\\(");
        existing.setMethodSinkPattern("client\\.Do\\s*\\(");
        existing.setSanitizerPattern("validateOutboundURL\\s*\\(");
        existing.setEnabled(false);

        List<SastRule> savedRules = new ArrayList<>();
        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByLanguageIgnoreCase("go")).thenReturn(Collections.singletonList(existing));
        when(repository.findByRuleName("Go SSRF检测")).thenReturn(existing);
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> {
            SastRule saved = invocation.getArgument(0);
            savedRules.add(saved);
            return saved;
        });

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);
        ReflectionTestUtils.setField(service, "javaDeepRuleFieldValidator", new JavaDeepRuleFieldValidator());
        ReflectionTestUtils.setField(service, "goDeepRuleFieldValidator", new GoDeepRuleFieldValidator());

        assertTrue(service.initializeDefaultGoRules());
        assertTrue(savedRules.stream().anyMatch(rule ->
                "Go SSRF检测".equals(rule.getRuleName())
                        && "go-ssrf".equals(rule.getPattern())
                        && "HIGH".equals(rule.getSeverity())
                        && "c\\.QueryParam\\s*\\(".equals(rule.getSourcePattern())
                        && "client\\.Do\\s*\\(".equals(rule.getMethodSinkPattern())
                        && "validateOutboundURL\\s*\\(".equals(rule.getSanitizerPattern())
                        && !rule.isEnabled()));
    }

    @Test
    void initializeDefaultJavascriptRulesInsertsNodeSeedsAndSkipsExisting() {
        SastRule existing = new SastRule();
        existing.setRuleName("js-ssrf");
        existing.setLanguage("javascript");
        existing.setEnabled(false);

        List<SastRule> savedRules = new ArrayList<SastRule>();
        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName(any(String.class))).thenAnswer(invocation -> {
            String name = invocation.getArgument(0);
            return "js-ssrf".equals(name) ? existing : null;
        });
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> {
            SastRule saved = invocation.getArgument(0);
            savedRules.add(saved);
            return saved;
        });

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);

        assertTrue(service.initializeDefaultJavascriptRules());
        assertEquals(NodeSastRuleConfigMigration.NODE_RULES.size() - 1, savedRules.size());
        for (SastRule rule : savedRules) {
            assertEquals("javascript", rule.getLanguage());
            assertTrue(rule.isEnabled());
            assertEquals(rule.getPattern(), rule.getRuleDescription());
        }
        verify(repository, never()).save(existing);
    }

    @Test
    void initializeDefaultCsharpRulesInsertsCsharpSeeds() {
        List<SastRule> savedRules = new ArrayList<SastRule>();
        SastRuleRepository repository = mock(SastRuleRepository.class);
        when(repository.findByRuleName(any(String.class))).thenReturn(null);
        when(repository.save(any(SastRule.class))).thenAnswer(invocation -> {
            SastRule saved = invocation.getArgument(0);
            savedRules.add(saved);
            return saved;
        });

        SastRuleServiceImpl service = new SastRuleServiceImpl();
        ReflectionTestUtils.setField(service, "sastRuleRepository", repository);

        assertTrue(service.initializeDefaultCsharpRules());
        assertEquals(CsharpSastRuleConfigMigration.CSHARP_RULES.size(), savedRules.size());
        assertTrue(savedRules.stream().anyMatch(rule ->
                "csharp-sql-injection".equals(rule.getRuleName())
                        && "csharp".equals(rule.getLanguage())
                        && "SQL_INJECTION".equals(rule.getRuleType())));
        assertTrue(savedRules.stream().anyMatch(rule -> "asp-xss".equals(rule.getRuleName())));
    }
}
