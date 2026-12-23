package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class JavaDeepRulePackServiceTest {

    @Test
    void mapsEnabledSastRulesToJavaDeepRulePack() {
        SastRule rule = new SastRule();
        rule.setId(12L);
        rule.setRuleName("SQL 注入");
        rule.setRuleDescription("SQL injection");
        rule.setRuleType("injection");
        rule.setSeverity("HIGH");
        rule.setPattern("java.sql.Statement.execute");
        rule.setCallChainLimit(20);

        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getEnabledRules()).thenReturn(Collections.singletonList(rule));

        JavaDeepRulePackService service = new JavaDeepRulePackService(sastRuleService);
        JavaDeepRulePack pack = service.buildEnabledRulePack();

        assertEquals(JavaDeepRulePackService.SCHEMA_VERSION, pack.getSchemaVersion());
        assertEquals(1, pack.getRules().size());
        assertEquals("sast:12", pack.getRules().get(0).getRuleCode());
        assertEquals("SINK_TAINT", pack.getRules().get(0).getKind());
        assertEquals("\\.getParameter\\s*\\(", pack.getRules().get(0).getSourcePatterns().get(0));
        assertEquals("java.sql.Statement.execute", pack.getRules().get(0).getSinkPatterns().get(0));
        assertEquals("PreparedStatement", pack.getRules().get(0).getSanitizerPatterns().get(4));
        assertEquals(20, pack.getRules().get(0).getOptions().get("callChainLimit"));
        assertNotNull(pack.getVersion());
    }

    @Test
    void usesJavaDeepSpecificRuleFieldsWhenPresent() {
        SastRule rule = new SastRule();
        rule.setId(13L);
        rule.setRuleName("自定义命令注入");
        rule.setRuleDescription("custom command injection");
        rule.setRuleType("command_injection");
        rule.setSeverity("HIGH");
        rule.setPattern("legacySink");
        rule.setJavaDeepSourcePatterns("[\"customSource\\\\s*\\\\(\"]");
        rule.setJavaDeepSinkPatterns("customSink\notherSink");
        rule.setJavaDeepSanitizerPatterns("safeCommand");
        rule.setJavaDeepOptionsJson("{\"maxHits\":7,\"callChainLimit\":3,"
                + "\"sinkArgumentIndices\":[1],\"sinkReceiver\":false,"
                + "\"sinkVarargStart\":2,\"securityContext\":\"COMMAND_EXECUTION\"}");
        rule.setCallChainLimit(20);

        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getEnabledRules()).thenReturn(Collections.singletonList(rule));

        JavaDeepRulePackService service = new JavaDeepRulePackService(sastRuleService);
        JavaDeepRulePack pack = service.buildEnabledRulePack();
        JavaDeepRuleSpec spec = pack.getRules().get(0);

        assertEquals("customSource\\s*\\(", spec.getSourcePatterns().get(0));
        assertEquals("customSink", spec.getSinkPatterns().get(0));
        assertEquals("otherSink", spec.getSinkPatterns().get(1));
        assertEquals("safeCommand", spec.getSanitizerPatterns().get(0));
        assertEquals(7, spec.getOptions().get("maxHits"));
        assertEquals(3, spec.getOptions().get("callChainLimit"));
        assertEquals(Collections.singletonList(1),
                spec.getOptions().get(JavaDeepRulePackService.OPTION_SINK_ARGUMENT_INDICES));
        assertEquals(Boolean.FALSE, spec.getOptions().get(JavaDeepRulePackService.OPTION_SINK_RECEIVER));
        assertEquals(2, spec.getOptions().get(JavaDeepRulePackService.OPTION_SINK_VARARG_START));
        assertEquals("COMMAND_EXECUTION",
                spec.getOptions().get(JavaDeepRulePackService.OPTION_SECURITY_CONTEXT));
    }

    @Test
    void usesStructuredSourceAndSanitizerFieldsWhenJavaDeepOverridesAreAbsent() {
        SastRule rule = new SastRule();
        rule.setId(14L);
        rule.setRuleName("路径遍历");
        rule.setRuleType("PATH_TRAVERSAL");
        rule.setSeverity("HIGH");
        rule.setPattern("java.nio.file.Files.readAllBytes.*");
        rule.setMethodSinkPattern("java\\.nio\\.file\\.Files\\.readAllBytes.*");
        rule.setSourcePattern("@PathVariable\\b");
        rule.setSanitizerPattern("normalize|toRealPath|getCanonicalPath");

        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getEnabledRules()).thenReturn(Collections.singletonList(rule));

        JavaDeepRuleSpec spec = new JavaDeepRulePackService(sastRuleService)
                .buildEnabledRulePack().getRules().get(0);

        assertEquals(Collections.singletonList("@PathVariable\\b"), spec.getSourcePatterns());
        assertEquals(Collections.singletonList("normalize|toRealPath|getCanonicalPath"),
                spec.getSanitizerPatterns());
    }

    @Test
    void keepsStructuredSourcePatternWithQuantifierCommaAsOnePattern() {
        // 「硬编码凭据检测」的 sourcePattern：量词里的逗号不是分隔符，整条正则原样下发
        SastRule rule = rule(15L, "java");
        rule.setMethodSinkPattern("(?:java\\.lang\\.String\\.<init>).*");
        rule.setSourcePattern("(?:\"[A-Za-z0-9+/]{20,}={0,2}\"|\"[A-Fa-f0-9]{32,}\")");
        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getEnabledRules()).thenReturn(Collections.singletonList(rule));

        JavaDeepRuleSpec spec = new JavaDeepRulePackService(sastRuleService)
                .buildEnabledRulePack().getRules().get(0);

        assertEquals(Collections.singletonList(rule.getSourcePattern()), spec.getSourcePatterns());
        assertDoesNotThrow(() -> java.util.regex.Pattern.compile(spec.getSourcePatterns().get(0)));
    }

    @Test
    void excludesNonJavaRulesFromEnabledRulePack() {
        SastRule legacyJava = rule(20L, null);
        SastRule javaSource = rule(21L, "java源码");
        SastRule shared = rule(22L, "all");
        SastRule go = rule(23L, "go");
        SastRule php = rule(24L, "php");

        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getEnabledRules()).thenReturn(
                Arrays.asList(legacyJava, javaSource, shared, go, php));

        JavaDeepRulePack pack = new JavaDeepRulePackService(sastRuleService).buildEnabledRulePack();

        assertEquals(3, pack.getRules().size());
        assertEquals("sast:20", pack.getRules().get(0).getRuleCode());
        assertEquals("sast:21", pack.getRules().get(1).getRuleCode());
        assertEquals("sast:22", pack.getRules().get(2).getRuleCode());
    }

    @Test
    void excludesNonJavaRuleFromPreviewPack() {
        SastRuleService sastRuleService = mock(SastRuleService.class);
        JavaDeepRulePackService service = new JavaDeepRulePackService(sastRuleService);

        JavaDeepRulePack pack = service.buildPreviewRulePack(rule(30L, "go"));

        assertEquals(0, pack.getRules().size());
    }

    @Test
    void migratesLegacyJvmDescriptorToSourceSinkPattern() {
        SastRule descriptorRule = rule(31L, "java");
        descriptorRule.setPattern("java.lang.Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;");
        SastRuleService sastRuleService = mock(SastRuleService.class);
        when(sastRuleService.getEnabledRules()).thenReturn(Collections.singletonList(descriptorRule));

        JavaDeepRuleSpec spec = new JavaDeepRulePackService(sastRuleService)
                .buildEnabledRulePack()
                .getRules()
                .get(0);

        assertEquals(Boolean.TRUE, spec.getOptions().get(JavaDeepRulePackService.OPTION_DESCRIPTOR_MIGRATED));
        assertEquals("java.lang.Runtime", spec.getOptions().get(JavaDeepRulePackService.OPTION_EXPECTED_SINK_OWNER));
        assertEquals("exec", spec.getOptions().get(JavaDeepRulePackService.OPTION_EXPECTED_SINK_METHOD));
        assertEquals("(Ljava/lang/String;)Ljava/lang/Process;",
                spec.getOptions().get(JavaDeepRulePackService.OPTION_EXPECTED_SINK_DESCRIPTOR));
        assertEquals(
                descriptorRule.getPattern(),
                spec.getOptions().get(JavaDeepRulePackService.OPTION_LEGACY_DESCRIPTOR));
        assertEquals(1, spec.getSinkPatterns().size());
        assertEquals(true, spec.getSinkPatterns().get(0).contains("getRuntime"));
    }

    private SastRule rule(Long id, String language) {
        SastRule rule = new SastRule();
        rule.setId(id);
        rule.setLanguage(language);
        rule.setRuleName("rule-" + id);
        rule.setRuleType("injection");
        rule.setSeverity("HIGH");
        rule.setPattern("sink" + id);
        return rule;
    }
}
