package com.codeaudit.code_audit_backend.analysis.rule;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/**
 * CLI 内置默认规则包同步门禁：
 * java-analysis-worker 打包的 cli-default-rulepack.json 必须与
 * DefaultSastRuleCatalog 经 JavaDeepRulePackService 生产映射后的规则包一致，
 * 防止出厂规则漂移后 CLI 与平台扫描结果不一致。
 *
 * 规则目录或映射逻辑变更后重新生成：
 *   mvn -pl backend-scan-orch test -Dtest=DefaultJavaDeepRulePackSyncTest -Dcli.rulepack.regen=true
 */
class DefaultJavaDeepRulePackSyncTest {

    /** 相对模块 basedir（AICodeaudit/backend-scan-orch）指向 worker 资源。 */
    private static final Path BUNDLED_RULE_PACK =
            Paths.get("..", "java-analysis-worker", "src", "main", "resources", "cli-default-rulepack.json");

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void workerBundledRulePackMatchesCatalog() throws Exception {
        String expected = MAPPER.writerWithDefaultPrettyPrinter()
                .writeValueAsString(buildCatalogRulePack()) + "\n";

        if (Boolean.getBoolean("cli.rulepack.regen")) {
            Files.write(BUNDLED_RULE_PACK, expected.getBytes(StandardCharsets.UTF_8));
            return;
        }

        assertTrue(Files.exists(BUNDLED_RULE_PACK),
                "缺少 " + BUNDLED_RULE_PACK + "；请先运行本测试并附加 -Dcli.rulepack.regen=true 生成");
        String actual = new String(Files.readAllBytes(BUNDLED_RULE_PACK), StandardCharsets.UTF_8);
        assertEquals(expected, actual,
                "cli-default-rulepack.json 与 DefaultSastRuleCatalog 不同步；请运行: "
                        + "mvn -pl backend-scan-orch test -Dtest=DefaultJavaDeepRulePackSyncTest -Dcli.rulepack.regen=true");
    }

    @Test
    void everyPatternInCatalogRulePackCompiles() {
        // worker 加载规则时逐条编译，编译失败的模式被丢弃并记 INVALID_RULE_PATTERN；
        // 出厂规则包里不允许有这样的模式（「硬编码凭据检测」的 source 曾被切成 4 段非法正则）
        JavaDeepRulePack pack = buildCatalogRulePack();

        assertFalse(pack.getRules().isEmpty());
        for (JavaDeepRuleSpec rule : pack.getRules()) {
            assertCompile(rule.getName() + " source", rule.getSourcePatterns());
            assertCompile(rule.getName() + " sink", rule.getSinkPatterns());
            assertCompile(rule.getName() + " sanitizer", rule.getSanitizerPatterns());
        }
    }

    private static void assertCompile(String label, List<String> patterns) {
        for (String pattern : patterns) {
            try {
                Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);
            } catch (PatternSyntaxException e) {
                fail(label + " 模式无法编译: " + pattern + " (" + e.getDescription() + ")");
            }
        }
    }

    private JavaDeepRulePack buildCatalogRulePack() {
        JavaDeepRulePackService service = new JavaDeepRulePackService(new CatalogOnlyRuleService());
        JavaDeepRulePack pack = service.buildEnabledRulePack();
        enrichSinkPatternsWithTextPatterns(pack);
        return pack;
    }

    /**
     * CLI 专用补充：worker 的 sink 匹配对象是源码行文本，而目录 methodSinkPattern 是
     * 全限定形态（供 CPG/compat 引擎使用），纯限定名在 worker 侧永不命中。
     * 目录每条规则同时携带文本级 sourceCodePattern（内置引擎文本检测所用），
     * 这里把它并入 sinkPatterns 首位，使 CLI 默认包与平台内置引擎保持同等检测能力；
     * 全限定模式保留兜底（文本不匹配、无副作用）。
     */
    private void enrichSinkPatternsWithTextPatterns(JavaDeepRulePack pack) {
        if (pack == null || pack.getRules() == null) {
            return;
        }
        for (JavaDeepRuleSpec spec : pack.getRules()) {
            DefaultSastRuleCatalog.Definition definition = DefaultSastRuleCatalog.findByName(spec.getName());
            if (definition == null) {
                continue;
            }
            String textPattern = definition.getSourceCodePattern();
            if (textPattern == null || textPattern.trim().isEmpty()) {
                continue;
            }
            List<String> sinkPatterns = spec.getSinkPatterns() == null
                    ? new ArrayList<String>()
                    : new ArrayList<String>(spec.getSinkPatterns());
            String trimmed = textPattern.trim();
            if (!sinkPatterns.contains(trimmed)) {
                sinkPatterns.add(0, trimmed);
            }
            spec.setSinkPatterns(sinkPatterns);
        }
    }

    /** 仅返回出厂目录规则的桩实现（免 DB）。 */
    private static final class CatalogOnlyRuleService implements SastRuleService {

        @Override
        public List<SastRule> getEnabledRules() {
            List<SastRule> rules = new ArrayList<SastRule>();
            for (DefaultSastRuleCatalog.Definition definition : DefaultSastRuleCatalog.definitions()) {
                rules.add(definition.newRule());
            }
            return rules;
        }

        @Override
        public List<SastRule> getAllRules() {
            return getEnabledRules();
        }

        @Override
        public SastRule getRuleById(Long id) {
            return null;
        }

        @Override
        public SastRule getRuleByRuleName(String ruleName) {
            return DefaultSastRuleCatalog.findByName(ruleName) != null
                    ? DefaultSastRuleCatalog.findByName(ruleName).newRule()
                    : null;
        }

        @Override
        public List<SastRule> getRulesByRuleType(String ruleType) {
            return Collections.emptyList();
        }

        @Override
        public List<SastRule> getRulesByLanguage(String language) {
            return Collections.emptyList();
        }

        @Override
        public List<SastRule> getRulesBySeverity(String severity) {
            return Collections.emptyList();
        }

        @Override
        public List<SastRule> getEnabledRulesForLanguage(String language) {
            return getEnabledRules();
        }

        @Override
        public SastRule createRule(SastRule rule) {
            throw new UnsupportedOperationException();
        }

        @Override
        public SastRule updateRule(Long id, SastRule rule) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void deleteRule(Long id) {
            throw new UnsupportedOperationException();
        }

        @Override
        public SastRule toggleRuleStatus(Long id, boolean enabled) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean batchToggleRuleStatus(List<Long> ruleIds, boolean enabled) {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean initializeDefaultRules() {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean initializeDefaultGoRules() {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean initializeDefaultJavascriptRules() {
            throw new UnsupportedOperationException();
        }

        @Override
        public boolean initializeDefaultCsharpRules() {
            throw new UnsupportedOperationException();
        }
    }
}
