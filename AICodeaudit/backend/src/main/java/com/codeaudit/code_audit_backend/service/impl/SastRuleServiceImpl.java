package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpSastRuleConfigMigration;
import com.codeaudit.code_audit_backend.analysis.node.NodeSastRuleConfigMigration;
import com.codeaudit.code_audit_backend.analysis.rule.DefaultSastRuleCatalog;
import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRuleCatalog;
import com.codeaudit.code_audit_backend.analysis.rule.GoDeepRuleFieldValidator;
import com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRuleFieldValidator;
import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityTypeRepository;
import com.codeaudit.code_audit_backend.service.SastRuleService;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.List;
import java.util.Optional;

@Service
public class SastRuleServiceImpl implements SastRuleService {

    private static final Logger log = LoggerFactory.getLogger(SastRuleServiceImpl.class);

    @Autowired
    private SastRuleRepository sastRuleRepository;

    @Autowired
    private JavaDeepRuleFieldValidator javaDeepRuleFieldValidator;

    @Autowired
    private GoDeepRuleFieldValidator goDeepRuleFieldValidator;

    @Autowired
    private SastRuleSchemaValidator sastRuleSchemaValidator = new SastRuleSchemaValidator();

    @Autowired(required = false)
    private VulnerabilityTypeRepository vulnerabilityTypeRepository;

    @Override
    public List<SastRule> getAllRules() {
        return sastRuleRepository.findAll();
    }

    @Override
    public SastRule getRuleById(Long id) {
        Optional<SastRule> optionalRule = sastRuleRepository.findById(id);
        return optionalRule.orElse(null);
    }

    @Override
    public SastRule getRuleByRuleName(String ruleName) {
        return sastRuleRepository.findByRuleName(ruleName);
    }

    @Override
    public List<SastRule> getRulesByRuleType(String ruleType) {
        return sastRuleRepository.findByRuleType(ruleType);
    }

    @Override
    public List<SastRule> getRulesByLanguage(String language) {
        String normalized = normalizeLanguage(language);
        List<SastRule> rules = sastRuleRepository.findForManagementByLanguage(normalized);
        enrichGoRuleDefaultSink(rules, normalized);
        return rules;
    }

    /**
     * 管理列表展示用：内置 Go 检测器未显式配置 Method Sink 时，
     * 填充引擎实际生效的默认 Sink 正则（模式类检测器无默认 Sink，保持为空由前端提示）。
     */
    private void enrichGoRuleDefaultSink(List<SastRule> rules, String language) {
        if (!"go".equals(language) || rules == null) {
            return;
        }
        for (SastRule rule : rules) {
            if (!GoDeepRuleCatalog.isBuiltinPattern(rule.getPattern())) {
                continue;
            }
            if (StringUtils.hasText(rule.getMethodSinkPattern())) {
                continue;
            }
            List<String> defaults = GoDeepRuleCatalog.defaultSinkPatterns(rule.getPattern(), rule.getRuleType());
            if (!defaults.isEmpty()) {
                rule.setDefaultSinkPattern(String.join("\n", defaults));
            }
        }
    }

    @Override
    public List<SastRule> getRulesBySeverity(String severity) {
        return sastRuleRepository.findBySeverity(severity);
    }

    @Override
    public List<SastRule> getEnabledRules() {
        return sastRuleRepository.findByEnabledTrue();
    }

    @Override
    public List<SastRule> getEnabledRulesForLanguage(String language) {
        return sastRuleRepository.findEnabledByLanguages(LanguageCodes.compatibleRuleLanguages(language));
    }

    @Override
    public SastRule createRule(SastRule rule) {
        // 检查规则名称是否已存在
        if (sastRuleRepository.findByRuleName(rule.getRuleName()) != null) {
            throw new IllegalArgumentException("规则名称已存在");
        }
        rule.setLanguage(normalizeLanguage(rule.getLanguage()));
        rule.setCallChainLimit(normalizeCallChainLimit(rule.getCallChainLimit()));
        rule.setRuleType(normalizeAndValidateRuleType(rule.getRuleType(), null));
        normalizeJavaDeepFields(rule);
        normalizeGoRule(rule);
        sastRuleSchemaValidator.prepareForWrite(rule);
        javaDeepRuleFieldValidator.validate(rule);
        goDeepRuleFieldValidator.validate(rule);
        return sastRuleRepository.save(rule);
    }

    @Override
    public SastRule updateRule(Long id, SastRule rule) {
        Optional<SastRule> optionalRule = sastRuleRepository.findById(id);
        if (optionalRule.isPresent()) {
            SastRule existingRule = optionalRule.get();
            
            // 检查规则名称是否已被其他规则使用
            SastRule existingByName = sastRuleRepository.findByRuleName(rule.getRuleName());
            if (existingByName != null && !existingByName.getId().equals(id)) {
                throw new IllegalArgumentException("规则名称已存在");
            }
            
            // 更新规则属性
            existingRule.setRuleName(rule.getRuleName());
            existingRule.setRuleDescription(rule.getRuleDescription());
            existingRule.setLanguage(normalizeLanguage(rule.getLanguage()));
            existingRule.setSeverity(rule.getSeverity());
            existingRule.setRuleType(normalizeAndValidateRuleType(rule.getRuleType(), existingRule.getRuleType()));
            existingRule.setPattern(rule.getPattern() == null ? "" : rule.getPattern().trim());
            existingRule.setMethodSinkPattern(rule.getMethodSinkPattern());
            existingRule.setSourcePattern(rule.getSourcePattern());
            existingRule.setSanitizerPattern(rule.getSanitizerPattern());
            existingRule.setSourceCodePattern(rule.getSourceCodePattern());
            // null=回传载荷不含该字段（规则中心 UI 编辑）：保留库中原值，不把 TRUE 冲回 FALSE
            existingRule.setSourceRequired(rule.getSourceRequired() != null
                    ? rule.getSourceRequired() : existingRule.getSourceRequired());
            existingRule.setRuleSchemaVersion(rule.getRuleSchemaVersion());
            existingRule.setCallChainLimit(normalizeCallChainLimit(rule.getCallChainLimit()));
            existingRule.setJavaDeepSourcePatterns(trimToNull(rule.getJavaDeepSourcePatterns()));
            existingRule.setJavaDeepSinkPatterns(trimToNull(rule.getJavaDeepSinkPatterns()));
            existingRule.setJavaDeepSanitizerPatterns(trimToNull(rule.getJavaDeepSanitizerPatterns()));
            existingRule.setJavaDeepOptionsJson(trimToNull(rule.getJavaDeepOptionsJson()));
            existingRule.setEnabled(rule.isEnabled());
            normalizeGoRule(existingRule);
            sastRuleSchemaValidator.prepareForWrite(existingRule);
            javaDeepRuleFieldValidator.validate(existingRule);
            goDeepRuleFieldValidator.validate(existingRule);

            return sastRuleRepository.save(existingRule);
        }
        return null;
    }

    @Override
    public void deleteRule(Long id) {
        sastRuleRepository.deleteById(id);
    }

    @Override
    public SastRule toggleRuleStatus(Long id, boolean enabled) {
        Optional<SastRule> optionalRule = sastRuleRepository.findById(id);
        if (optionalRule.isPresent()) {
            SastRule rule = optionalRule.get();
            rule.setEnabled(enabled);
            if (enabled) {
                sastRuleSchemaValidator.prepareForWrite(rule);
                javaDeepRuleFieldValidator.validate(rule);
                goDeepRuleFieldValidator.validate(rule);
            }
            return sastRuleRepository.save(rule);
        }
        return null;
    }

    @Override
    public boolean batchToggleRuleStatus(List<Long> ruleIds, boolean enabled) {
        try {
            for (Long id : ruleIds) {
                Optional<SastRule> optionalRule = sastRuleRepository.findById(id);
                if (optionalRule.isPresent()) {
                    SastRule rule = optionalRule.get();
                    rule.setEnabled(enabled);
                    if (enabled) {
                        sastRuleSchemaValidator.prepareForWrite(rule);
                        javaDeepRuleFieldValidator.validate(rule);
                        goDeepRuleFieldValidator.validate(rule);
                    }
                    sastRuleRepository.save(rule);
                }
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    @Override
    public boolean initializeDefaultRules() {
        try {
            for (DefaultSastRuleCatalog.Definition definition : DefaultSastRuleCatalog.definitions()) {
                SastRule existing = sastRuleRepository.findByRuleName(definition.getRuleName());
                if (existing == null) {
                    SastRule created = definition.newRule();
                    sastRuleSchemaValidator.prepareForWrite(created);
                    javaDeepRuleFieldValidator.validate(created);
                    sastRuleRepository.save(created);
                    continue;
                }
                boolean managedDefault = DefaultSastRuleCatalog.isManagedDefault(existing, definition);
                if (!managedDefault) {
                    log.warn("保留同名自定义规则，未静默覆盖默认定义: ruleName={}, pattern={}",
                            existing.getRuleName(), existing.getPattern());
                    continue;
                }
                boolean enabled = existing.isEnabled();
                definition.applyTo(existing);
                existing.setEnabled(enabled);
                sastRuleSchemaValidator.prepareForWrite(existing);
                javaDeepRuleFieldValidator.validate(existing);
                sastRuleRepository.save(existing);
            }

            log.info("默认SAST规则初始化完成");
            return true;
        } catch (Exception e) {
            log.error("默认SAST规则初始化失败", e);
            return false;
        }
    }

    @Override
    public boolean initializeDefaultGoRules() {
        try {
            for (SastRule existing : sastRuleRepository.findByLanguageIgnoreCase("go")) {
                if (isCustomGoRule(existing)) {
                    log.info("跳过自定义Go规则: ruleName={}, pattern={}",
                            existing.getRuleName(), existing.getPattern());
                    continue;
                }
                try {
                    existing.setLanguage("go");
                    normalizeGoRule(existing);
                    sastRuleRepository.save(existing);
                } catch (IllegalArgumentException e) {
                    log.warn("跳过无法自动修复的Go SAST规则: ruleName={}, pattern={}, reason={}",
                            existing.getRuleName(), existing.getPattern(), e.getMessage());
                }
            }
            for (GoDeepRuleCatalog.Definition definition : GoDeepRuleCatalog.definitions()) {
                upsertGoRule(definition);
            }
            log.info("默认Go SAST规则初始化完成");
            return true;
        } catch (Exception e) {
            log.error("默认Go SAST规则初始化失败", e);
            return false;
        }
    }

    @Override
    public boolean initializeDefaultJavascriptRules() {
        return initializeEngineSeedRules("javascript", NodeSastRuleConfigMigration.NODE_RULES);
    }

    @Override
    public boolean initializeDefaultCsharpRules() {
        return initializeEngineSeedRules("csharp", CsharpSastRuleConfigMigration.CSHARP_RULES);
    }

    /**
     * 按 rule_name 幂等插入引擎种子；已存在的行不覆盖（保留启停与描述）。
     */
    private boolean initializeEngineSeedRules(String language, java.util.List<String[]> seeds) {
        try {
            int inserted = 0;
            for (String[] seed : seeds) {
                if (seed == null || seed.length < 5) {
                    continue;
                }
                if (sastRuleRepository.findByRuleName(seed[0]) != null) {
                    continue;
                }
                SastRule rule = new SastRule();
                rule.setRuleName(seed[0]);
                rule.setRuleDescription(seed[4]);
                rule.setLanguage(language);
                rule.setSeverity(seed[1]);
                rule.setRuleType(seed[3]);
                rule.setPattern(seed[4]);
                rule.setEnabled(true);
                sastRuleSchemaValidator.prepareForWrite(rule);
                sastRuleRepository.save(rule);
                inserted++;
            }
            log.info("默认{} SAST规则初始化完成 新增={} 总量={}", language, inserted, seeds.size());
            return true;
        } catch (Exception e) {
            log.error("默认{} SAST规则初始化失败", language, e);
            return false;
        }
    }

    private void upsertGoRule(GoDeepRuleCatalog.Definition definition) {
        SastRule rule = sastRuleRepository.findByRuleName(definition.getRuleName());
        boolean enabled = true;
        if (rule == null) {
            rule = new SastRule();
        } else {
            enabled = rule.isEnabled();
        }
        rule.setRuleName(definition.getRuleName());
        rule.setLanguage("go");
        rule.setRuleType(definition.getRuleType());
        rule.setSeverity(definition.getSeverity());
        rule.setPattern(definition.getPattern());
        rule.setRuleDescription(definition.getDescription());
        rule.setCallChainLimit(null);
        rule.setJavaDeepSourcePatterns(null);
        rule.setJavaDeepSinkPatterns(null);
        rule.setJavaDeepSanitizerPatterns(null);
        rule.setJavaDeepOptionsJson(null);
        rule.setRuleSchemaVersion(1);
        rule.setEnabled(enabled);
        sastRuleRepository.save(rule);
    }

    static Integer normalizeCallChainLimit(Integer limit) {
        if (limit == null || limit.intValue() <= 0) {
            return null;
        }
        return limit;
    }

    private void normalizeJavaDeepFields(SastRule rule) {
        if (rule == null) {
            return;
        }
        rule.setJavaDeepSourcePatterns(trimToNull(rule.getJavaDeepSourcePatterns()));
        rule.setJavaDeepSinkPatterns(trimToNull(rule.getJavaDeepSinkPatterns()));
        rule.setJavaDeepSanitizerPatterns(trimToNull(rule.getJavaDeepSanitizerPatterns()));
        rule.setJavaDeepOptionsJson(trimToNull(rule.getJavaDeepOptionsJson()));
    }

    private String normalizeAndValidateRuleType(String ruleType, String previousType) {
        return com.codeaudit.code_audit_backend.service.RuleTypeNormalizer.normalizeAndValidate(
                ruleType, previousType, vulnerabilityTypeRepository);
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private String normalizeLanguage(String language) {
        return LanguageCodes.normalize(language);
    }

    /**
     * Go 规则双模式收敛：
     * pattern 命中内置键（或缺键但类型可识别）→ 内置检测器模式（schema v1，沿用旧行为）；
     * 其余 → 自定义污点规则模式（schema v2，保留正则与高级选项字段）。
     */
    private void normalizeGoRule(SastRule rule) {
        if (rule == null || !"go".equals(normalizeLanguage(rule.getLanguage()))) {
            return;
        }
        rule.setLanguage("go");
        String pattern = trimToNull(rule.getPattern());
        GoDeepRuleCatalog.Definition definition = pattern == null
                ? null : GoDeepRuleCatalog.findByPattern(pattern);
        if (definition == null && pattern == null) {
            // 仅当规则键缺失时按类型回填内置键（兼容旧客户端提交）；
            // 存在自定义规则键时不按类型劫持。
            definition = GoDeepRuleCatalog.findByRuleType(rule.getRuleType());
            if (definition != null) {
                log.info("自动修复Go规则键: ruleName={}, newPattern={}",
                        rule.getRuleName(), definition.getPattern());
            }
        }
        if (definition != null) {
            normalizeBuiltinGoRule(rule, definition);
            return;
        }
        normalizeCustomGoRule(rule, pattern);
    }

    private void normalizeBuiltinGoRule(SastRule rule, GoDeepRuleCatalog.Definition definition) {
        rule.setPattern(definition.getPattern());
        rule.setRuleType(definition.getRuleType());
        if (!StringUtils.hasText(rule.getSeverity())) {
            rule.setSeverity(definition.getSeverity());
        }
        if (!StringUtils.hasText(rule.getRuleDescription())) {
            rule.setRuleDescription(definition.getDescription());
        }
        rule.setCallChainLimit(null);
        rule.setJavaDeepSourcePatterns(null);
        rule.setJavaDeepSinkPatterns(null);
        rule.setJavaDeepSanitizerPatterns(null);
        rule.setJavaDeepOptionsJson(null);
        rule.setMethodSinkPattern(trimToNull(rule.getMethodSinkPattern()));
        rule.setSourcePattern(trimToNull(rule.getSourcePattern()));
        rule.setSanitizerPattern(trimToNull(rule.getSanitizerPattern()));
        rule.setSourceCodePattern(trimToNull(rule.getSourceCodePattern()));
        rule.setRuleSchemaVersion(1);
    }

    private void normalizeCustomGoRule(SastRule rule, String pattern) {
        // pattern 为空且类型无法识别为内置时，交由 GoDeepRuleFieldValidator 给出明确报错
        rule.setCallChainLimit(null);
        rule.setJavaDeepSourcePatterns(null);
        rule.setJavaDeepSinkPatterns(null);
        rule.setJavaDeepSanitizerPatterns(null);
        rule.setJavaDeepOptionsJson(trimToNull(rule.getJavaDeepOptionsJson()));
        rule.setMethodSinkPattern(trimToNull(rule.getMethodSinkPattern()));
        rule.setSourcePattern(trimToNull(rule.getSourcePattern()));
        rule.setSanitizerPattern(trimToNull(rule.getSanitizerPattern()));
        rule.setSourceCodePattern(trimToNull(rule.getSourceCodePattern()));
        rule.setRuleSchemaVersion(2);
    }

    /**
     * 仅 schema v2 规则视为自定义污点规则（由新版管理端写入）；
     * 存量 v1 规则即使规则键非内置也保留旧的自动修复行为。
     */
    private boolean isCustomGoRule(SastRule rule) {
        if (rule == null) {
            return false;
        }
        String language = normalizeLanguage(rule.getLanguage());
        if (!"go".equals(language)) {
            return false;
        }
        if (rule.getRuleSchemaVersion() == null || rule.getRuleSchemaVersion().intValue() != 2) {
            return false;
        }
        String pattern = trimToNull(rule.getPattern());
        return pattern != null && !GoDeepRuleCatalog.isBuiltinPattern(pattern);
    }

}
