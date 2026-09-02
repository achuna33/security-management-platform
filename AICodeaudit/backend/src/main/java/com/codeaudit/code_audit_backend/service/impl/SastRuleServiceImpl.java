package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.analysis.LanguageCodes;
import com.codeaudit.code_audit_backend.analysis.rule.DefaultSastRuleCatalog;
import com.codeaudit.code_audit_backend.analysis.rule.JavaDeepRuleFieldValidator;
import com.codeaudit.code_audit_backend.analysis.rule.SastRuleSchemaValidator;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
public class SastRuleServiceImpl implements SastRuleService {

    private static final Logger log = LoggerFactory.getLogger(SastRuleServiceImpl.class);
    private static final GoRuleDefinition[] GO_RULE_DEFINITIONS = new GoRuleDefinition[]{
            new GoRuleDefinition("Go SQL注入检测", "SQL_INJECTION", "CRITICAL", "go-sql-injection",
                    "检测用户输入拼接进入 database/sql Query/Exec 的 SQL 注入风险"),
            new GoRuleDefinition("Go 命令注入检测", "COMMAND_INJECTION", "CRITICAL", "go-command-injection",
                    "检测用户输入进入 os/exec 命令或 shell -c 的命令注入风险"),
            new GoRuleDefinition("Go 路径遍历检测", "PATH_TRAVERSAL", "HIGH", "go-path-traversal",
                    "检测用户输入进入 os.ReadFile/Open/Stat 或 http.ServeFile 的路径遍历风险"),
            new GoRuleDefinition("Go SSRF检测", "SSRF", "HIGH", "go-ssrf",
                    "检测 HTTP 输入进入服务端出站请求 URL 的 SSRF 风险"),
            new GoRuleDefinition("Go 不安全TLS配置", "INSECURE_TLS_CONFIG", "HIGH", "go-insecure-tls",
                    "检测 tls.Config.InsecureSkipVerify=true 导致的证书校验绕过风险"),
            new GoRuleDefinition("Go 硬编码凭证检测", "HARDCODED_CREDENTIALS", "HIGH", "go-hardcoded-credential",
                    "检测 Go 源码中的硬编码口令、令牌、密钥和典型云访问密钥"),
            new GoRuleDefinition("Go 弱加密检测", "INSECURE_ENCRYPTION", "MEDIUM", "go-weak-crypto",
                    "检测 MD5、SHA-1、DES、RC4 等弱加密或弱哈希使用"),
            new GoRuleDefinition("Go 弱随机数检测", "WEAK_RANDOMNESS", "HIGH", "go-weak-random",
                    "检测 math/rand 被用于 token、session、nonce 等安全敏感值"),
            new GoRuleDefinition("Go JWT鉴权绕过检测", "JWT_AUTH_BYPASS", "HIGH", "go-jwt-auth-bypass",
                    "检测 JWT 解析缺少签名算法白名单或显式接受 none 签名算法"),
            new GoRuleDefinition("Go 鉴权中间件绕过检测", "AUTH_BYPASS", "HIGH", "go-auth-middleware-bypass",
                    "检测认证失败后写入 401/403 响应但仍继续执行后续 handler 的风险")
    };
    private static final Map<String, GoRuleDefinition> GO_RULES_BY_PATTERN = buildGoRulesByPattern();
    private static final Map<String, GoRuleDefinition> GO_RULES_BY_TYPE = buildGoRulesByType();
    private static final String GO_RULE_KEY_HINT = Arrays.stream(GO_RULE_DEFINITIONS)
            .map(definition -> definition.pattern)
            .collect(Collectors.joining(", "));

    @Autowired
    private SastRuleRepository sastRuleRepository;

    @Autowired
    private JavaDeepRuleFieldValidator javaDeepRuleFieldValidator;

    @Autowired
    private SastRuleSchemaValidator sastRuleSchemaValidator = new SastRuleSchemaValidator();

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
        return sastRuleRepository.findForManagementByLanguage(normalizeLanguage(language));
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
        normalizeJavaDeepFields(rule);
        normalizeGoRule(rule);
        sastRuleSchemaValidator.prepareForWrite(rule);
        javaDeepRuleFieldValidator.validate(rule);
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
            existingRule.setRuleType(rule.getRuleType());
            existingRule.setPattern(rule.getPattern() == null ? "" : rule.getPattern().trim());
            existingRule.setMethodSinkPattern(rule.getMethodSinkPattern());
            existingRule.setSourcePattern(rule.getSourcePattern());
            existingRule.setSanitizerPattern(rule.getSanitizerPattern());
            existingRule.setSourceCodePattern(rule.getSourceCodePattern());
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
                try {
                    existing.setLanguage("go");
                    normalizeGoRule(existing);
                    sastRuleRepository.save(existing);
                } catch (IllegalArgumentException e) {
                    log.warn("跳过无法自动修复的Go SAST规则: ruleName={}, pattern={}, reason={}",
                            existing.getRuleName(), existing.getPattern(), e.getMessage());
                }
            }
            for (GoRuleDefinition definition : GO_RULE_DEFINITIONS) {
                upsertGoRule(definition);
            }
            log.info("默认Go SAST规则初始化完成");
            return true;
        } catch (Exception e) {
            log.error("默认Go SAST规则初始化失败", e);
            return false;
        }
    }

    private void upsertGoRule(GoRuleDefinition definition) {
        SastRule rule = sastRuleRepository.findByRuleName(definition.ruleName);
        boolean enabled = true;
        if (rule == null) {
            rule = new SastRule();
        } else {
            enabled = rule.isEnabled();
        }
        rule.setRuleName(definition.ruleName);
        rule.setLanguage("go");
        rule.setRuleType(definition.ruleType);
        rule.setSeverity(definition.severity);
        rule.setPattern(definition.pattern);
        rule.setRuleDescription(definition.description);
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

    private void normalizeGoRule(SastRule rule) {
        if (rule == null || !"go".equals(normalizeLanguage(rule.getLanguage()))) {
            return;
        }
        rule.setLanguage("go");
        String pattern = trimToNull(rule.getPattern());
        GoRuleDefinition definition = pattern == null ? null : GO_RULES_BY_PATTERN.get(pattern);
        if (definition == null) {
            String ruleType = trimToNull(rule.getRuleType());
            definition = ruleType == null ? null : GO_RULES_BY_TYPE.get(ruleType);
            if (definition == null) {
                throw new IllegalArgumentException("Go规则键必须使用后端检测器规则键，可选值: " + GO_RULE_KEY_HINT);
            }
            log.info("自动修复Go规则键: ruleName={}, oldPattern={}, newPattern={}",
                    rule.getRuleName(), rule.getPattern(), definition.pattern);
        }
        rule.setPattern(definition.pattern);
        rule.setRuleType(definition.ruleType);
        if (!StringUtils.hasText(rule.getSeverity())) {
            rule.setSeverity(definition.severity);
        }
        if (!StringUtils.hasText(rule.getRuleDescription())) {
            rule.setRuleDescription(definition.description);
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

    private static Map<String, GoRuleDefinition> buildGoRulesByPattern() {
        Map<String, GoRuleDefinition> result = new LinkedHashMap<>();
        for (GoRuleDefinition definition : GO_RULE_DEFINITIONS) {
            result.put(definition.pattern, definition);
        }
        return result;
    }

    private static Map<String, GoRuleDefinition> buildGoRulesByType() {
        Map<String, GoRuleDefinition> result = new HashMap<>();
        for (GoRuleDefinition definition : GO_RULE_DEFINITIONS) {
            result.put(definition.ruleType, definition);
        }
        return result;
    }

    private static final class GoRuleDefinition {
        private final String ruleName;
        private final String ruleType;
        private final String severity;
        private final String pattern;
        private final String description;

        private GoRuleDefinition(String ruleName, String ruleType, String severity, String pattern, String description) {
            this.ruleName = ruleName;
            this.ruleType = ruleType;
            this.severity = severity;
            this.pattern = pattern;
            this.description = description;
        }
    }

}
