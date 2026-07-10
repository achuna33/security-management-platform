package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVulnerability;
import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;
import lombok.extern.slf4j.Slf4j;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 默认规则引擎实现
 */
@Slf4j
public class DefaultRuleEngine implements RuleEngine {
    private final List<Rule> rules;
    private final Map<String, Rule> ruleMap;

    public DefaultRuleEngine() {
        this.rules = new ArrayList<>();
        this.ruleMap = new HashMap<>();
    }

    @Override
    public void initialize() {
        log.info("初始化规则引擎");
        // 注册默认规则
        registerDefaultRules();
        log.info("规则引擎初始化完成，注册了 {} 条规则", rules.size());
    }

    @Override
    public void registerRule(Rule rule) {
        rules.add(rule);
        ruleMap.put(rule.getId(), rule);
        log.debug("注册规则: {}", rule.getName());
    }

    @Override
    public List<TaintVulnerability> executeRules(List<TaintVariable> variables) {
        List<TaintVulnerability> vulnerabilities = new ArrayList<>();

        for (Rule rule : rules) {
            if (rule.isEnabled()) {
                for (TaintVariable variable : variables) {
                    if (rule.matches(variable)) {
                        List<TaintVulnerability> ruleVulnerabilities = rule.execute(variable);
                        vulnerabilities.addAll(ruleVulnerabilities);
                    }
                }
            }
        }

        log.info("规则执行完成，检测到 {} 个漏洞", vulnerabilities.size());
        return vulnerabilities;
    }

    @Override
    public List<Rule> getRules() {
        return rules;
    }

    @Override
    public List<Rule> getRulesByType(String type) {
        List<Rule> typeRules = new ArrayList<>();
        for (Rule rule : rules) {
            if (rule.getType().equals(type)) {
                typeRules.add(rule);
            }
        }
        return typeRules;
    }

    @Override
    public void enableRule(String ruleId) {
        Rule rule = ruleMap.get(ruleId);
        if (rule != null) {
            rule.setEnabled(true);
            log.debug("启用规则: {}", rule.getName());
        }
    }

    @Override
    public void disableRule(String ruleId) {
        Rule rule = ruleMap.get(ruleId);
        if (rule != null) {
            rule.setEnabled(false);
            log.debug("禁用规则: {}", rule.getName());
        }
    }

    @Override
    public List<Rule> getEnabledRules() {
        List<Rule> enabledRules = new ArrayList<>();
        for (Rule rule : rules) {
            if (rule.isEnabled()) {
                enabledRules.add(rule);
            }
        }
        return enabledRules;
    }

    /**
     * 注册默认规则
     */
    private void registerDefaultRules() {
        // 注册SQL注入规则
        registerRule(new SqlInjectionRule());

        // 注册XSS规则
        registerRule(new XssRule());

        // 注册命令注入规则
        registerRule(new CommandInjectionRule());

        // 注册路径遍历规则
        registerRule(new PathTraversalRule());

        // 注册敏感信息泄露规则
        registerRule(new InformationDisclosureRule());

        // 注册认证绕过规则
        registerRule(new AuthenticationBypassRule());

        // 注册授权绕过规则
        registerRule(new AuthorizationBypassRule());

        // 注册CSRF规则
        registerRule(new CsrfRule());

        // 注册XXE规则
        registerRule(new XxeRule());

        // 注册反序列化规则
        registerRule(new DeserializationRule());
    }
}
