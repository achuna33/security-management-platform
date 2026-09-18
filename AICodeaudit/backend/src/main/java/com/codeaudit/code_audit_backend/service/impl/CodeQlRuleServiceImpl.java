package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.CodeQlRule;
import com.codeaudit.code_audit_backend.repository.CodeQlRuleRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityTypeRepository;
import com.codeaudit.code_audit_backend.service.CodeQlRuleService;
import com.codeaudit.code_audit_backend.service.RuleTypeNormalizer;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;

@Service
@RequiredArgsConstructor
public class CodeQlRuleServiceImpl implements CodeQlRuleService {

    private final CodeQlRuleRepository codeQlRuleRepository;
    private final VulnerabilityTypeRepository vulnerabilityTypeRepository;

    @Override
    public List<CodeQlRule> getAllRules() {
        return codeQlRuleRepository.findAll();
    }

    @Override
    public CodeQlRule getRuleById(Long id) {
        return codeQlRuleRepository.findById(id).orElse(null);
    }

    @Override
    public CodeQlRule createRule(CodeQlRule rule) {
        // 检查规则名称是否已存在
        if (codeQlRuleRepository.findByRuleName(rule.getRuleName()) != null) {
            throw new IllegalArgumentException("规则名称已存在");
        }
        if (rule.getCodeqlQuery() != null) {
            rule.setCodeqlQuery(rule.getCodeqlQuery().trim());
        }
        rule.setRuleType(RuleTypeNormalizer.normalizeAndValidate(rule.getRuleType(), null, vulnerabilityTypeRepository));
        return codeQlRuleRepository.save(rule);
    }

    @Override
    public CodeQlRule updateRule(Long id, CodeQlRule rule) {
        CodeQlRule existingRule = codeQlRuleRepository.findById(id).orElse(null);
        if (existingRule == null) {
            throw new IllegalArgumentException("规则不存在");
        }
        // 检查规则名称是否与其他规则重复
        CodeQlRule existingByName = codeQlRuleRepository.findByRuleName(rule.getRuleName());
        if (existingByName != null && !existingByName.getId().equals(id)) {
            throw new IllegalArgumentException("规则名称已存在");
        }
        existingRule.setRuleName(rule.getRuleName());
        existingRule.setRuleDescription(rule.getRuleDescription());
        existingRule.setSeverity(rule.getSeverity());
        existingRule.setRuleType(RuleTypeNormalizer.normalizeAndValidate(
                rule.getRuleType(), existingRule.getRuleType(), vulnerabilityTypeRepository));
        existingRule.setCodeqlQuery(rule.getCodeqlQuery() != null ? rule.getCodeqlQuery().trim() : null);
        existingRule.setEnabled(rule.isEnabled());
        return codeQlRuleRepository.save(existingRule);
    }

    @Override
    public boolean deleteRule(Long id) {
        if (!codeQlRuleRepository.existsById(id)) {
            return false;
        }
        codeQlRuleRepository.deleteById(id);
        return true;
    }

    @Override
    public List<CodeQlRule> getEnabledRules() {
        return codeQlRuleRepository.findByEnabledTrue();
    }

    @Override
    public CodeQlRule toggleRuleStatus(Long id, boolean enabled) {
        CodeQlRule rule = codeQlRuleRepository.findById(id).orElse(null);
        if (rule == null) {
            throw new IllegalArgumentException("规则不存在");
        }
        rule.setEnabled(enabled);
        return codeQlRuleRepository.save(rule);
    }

    @Override
    public boolean batchToggleRuleStatus(List<Long> ruleIds, boolean enabled) {
        try {
            for (Long id : ruleIds) {
                CodeQlRule rule = codeQlRuleRepository.findById(id).orElse(null);
                if (rule != null) {
                    rule.setEnabled(enabled);
                    codeQlRuleRepository.save(rule);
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
            // 检查是否已存在规则
            if (!codeQlRuleRepository.findAll().isEmpty()) {
                return true; // 已存在规则，跳过初始化
            }

            // 初始化默认CodeQL规则
            CodeQlRule rule1 = new CodeQlRule();
            rule1.setRuleName("SQL注入检测");
            rule1.setRuleDescription("检测可能的SQL注入漏洞");
            rule1.setSeverity("CRITICAL");
            rule1.setRuleType("SQL_INJECTION");
            rule1.setCodeqlQuery("import java\n\nfrom MethodAccess ma\nwhere ma.getMethod().hasName(\"createStatement\")\nselect ma, \"Potential SQL injection sink (Statement#createStatement).\"");
            rule1.setEnabled(true);
            codeQlRuleRepository.save(rule1);

            CodeQlRule rule2 = new CodeQlRule();
            rule2.setRuleName("XSS攻击检测");
            rule2.setRuleDescription("检测可能的跨站脚本攻击漏洞");
            rule2.setSeverity("HIGH");
            rule2.setRuleType("XSS");
            rule2.setCodeqlQuery("import java\n\nfrom MethodAccess ma\nwhere ma.getMethod().hasName(\"write\") and ma.getMethod().getDeclaringType().hasName(\"PrintWriter\")\nselect ma, \"Potential XSS sink (PrintWriter#write).\"");
            rule2.setEnabled(true);
            codeQlRuleRepository.save(rule2);

            return true;
        } catch (Exception e) {
            return false;
        }
    }
}