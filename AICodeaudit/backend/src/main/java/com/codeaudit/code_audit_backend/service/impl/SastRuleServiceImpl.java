package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.SastRule;
import com.codeaudit.code_audit_backend.repository.SastRuleRepository;
import com.codeaudit.code_audit_backend.service.SastRuleService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class SastRuleServiceImpl implements SastRuleService {

    private static final Logger log = LoggerFactory.getLogger(SastRuleServiceImpl.class);

    @Autowired
    private SastRuleRepository sastRuleRepository;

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
    public List<SastRule> getRulesBySeverity(String severity) {
        return sastRuleRepository.findBySeverity(severity);
    }

    @Override
    public List<SastRule> getEnabledRules() {
        return sastRuleRepository.findByEnabledTrue();
    }

    @Override
    public SastRule createRule(SastRule rule) {
        // 检查规则名称是否已存在
        if (sastRuleRepository.findByRuleName(rule.getRuleName()) != null) {
            throw new IllegalArgumentException("规则名称已存在");
        }
        if (rule.getPattern() != null) {
            rule.setPattern(rule.getPattern().trim());
        }
        rule.setCallChainLimit(normalizeCallChainLimit(rule.getCallChainLimit()));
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
            existingRule.setSeverity(rule.getSeverity());
            existingRule.setRuleType(rule.getRuleType());
            existingRule.setPattern(rule.getPattern() == null ? "" : rule.getPattern().trim().replace(" ",""));
            existingRule.setCallChainLimit(normalizeCallChainLimit(rule.getCallChainLimit()));
            existingRule.setEnabled(rule.isEnabled());
            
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
            // 检查是否已存在规则
            if (!sastRuleRepository.findAll().isEmpty()) {
                return true; // 已存在规则，跳过初始化
            }

            // 初始化默认规则
            String[] ruleTypes = {"injection", "xss", "csrf", "auth", "file_upload", "command_injection"};
            String[] severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW"};

            // 添加一些默认规则
            SastRule rule1 = new SastRule();
            rule1.setRuleName("SQL注入检测");
            rule1.setRuleDescription("检测可能的SQL注入漏洞");
            rule1.setSeverity("CRITICAL");
            rule1.setRuleType("injection");
            rule1.setPattern("SELECT.*FROM.*WHERE.*=.*\\$");
            rule1.setEnabled(true);
            sastRuleRepository.save(rule1);

            SastRule rule2 = new SastRule();
            rule2.setRuleName("XSS攻击检测");
            rule2.setRuleDescription("检测可能的跨站脚本攻击漏洞");
            rule2.setSeverity("HIGH");
            rule2.setRuleType("xss");
            rule2.setPattern("<script>.*<\\/script>");
            rule2.setEnabled(true);
            sastRuleRepository.save(rule2);

            SastRule rule3 = new SastRule();
            rule3.setRuleName("命令注入检测");
            rule3.setRuleDescription("检测可能的命令注入漏洞");
            rule3.setSeverity("CRITICAL");
            rule3.setRuleType("command_injection");
            rule3.setPattern("Runtime\\.getRuntime\\(\\)\\.exec");
            rule3.setEnabled(true);
            sastRuleRepository.save(rule3);

            SastRule rule4 = new SastRule();
            rule4.setRuleName("文件上传漏洞检测");
            rule4.setRuleDescription("检测可能的文件上传漏洞");
            rule4.setSeverity("HIGH");
            rule4.setRuleType("file_upload");
            rule4.setPattern("MultipartFile.*transferTo");
            rule4.setEnabled(true);
            sastRuleRepository.save(rule4);

            log.info("默认SAST规则初始化完成");
            return true;
        } catch (Exception e) {
            log.error("默认SAST规则初始化失败", e);
            return false;
        }
    }

    static Integer normalizeCallChainLimit(Integer limit) {
        if (limit == null || limit.intValue() <= 0) {
            return null;
        }
        return limit;
    }
}
