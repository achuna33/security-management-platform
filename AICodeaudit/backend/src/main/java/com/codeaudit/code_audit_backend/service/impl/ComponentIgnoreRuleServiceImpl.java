package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.entity.ComponentIgnoreRule;
import com.codeaudit.code_audit_backend.repository.ComponentIgnoreRuleRepository;
import com.codeaudit.code_audit_backend.service.ComponentIgnoreRuleService;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class ComponentIgnoreRuleServiceImpl implements ComponentIgnoreRuleService {

    private static final Set<String> SUPPORTED_ECOSYSTEMS = new HashSet<String>(Arrays.asList(
            ComponentIgnoreRule.ECOSYSTEM_MAVEN, ComponentIgnoreRule.ECOSYSTEM_NPM,
            ComponentIgnoreRule.ECOSYSTEM_GO, ComponentIgnoreRule.ECOSYSTEM_COMPOSER,
            ComponentIgnoreRule.ECOSYSTEM_ANY));

    private final ComponentIgnoreRuleRepository repository;

    @Override
    public List<ComponentIgnoreRule> findAll() {
        return repository.findAll();
    }

    @Override
    public List<ComponentIgnoreRule> findEnabled() {
        return repository.findByEnabledTrue();
    }

    @Override
    public List<com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher.RuleEntry> findEnabledEntries() {
        List<com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher.RuleEntry> entries =
                new java.util.ArrayList<com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher.RuleEntry>();
        for (ComponentIgnoreRule rule : repository.findByEnabledTrue()) {
            entries.add(com.codeaudit.code_audit_backend.utils.archive.ComponentIgnoreMatcher.entry(
                    rule.getEcosystem(), rule.getComponentName()));
        }
        return entries;
    }

    @Override
    @Transactional
    public ComponentIgnoreRule create(ComponentIgnoreRule rule) {
        normalizeAndValidate(rule);
        if (repository.existsByEcosystemAndComponentName(rule.getEcosystem(), rule.getComponentName())) {
            throw new IllegalArgumentException("该生态下组件已存在: "
                    + rule.getEcosystem() + " / " + rule.getComponentName());
        }
        return repository.save(rule);
    }

    @Override
    @Transactional
    public ComponentIgnoreRule update(Long id, ComponentIgnoreRule rule) {
        ComponentIgnoreRule existing = repository.findById(id)
                .orElseThrow(() -> new RuntimeException("组件忽略规则不存在: " + id));
        normalizeAndValidate(rule);
        if (repository.existsByEcosystemAndComponentNameAndIdNot(
                rule.getEcosystem(), rule.getComponentName(), id)) {
            throw new IllegalArgumentException("该生态下组件已存在: "
                    + rule.getEcosystem() + " / " + rule.getComponentName());
        }
        existing.setEcosystem(rule.getEcosystem());
        existing.setComponentName(rule.getComponentName());
        existing.setRemark(rule.getRemark());
        if (rule.isEnabled() != existing.isEnabled()) {
            existing.setEnabled(rule.isEnabled());
        }
        return repository.save(existing);
    }

    @Override
    @Transactional
    public void delete(Long id) {
        if (!repository.existsById(id)) {
            throw new RuntimeException("组件忽略规则不存在: " + id);
        }
        repository.deleteById(id);
    }

    @Override
    @Transactional
    public ComponentIgnoreRule toggle(Long id) {
        ComponentIgnoreRule existing = repository.findById(id)
                .orElseThrow(() -> new RuntimeException("组件忽略规则不存在: " + id));
        existing.setEnabled(!existing.isEnabled());
        return repository.save(existing);
    }

    private void normalizeAndValidate(ComponentIgnoreRule rule) {
        if (rule == null || !StringUtils.hasText(rule.getComponentName())) {
            throw new IllegalArgumentException("组件名不能为空");
        }
        rule.setComponentName(rule.getComponentName().trim());
        String ecosystem = StringUtils.hasText(rule.getEcosystem())
                ? rule.getEcosystem().trim().toUpperCase() : ComponentIgnoreRule.ECOSYSTEM_ANY;
        if (!SUPPORTED_ECOSYSTEMS.contains(ecosystem)) {
            throw new IllegalArgumentException("不支持的生态: " + ecosystem
                    + "（可选 MAVEN/NPM/GO/COMPOSER/ANY）");
        }
        rule.setEcosystem(ecosystem);
        rule.setRemark(StringUtils.hasText(rule.getRemark()) ? rule.getRemark().trim() : null);
        if (rule.getComponentName().contains("\\") || rule.getComponentName().contains("..")) {
            throw new IllegalArgumentException("组件名不允许包含路径分隔符或 ..");
        }
    }
}
