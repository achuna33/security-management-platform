package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.CodeQlRule;

import java.util.List;

public interface CodeQlRuleService {

    /**
     * 获取所有CodeQL规则
     * @return 规则列表
     */
    List<CodeQlRule> getAllRules();

    /**
     * 根据ID获取规则
     * @param id 规则ID
     * @return 规则对象
     */
    CodeQlRule getRuleById(Long id);

    /**
     * 创建规则
     * @param rule 规则对象
     * @return 创建的规则
     */
    CodeQlRule createRule(CodeQlRule rule);

    /**
     * 更新规则
     * @param id 规则ID
     * @param rule 规则对象
     * @return 更新后的规则
     */
    CodeQlRule updateRule(Long id, CodeQlRule rule);

    /**
     * 删除规则
     * @param id 规则ID
     * @return 删除结果
     */
    boolean deleteRule(Long id);

    /**
     * 获取所有启用的规则
     * @return 规则列表
     */
    List<CodeQlRule> getEnabledRules();

    /**
     * 切换规则状态
     * @param id 规则ID
     * @param enabled 是否启用
     * @return 切换后的规则
     */
    CodeQlRule toggleRuleStatus(Long id, boolean enabled);

    /**
     * 批量更新规则状态
     * @param ruleIds 规则ID列表
     * @param enabled 是否启用
     * @return 更新结果
     */
    boolean batchToggleRuleStatus(List<Long> ruleIds, boolean enabled);

    /**
     * 初始化默认规则
     * @return 初始化结果
     */
    boolean initializeDefaultRules();
}