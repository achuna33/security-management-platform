package com.codeaudit.code_audit_backend.audit.rule;

import com.codeaudit.code_audit_backend.audit.taint.TaintVulnerability;
import com.codeaudit.code_audit_backend.audit.taint.TaintVariable;

import java.util.List;

/**
 * 规则引擎接口
 * 用于管理和执行安全规则
 */
public interface RuleEngine {
    /**
     * 初始化规则引擎
     */
    void initialize();

    /**
     * 注册规则
     * @param rule 规则
     */
    void registerRule(Rule rule);

    /**
     * 执行规则检测
     * @param variables 变量列表
     * @return 检测到的漏洞列表
     */
    List<TaintVulnerability> executeRules(List<TaintVariable> variables);

    /**
     * 获取所有注册的规则
     * @return 规则列表
     */
    List<Rule> getRules();

    /**
     * 根据类型获取规则
     * @param type 规则类型
     * @return 规则列表
     */
    List<Rule> getRulesByType(String type);

    /**
     * 启用规则
     * @param ruleId 规则ID
     */
    void enableRule(String ruleId);

    /**
     * 禁用规则
     * @param ruleId 规则ID
     */
    void disableRule(String ruleId);

    /**
     * 获取启用的规则
     * @return 启用的规则列表
     */
    List<Rule> getEnabledRules();
}
