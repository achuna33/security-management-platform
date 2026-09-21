package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.SastRule;

import java.util.List;

public interface SastRuleService {

    /**
     * 获取所有SAST规则
     * @return 规则列表
     */
    List<SastRule> getAllRules();

    /**
     * 根据ID获取规则
     * @param id 规则ID
     * @return 规则对象
     */
    SastRule getRuleById(Long id);

    /**
     * 根据规则名称获取规则
     * @param ruleName 规则名称
     * @return 规则对象
     */
    SastRule getRuleByRuleName(String ruleName);

    /**
     * 根据规则类型获取规则
     * @param ruleType 规则类型
     * @return 规则列表
     */
    List<SastRule> getRulesByRuleType(String ruleType);

    /**
     * 根据适用语言获取规则
     * @param language 语言编码
     * @return 规则列表
     */
    List<SastRule> getRulesByLanguage(String language);

    /**
     * 根据严重程度获取规则
     * @param severity 严重程度
     * @return 规则列表
     */
    List<SastRule> getRulesBySeverity(String severity);

    /**
     * 获取所有启用的规则
     * @return 规则列表
     */
    List<SastRule> getEnabledRules();

    /**
     * 获取与项目语言兼容且启用的规则，包括显式声明为 all 的共享规则。
     * @param language 项目语言
     * @return 实际可执行的规则列表
     */
    List<SastRule> getEnabledRulesForLanguage(String language);

    /**
     * 创建规则
     * @param rule 规则对象
     * @return 创建的规则对象
     */
    SastRule createRule(SastRule rule);

    /**
     * 更新规则
     * @param id 规则ID
     * @param rule 规则对象
     * @return 更新后的规则对象
     */
    SastRule updateRule(Long id, SastRule rule);

    /**
     * 删除规则
     * @param id 规则ID
     */
    void deleteRule(Long id);

    /**
     * 启用/禁用规则
     * @param id 规则ID
     * @param enabled 是否启用
     * @return 更新后的规则对象
     */
    SastRule toggleRuleStatus(Long id, boolean enabled);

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

    /**
     * 初始化默认 Go SAST 规则元数据
     * @return 初始化结果
     */
    boolean initializeDefaultGoRules();

    /**
     * 初始化默认 JavaScript / NODE_SAST 规则种子
     * @return 初始化结果
     */
    boolean initializeDefaultJavascriptRules();

    /**
     * 初始化默认 C# / CSHARP_SAST 规则种子
     * @return 初始化结果
     */
    boolean initializeDefaultCsharpRules();
}
