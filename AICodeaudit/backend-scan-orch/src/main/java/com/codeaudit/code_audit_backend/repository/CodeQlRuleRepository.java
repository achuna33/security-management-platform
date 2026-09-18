package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.CodeQlRule;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface CodeQlRuleRepository extends JpaRepository<CodeQlRule, Long> {

    /**
     * 根据规则名称查找规则
     * @param ruleName 规则名称
     * @return 规则对象
     */
    CodeQlRule findByRuleName(String ruleName);

    /**
     * 根据规则类型查找规则
     * @param ruleType 规则类型
     * @return 规则列表
     */
    List<CodeQlRule> findByRuleType(String ruleType);

    /**
     * 根据严重程度查找规则
     * @param severity 严重程度
     * @return 规则列表
     */
    List<CodeQlRule> findBySeverity(String severity);

    /**
     * 查找所有启用的规则
     * @return 规则列表
     */
    List<CodeQlRule> findByEnabledTrue();

    /**
     * 查找已启用且包含 CodeQL 查询语句的规则
     * @return 规则列表
     */
    List<CodeQlRule> findByEnabledTrueAndCodeqlQueryIsNotNull();

    /**
     * 根据规则类型和是否启用查找规则
     * @param ruleType 规则类型
     * @param enabled 是否启用
     * @return 规则列表
     */
    List<CodeQlRule> findByRuleTypeAndEnabled(String ruleType, boolean enabled);

    long countByRuleType(String ruleType);

    @Query("select rule.ruleType, count(rule) from CodeQlRule rule group by rule.ruleType")
    List<Object[]> countGroupedByRuleType();
}
