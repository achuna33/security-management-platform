package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.SastRule;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;

@Repository
public interface SastRuleRepository extends JpaRepository<SastRule, Long> {

    /**
     * 根据规则名称查找规则
     * @param ruleName 规则名称
     * @return 规则对象
     */
    SastRule findByRuleName(String ruleName);

    /**
     * 根据规则类型查找规则
     * @param ruleType 规则类型
     * @return 规则列表
     */
    List<SastRule> findByRuleType(String ruleType);

    /**
     * 根据适用语言查找规则
     * @param language 语言编码
     * @return 规则列表
     */
    List<SastRule> findByLanguageIgnoreCase(String language);

    /**
     * 规则管理按语言查询。历史版本没有维护 language，空值按 Java 规则处理。
     */
    @Query("select rule from SastRule rule "
            + "where lower(trim(rule.language)) = :language "
            + "or (:language = 'java' and (rule.language is null or trim(rule.language) = '')) "
            + "order by rule.id asc")
    List<SastRule> findForManagementByLanguage(@Param("language") String language);

    /**
     * 根据严重程度查找规则
     * @param severity 严重程度
     * @return 规则列表
     */
    List<SastRule> findBySeverity(String severity);

    /**
     * 查找所有启用的规则
     * @return 规则列表
     */
    List<SastRule> findByEnabledTrue();

    /**
     * 查找与项目语言兼容且启用的规则。语言过滤必须在数据库完成，避免扫描入口加载全量规则。
     */
    @Query("select rule from SastRule rule "
            + "where rule.enabled = true and lower(rule.language) in :languages "
            + "order by rule.id asc")
    List<SastRule> findEnabledByLanguages(@Param("languages") Collection<String> languages);

    /**
     * 根据规则类型和是否启用查找规则
     * @param ruleType 规则类型
     * @param enabled 是否启用
     * @return 规则列表
     */
    List<SastRule> findByRuleTypeAndEnabled(String ruleType, boolean enabled);

    long countByRuleType(String ruleType);

    @Query("select rule.ruleType, count(rule) from SastRule rule group by rule.ruleType")
    List<Object[]> countGroupedByRuleType();
}
