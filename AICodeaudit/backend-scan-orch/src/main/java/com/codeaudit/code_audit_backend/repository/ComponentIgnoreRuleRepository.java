package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.ComponentIgnoreRule;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ComponentIgnoreRuleRepository extends JpaRepository<ComponentIgnoreRule, Long> {

    /** 扫描/AI 审计运行时读取的启用名单 */
    List<ComponentIgnoreRule> findByEnabledTrue();

    /** 同生态下组件名是否已存在 */
    boolean existsByEcosystemAndComponentName(String ecosystem, String componentName);

    /** 同生态下组件名是否已存在（排除指定 ID，更新用） */
    boolean existsByEcosystemAndComponentNameAndIdNot(
            String ecosystem, String componentName, Long id);
}
