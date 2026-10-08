package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.AuditSkillGlobalConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface AuditSkillGlobalConfigRepository extends JpaRepository<AuditSkillGlobalConfig, Long> {

    /** 全部平台级技能开关覆盖 */
    List<AuditSkillGlobalConfig> findAllBy();

    /** 查询单个技能的开关覆盖 */
    Optional<AuditSkillGlobalConfig> findBySkillId(String skillId);

    /** 卸载技能包时清理残留开关 */
    void deleteBySkillId(String skillId);
}
