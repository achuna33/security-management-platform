package com.codeaudit.code_audit_backend.repository;

import com.codeaudit.code_audit_backend.entity.ProjectSkillConfig;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface ProjectSkillConfigRepository extends JpaRepository<ProjectSkillConfig, Long> {

    /** 查询项目的全部技能覆盖配置 */
    List<ProjectSkillConfig> findByProjectId(Long projectId);

    /** 查询单个项目单技能的覆盖配置 */
    Optional<ProjectSkillConfig> findByProjectIdAndSkillId(Long projectId, String skillId);
}
