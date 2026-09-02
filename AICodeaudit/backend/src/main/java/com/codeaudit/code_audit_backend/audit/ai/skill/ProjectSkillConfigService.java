package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.entity.ProjectSkillConfig;
import com.codeaudit.code_audit_backend.repository.ProjectSkillConfigRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 项目级审计技能配置：读写 project_skill_config，向上提供「项目技能 → 启用覆盖」视图。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class ProjectSkillConfigService {

    private final ProjectSkillConfigRepository projectSkillConfigRepository;

    /** 项目内全部覆盖配置：skillId → enabled。异常时按无覆盖处理，不阻断技能解析。 */
    public Map<String, Boolean> resolveOverrides(Long projectId) {
        Map<String, Boolean> overrides = new HashMap<>();
        if (projectId == null || projectId <= 0) {
            return overrides;
        }
        try {
            List<ProjectSkillConfig> configs = projectSkillConfigRepository.findByProjectId(projectId);
            for (ProjectSkillConfig config : configs) {
                if (config.getSkillId() != null && !config.getSkillId().trim().isEmpty()) {
                    overrides.put(config.getSkillId(), config.isEnabled());
                }
            }
        } catch (Exception e) {
            log.warn("读取项目技能配置失败，按无覆盖处理 projectId={}: {}", projectId, e.getMessage());
        }
        return overrides;
    }

    /** 设置/更新项目级技能开关；enabled 传 null 表示删除覆盖、还原为默认开关。 */
    @Transactional
    public ProjectSkillConfig setEnabled(Long projectId, String skillId, Boolean enabled) {
        if (projectId == null || projectId <= 0) {
            throw new IllegalArgumentException("projectId 不合法");
        }
        if (skillId == null || skillId.trim().isEmpty()) {
            throw new IllegalArgumentException("skillId 不能为空");
        }
        String normalizedSkillId = skillId.trim();
        ProjectSkillConfig config = projectSkillConfigRepository
                .findByProjectIdAndSkillId(projectId, normalizedSkillId)
                .orElse(null);
        if (enabled == null) {
            if (config != null) {
                projectSkillConfigRepository.delete(config);
                log.info("已还原项目技能默认开关 projectId={} skillId={}", projectId, normalizedSkillId);
            }
            return null;
        }
        if (config == null) {
            config = new ProjectSkillConfig();
            config.setProjectId(projectId);
            config.setSkillId(normalizedSkillId);
        }
        config.setEnabled(enabled);
        ProjectSkillConfig saved = projectSkillConfigRepository.save(config);
        log.info("已更新项目技能开关 projectId={} skillId={} enabled={}", projectId, normalizedSkillId, enabled);
        return saved;
    }
}
