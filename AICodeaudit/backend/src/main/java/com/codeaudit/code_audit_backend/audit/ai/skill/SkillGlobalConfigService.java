package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.entity.AuditSkillGlobalConfig;
import com.codeaudit.code_audit_backend.repository.AuditSkillGlobalConfigRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * 平台级审计技能开关：读写 audit_skill_global_config，向上提供「技能 → 启用覆盖」视图。
 * 开关全项目统一生效；技能适用范围由清单触发条件（语言/漏洞类型/引擎）自动匹配，不做项目级分叉。
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class SkillGlobalConfigService {

    private final AuditSkillGlobalConfigRepository globalConfigRepository;

    /** 全部开关覆盖：skillId → enabled。异常时按无覆盖处理，不阻断技能解析。 */
    public Map<String, Boolean> resolveOverrides() {
        Map<String, Boolean> overrides = new HashMap<>();
        try {
            List<AuditSkillGlobalConfig> configs = globalConfigRepository.findAllBy();
            for (AuditSkillGlobalConfig config : configs) {
                if (config.getSkillId() != null && !config.getSkillId().trim().isEmpty()) {
                    overrides.put(config.getSkillId(), config.isEnabled());
                }
            }
        } catch (Exception e) {
            log.warn("读取平台级技能开关失败，按无覆盖处理: {}", e.getMessage());
        }
        return overrides;
    }

    /** 设置/更新技能开关；enabled 传 null 表示删除覆盖、还原为清单默认开关。 */
    @Transactional
    public AuditSkillGlobalConfig setEnabled(String skillId, Boolean enabled) {
        if (skillId == null || skillId.trim().isEmpty()) {
            throw new IllegalArgumentException("skillId 不能为空");
        }
        String normalizedSkillId = skillId.trim();
        AuditSkillGlobalConfig config = globalConfigRepository
                .findBySkillId(normalizedSkillId)
                .orElse(null);
        if (enabled == null) {
            if (config != null) {
                globalConfigRepository.delete(config);
                log.info("已还原技能默认开关 skillId={}", normalizedSkillId);
            }
            return null;
        }
        if (config == null) {
            config = new AuditSkillGlobalConfig();
            config.setSkillId(normalizedSkillId);
        }
        config.setEnabled(enabled);
        AuditSkillGlobalConfig saved = globalConfigRepository.save(config);
        log.info("已更新技能开关 skillId={} enabled={}", normalizedSkillId, enabled);
        return saved;
    }

    /** 卸载技能包时清理残留开关，避免幽灵配置。 */
    @Transactional
    public void deleteForSkill(String skillId) {
        if (skillId == null || skillId.trim().isEmpty()) {
            return;
        }
        globalConfigRepository.deleteBySkillId(skillId.trim());
    }
}
