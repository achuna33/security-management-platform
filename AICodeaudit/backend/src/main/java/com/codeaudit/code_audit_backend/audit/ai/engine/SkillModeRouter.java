package com.codeaudit.code_audit_backend.audit.ai.engine;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * skillMode 路由：判定项目审计走 DIFY 工作流还是 SKILL 独立技能引擎。
 * 失败开放：解析异常按 DIFY 处理，保证未配置/配置故障时与现状一致。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class SkillModeRouter {

    private final SkillEngineConfigService configService;

    public AuditSkillMode resolve(Long projectId) {
        try {
            return configService.resolveSkillMode(projectId);
        } catch (Exception e) {
            log.warn("skillMode 解析失败，按 DIFY 继续 projectId={}: {}", projectId, e.getMessage());
            return AuditSkillMode.DIFY;
        }
    }

    public boolean isSkillMode(Long projectId) {
        return resolve(projectId) == AuditSkillMode.SKILL;
    }
}
