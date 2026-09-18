package com.codeaudit.code_audit_backend.audit.ai.engine;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * skillMode 路由：Dify 已拆除，全部项目走 SKILL 直连 Provider。
 * 配置表 skill_mode 字段保留但不再生效。
 */
@Component
@Slf4j
public class SkillModeRouter {

    public AuditSkillMode resolve(Long projectId) {
        return AuditSkillMode.SKILL;
    }

    public boolean isSkillMode(Long projectId) {
        return resolve(projectId) == AuditSkillMode.SKILL;
    }
}
