package com.codeaudit.code_audit_backend.audit.ai.skill;

import lombok.Data;

/**
 * L2 工具技能声明的单个工具（阶段一仅声明与提示词展示，阶段二接入统一网关）。
 */
@Data
public class SkillToolDecl {

    /** 工具名（技能内唯一） */
    private String name;

    /** 工具用途说明，会拼入技能提示词段供模型理解 */
    private String description;

    /** 后端工具端点（相对路径，如 /api/ai-audit/skill-tools/{skillId}/{toolName}） */
    private String endpoint;
}
