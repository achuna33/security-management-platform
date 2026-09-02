package com.codeaudit.code_audit_backend.audit.ai.engine;

/**
 * 审计执行模式（skillMode）：
 * <ul>
 *   <li>DIFY：经 Dify 工作流调用 LLM（现状默认，行为不变）；</li>
 *   <li>SKILL：独立技能检测引擎——后端直连 LLM Provider，技能流（规则+脚本+多轮循环）
 *   完全在引擎内运行，不依赖 Dify（无 DSL/工作流/会话依赖）。</li>
 * </ul>
 */
public enum AuditSkillMode {

    DIFY("Dify 工作流"),
    SKILL("技能引擎（直连 Provider）");

    private final String label;

    AuditSkillMode(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    /** 宽松解析；无法识别时返回 fallback。 */
    public static AuditSkillMode parse(String value, AuditSkillMode fallback) {
        if (value == null || value.trim().isEmpty()) {
            return fallback;
        }
        String normalized = value.trim();
        for (AuditSkillMode mode : values()) {
            if (mode.name().equalsIgnoreCase(normalized)
                    || ("SKILL_ENGINE".equalsIgnoreCase(normalized) && mode == SKILL)) {
                return mode;
            }
        }
        return fallback;
    }
}
