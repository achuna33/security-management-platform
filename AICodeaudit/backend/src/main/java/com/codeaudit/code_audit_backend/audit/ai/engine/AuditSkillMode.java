package com.codeaudit.code_audit_backend.audit.ai.engine;

/**
 * 审计执行模式（skillMode）：Dify 已拆除，仅保留 SKILL——独立技能检测引擎，
 * 后端直连 LLM Provider，技能流（规则+脚本+多轮循环）完全在引擎内运行。
 * <p>历史值 {@code DIFY}/{@code SKILL_ENGINE} 由 {@link #parse} 宽容映射为 SKILL，
 * 保证存量库配置与旧接口调用不报错。</p>
 */
public enum AuditSkillMode {

    SKILL("技能引擎（直连 Provider）");

    private final String label;

    AuditSkillMode(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    /** 宽松解析；无法识别时返回 fallback。历史 "DIFY"/"SKILL_ENGINE" 映射为 SKILL。 */
    public static AuditSkillMode parse(String value, AuditSkillMode fallback) {
        if (value == null || value.trim().isEmpty()) {
            return fallback;
        }
        String normalized = value.trim();
        if ("SKILL".equalsIgnoreCase(normalized)
                || "SKILL_ENGINE".equalsIgnoreCase(normalized)
                || "DIFY".equalsIgnoreCase(normalized)) {
            return SKILL;
        }
        return fallback;
    }
}
