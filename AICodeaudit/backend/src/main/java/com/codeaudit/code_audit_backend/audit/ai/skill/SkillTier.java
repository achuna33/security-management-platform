package com.codeaudit.code_audit_backend.audit.ai.skill;

/**
 * 审计技能承载层级。
 * <ul>
 *   <li>PROMPT（L1）：提示词片段，由后端拼装注入首轮 sys.query，即时生效，Dify 零改动；</li>
 *   <li>TOOL（L2）：后端 HTTP 工具，Dify 工作流/模型按 manifest 声明回调（复用 audit_token 鉴权，阶段二泛化）；</li>
 *   <li>FLOW（L3）：Dify 子流程 DSL 片段，由组装器在 ensureReady 时拼入主干并发布（阶段三规划中）。</li>
 * </ul>
 */
public enum SkillTier {

    PROMPT("提示词技能"),
    TOOL("工具技能"),
    FLOW("流程技能");

    private final String label;

    SkillTier(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    /** 宽松解析层级，无法识别时返回 fallback（由调用方决定告警或失败）。 */
    public static SkillTier parse(String value, SkillTier fallback) {
        if (value == null || value.trim().isEmpty()) {
            return fallback;
        }
        String normalized = value.trim();
        for (SkillTier tier : values()) {
            if (tier.name().equalsIgnoreCase(normalized)) {
                return tier;
            }
        }
        return fallback;
    }
}
