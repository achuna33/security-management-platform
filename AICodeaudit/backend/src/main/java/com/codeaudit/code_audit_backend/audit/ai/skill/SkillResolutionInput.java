package com.codeaudit.code_audit_backend.audit.ai.skill;

import lombok.Data;

/**
 * 技能解析输入：一次缺陷审计的目标上下文。
 */
@Data
public class SkillResolutionInput {

    /** 项目 ID（仅日志上下文；技能解析不区分项目，开关为平台级） */
    private Long projectId;

    /** 项目语言（ProjectConfigDTO.language 原值，可空） */
    private String language;

    /** 缺陷类型（SCA 缺陷固定为 ComponentVulnerabilityAiBridgeService.SCA_VULN_TYPE） */
    private String defectType;

    /** 静分析引擎编码（可空） */
    private String engineCode;

    public static SkillResolutionInput of(Long projectId, String language, String defectType) {
        SkillResolutionInput input = new SkillResolutionInput();
        input.setProjectId(projectId);
        input.setLanguage(language);
        input.setDefectType(defectType);
        return input;
    }
}
