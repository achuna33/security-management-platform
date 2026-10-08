package com.codeaudit.code_audit_backend.audit.ai.skill;

import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Setter;

import java.util.ArrayList;
import java.util.List;

/**
 * 技能解析结果：命中的技能清单 + 生效来源（清单默认开关或平台级开关覆盖），供注入与展示复用。
 * pre_audit 钩子脚本执行后由编排层回填脚本提示，随技能段一并注入提示词。
 */
@Getter
@Setter
@RequiredArgsConstructor
public class ResolvedSkill {

    private final SkillManifest manifest;

    /** true 表示平台级开关覆盖了 enabledByDefault */
    private final boolean globalOverridden;

    /** pre_audit 钩子脚本执行成功后的提示行（失败时为空，审计不中断） */
    private List<String> scriptHints = new ArrayList<>();

    /** pre_audit 钩子脚本返回的 data 紧凑 JSON（截断保护） */
    private String scriptDataJson;

    /** 产生上述结果的脚本名（排障展示） */
    private String scriptName;

    public String getId() {
        return manifest.getId();
    }

    public boolean hasScriptResult() {
        return (scriptHints != null && !scriptHints.isEmpty())
                || (scriptDataJson != null && !scriptDataJson.isEmpty());
    }
}
