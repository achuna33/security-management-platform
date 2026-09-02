package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * 技能提示词组装器：把解析出的技能集渲染为注入首轮 prompt 的「审计技能」段，
 * 以及发送给 Dify 主干的 skill_manifest inputs JSON。
 * <p>
 * 回归安全约束：技能集为空时 compose 返回空串、buildManifestJson 返回 null，
 * 保证 prompt 与 inputs 与技能框架引入前完全一致。
 */
@Component
public class SkillPromptComposer {

    /** 技能段 prompt 字符上限：防止技能叠加撑爆上下文，超限截断并保留提示 */
    static final int MAX_SECTION_CHARS = 8000;

    /**
     * 渲染技能段：空技能集返回空串。
     */
    public String compose(List<ResolvedSkill> skills) {
        if (skills == null || skills.isEmpty()) {
            return "";
        }
        boolean anyPrompt = false;
        StringBuilder section = new StringBuilder();
        section.append("\n\n## 审计技能（可插拔能力包）\n")
                .append("以下技能与基础审计模板同等生效，逐条遵守：\n");
        for (ResolvedSkill skill : skills) {
            SkillManifest manifest = skill.getManifest();
            if (manifest == null || (!manifest.hasPromptSection() && !skill.hasScriptResult())) {
                continue;
            }
            anyPrompt = true;
            section.append("<audit_skill id=\"").append(manifest.getId())
                    .append("\" name=\"").append(manifest.getName())
                    .append("\" tier=\"").append(manifest.getTier().name())
                    .append("\">\n");
            if (manifest.hasPromptSection()) {
                section.append(manifest.getPromptSection().trim()).append('\n');
            }
            if (skill.hasScriptResult()) {
                section.append("脚本分析结果（确定性，来源: ")
                        .append(skill.getScriptName() != null ? skill.getScriptName() : "pre_audit")
                        .append("）:\n");
                if (skill.getScriptHints() != null) {
                    for (String hint : skill.getScriptHints()) {
                        section.append("- ").append(hint).append('\n');
                    }
                }
                if (skill.getScriptDataJson() != null && !skill.getScriptDataJson().isEmpty()) {
                    section.append("data: ").append(skill.getScriptDataJson()).append('\n');
                }
            }
            if (manifest.hasTools()) {
                section.append("可用工具：\n");
                for (SkillToolDecl tool : manifest.getTools()) {
                    section.append("- ").append(tool.getName())
                            .append(": ").append(tool.getDescription() != null ? tool.getDescription() : "")
                            .append('\n');
                }
            }
            section.append("</audit_skill>\n");
        }
        if (!anyPrompt) {
            return "";
        }
        section.append("若最终输出为严格 JSON，可附带可选字段 \"skills_used\": [\"命中的技能id\"]。\n");
        if (section.length() > MAX_SECTION_CHARS) {
            section.setLength(MAX_SECTION_CHARS);
            section.append("\n（技能段已达长度上限，后续技能规则被截断）\n");
        }
        return section.toString();
    }

    /**
     * 生成发送给 Dify 主干的 skill_manifest（紧凑 JSON 数组）。
     * 空技能集返回 null（调用方不发送该 input，与现状一致）。
     */
    public String buildManifestJson(List<ResolvedSkill> skills) {
        if (skills == null || skills.isEmpty()) {
            return null;
        }
        JSONArray array = new JSONArray();
        for (ResolvedSkill skill : skills) {
            SkillManifest manifest = skill.getManifest();
            if (manifest == null) {
                continue;
            }
            JSONObject item = new JSONObject();
            item.put("id", manifest.getId());
            item.put("name", manifest.getName());
            item.put("tier", manifest.getTier().name());
            item.put("version", manifest.getVersion());
            if (manifest.hasTools()) {
                JSONArray tools = new JSONArray();
                for (SkillToolDecl tool : manifest.getTools()) {
                    JSONObject toolJson = new JSONObject();
                    toolJson.put("name", tool.getName());
                    toolJson.put("description", tool.getDescription());
                    tools.add(toolJson);
                }
                item.put("tools", tools);
            }
            array.add(item);
        }
        return array.isEmpty() ? null : array.toJSONString();
    }
}
