package com.codeaudit.code_audit_backend.audit.ai.skill;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/**
 * 技能清单（manifest）强类型模型：一个技能包 = 一份自描述清单。
 * YAML 来源：backend/src/main/resources/skills/*.yml，由 {@link SkillManifestParser} 绑定。
 */
@Data
public class SkillManifest {

    /** 全局唯一技能 ID（kebab-case） */
    private String id;

    /** 展示名 */
    private String name;

    /** 语义化版本，便于管理端展示与后续升级对比 */
    private String version = "1.0.0";

    /** 承载层级 */
    private SkillTier tier = SkillTier.PROMPT;

    /** 描述（管理端展示） */
    private String description = "";

    /** 作者/来源（导入包溯源） */
    private String author = "";

    /** 项目未覆盖时的默认开关 */
    private boolean enabledByDefault = true;

    /** 排序权重，小者在前，同序按 id 字典序 */
    private int order = 0;

    /** 触发条件 */
    private SkillTriggers triggers = SkillTriggers.empty();

    /** 提示词规则段：L1 生效主体；L2/L3 可附带使用说明 */
    private String promptSection = "";

    /** L2 工具声明列表 */
    private List<SkillToolDecl> tools = new ArrayList<>();

    /** 技能自带可执行脚本声明（当前支持 Python） */
    private List<SkillScriptDecl> scripts = new ArrayList<>();

    /** L3 子流程 DSL 片段引用（阶段三启用，本版仅占位） */
    private String flowDsl;

    /**
     * 对话数据域声明：本技能在对话链路命中时需要平台注入的项目数据（如 dependencies / source-tree / project-meta）。
     * key 须为已注册的 ProjectContextProvider；导入时校验。缺省空 = 不注入项目数据。
     */
    private List<String> chatContext = new ArrayList<>();

    public boolean hasChatContext() {
        return chatContext != null && !chatContext.isEmpty();
    }

    public boolean hasPromptSection() {
        return promptSection != null && !promptSection.trim().isEmpty();
    }

    public boolean hasTools() {
        return tools != null && !tools.isEmpty();
    }

    public boolean hasScripts() {
        return scripts != null && !scripts.isEmpty();
    }

    /** 按名查脚本声明 */
    public SkillScriptDecl scriptByName(String name) {
        if (name == null || !hasScripts()) {
            return null;
        }
        for (SkillScriptDecl script : scripts) {
            if (name.trim().equals(script.getName())) {
                return script;
            }
        }
        return null;
    }
}
