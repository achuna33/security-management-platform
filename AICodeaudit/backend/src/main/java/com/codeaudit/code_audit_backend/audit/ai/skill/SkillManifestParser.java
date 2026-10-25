package com.codeaudit.code_audit_backend.audit.ai.skill;

import org.springframework.util.StringUtils;
import com.codeaudit.code_audit_backend.utils.SkillPackagePaths;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.error.YAMLException;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * 技能清单解析器：YAML 文本 → {@link SkillManifest}。
 * <p>
 * 非法清单（缺 id / tier 不可识别 / PROMPT 技能缺 promptSection / 工具缺 name）在启动期快速失败，
 * 避免带病注册到审计链路。
 */
public final class SkillManifestParser {

    private SkillManifestParser() {
    }

    public static SkillManifest parse(String yamlText, String source) {
        if (yamlText == null || yamlText.trim().isEmpty()) {
            throw new IllegalArgumentException(sourceLabel(source) + "技能清单为空");
        }
        Object root;
        try {
            root = new Yaml().load(yamlText);
        } catch (YAMLException e) {
            throw new IllegalArgumentException(sourceLabel(source) + "技能清单 YAML 语法错误: " + e.getMessage(), e);
        }
        if (!(root instanceof Map)) {
            throw new IllegalArgumentException(sourceLabel(source) + "技能清单顶层必须是键值映射");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) root;

        SkillManifest manifest = new SkillManifest();
        String rawId = readString(map, "id");
        if (!StringUtils.hasText(rawId)) {
            throw new IllegalArgumentException(sourceLabel(source) + "技能清单缺少 id");
        }
        try {
            manifest.setId(SkillPackagePaths.requireSafeSkillId(rawId));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(sourceLabel(source) + e.getMessage(), e);
        }
        manifest.setName(StringUtils.hasText(readString(map, "name"))
                ? readString(map, "name") : manifest.getId());
        manifest.setVersion(StringUtils.hasText(readString(map, "version"))
                ? readString(map, "version") : manifest.getVersion());
        String tierText = readString(map, "tier");
        if (StringUtils.hasText(tierText) && SkillTier.parse(tierText, null) == null) {
            throw new IllegalArgumentException(
                    sourceLabel(source) + "技能 " + manifest.getId() + " 的 tier 非法: " + tierText);
        }
        manifest.setTier(SkillTier.parse(tierText, SkillTier.PROMPT));
        manifest.setDescription(StringUtils.hasText(readString(map, "description"))
                ? readString(map, "description") : "");
        manifest.setAuthor(readString(map, "author"));
        Object enabled = map.get("enabledByDefault");
        manifest.setEnabledByDefault(!(enabled instanceof Boolean) || (Boolean) enabled);
        Object order = map.get("order");
        if (order instanceof Number) {
            manifest.setOrder(((Number) order).intValue());
        }
        manifest.setTriggers(parseTriggers(map.get("triggers"), manifest.getId(), source));
        manifest.setPromptSection(readString(map, "promptSection"));
        manifest.setTools(parseTools(map.get("tools"), manifest.getId(), source));
        manifest.setScripts(parseScripts(map.get("scripts"), manifest.getId(), source));
        manifest.setFlowDsl(readString(map, "flowDsl"));
        // 对话数据域声明：仅做格式读取，key 是否已注册由导入校验对照 ProviderRegistry（解析器无 Spring 上下文）
        manifest.setChatContext(readStringList(map.get("chatContext")));

        if (manifest.getTier() == SkillTier.PROMPT && !manifest.hasPromptSection()) {
            throw new IllegalArgumentException(
                    sourceLabel(source) + "PROMPT 技能 " + manifest.getId() + " 缺少 promptSection");
        }
        return manifest;
    }

    private static SkillTriggers parseTriggers(Object raw, String skillId, String source) {
        SkillTriggers triggers = new SkillTriggers();
        if (!(raw instanceof Map)) {
            return triggers;
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) raw;
        triggers.setLanguages(readStringList(map.get("languages")));
        triggers.setDefectTypes(readStringList(map.get("defectTypes")));
        triggers.setEngines(readStringList(map.get("engines")));
        return triggers;
    }

    private static List<SkillToolDecl> parseTools(Object raw, String skillId, String source) {
        List<SkillToolDecl> tools = new ArrayList<>();
        if (!(raw instanceof List)) {
            return tools;
        }
        for (Object item : (List<?>) raw) {
            if (!(item instanceof Map)) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> map = (Map<String, Object>) item;
            SkillToolDecl tool = new SkillToolDecl();
            tool.setName(readString(map, "name"));
            if (!StringUtils.hasText(tool.getName())) {
                throw new IllegalArgumentException(
                        sourceLabel(source) + "技能 " + skillId + " 的工具声明缺少 name");
            }
            tool.setDescription(readString(map, "description"));
            tool.setEndpoint(readString(map, "endpoint"));
            tools.add(tool);
        }
        return tools;
    }

    /** 脚本声明校验：entry 禁止绝对路径与路径穿越；hook 仅允许 manual/pre_audit/chat；name 技能内唯一。 */
    private static List<SkillScriptDecl> parseScripts(Object raw, String skillId, String source) {
        List<SkillScriptDecl> scripts = new ArrayList<>();
        if (!(raw instanceof List)) {
            return scripts;
        }
        java.util.Set<String> names = new java.util.HashSet<>();
        for (Object item : (List<?>) raw) {
            if (!(item instanceof Map)) {
                continue;
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> map = (Map<String, Object>) item;
            SkillScriptDecl script = new SkillScriptDecl();
            script.setName(readString(map, "name"));
            if (!StringUtils.hasText(script.getName())) {
                throw new IllegalArgumentException(
                        sourceLabel(source) + "技能 " + skillId + " 的脚本声明缺少 name");
            }
            if (!names.add(script.getName())) {
                throw new IllegalArgumentException(
                        sourceLabel(source) + "技能 " + skillId + " 存在重名脚本: " + script.getName());
            }
            script.setEntry(readString(map, "entry"));
            if (!StringUtils.hasText(script.getEntry())) {
                throw new IllegalArgumentException(
                        sourceLabel(source) + "技能 " + skillId + " 脚本 " + script.getName() + " 缺少 entry");
            }
            String entry = script.getEntry();
            if (entry.startsWith("/") || entry.startsWith("\\") || entry.contains("..")) {
                throw new IllegalArgumentException(
                        sourceLabel(source) + "技能 " + skillId + " 脚本 " + script.getName()
                                + " entry 非法（禁止绝对路径或 ..）: " + entry);
            }
            script.setDescription(readString(map, "description"));
            String language = readString(map, "language");
            if (StringUtils.hasText(language)) {
                script.setLanguage(language);
            }
            Object timeout = map.get("timeoutSeconds");
            if (timeout instanceof Number) {
                script.setTimeoutSeconds(((Number) timeout).intValue());
            }
            String hook = readString(map, "hook");
            if (StringUtils.hasText(hook)) {
                String normalized = hook.trim().toLowerCase(java.util.Locale.ROOT);
                if (!SkillScriptDecl.HOOK_MANUAL.equals(normalized)
                        && !SkillScriptDecl.HOOK_PRE_AUDIT.equals(normalized)
                        && !SkillScriptDecl.HOOK_CHAT.equals(normalized)) {
                    throw new IllegalArgumentException(
                            sourceLabel(source) + "技能 " + skillId + " 脚本 " + script.getName()
                            + " hook 非法（仅 manual/pre_audit/chat）: " + hook);
                }
                script.setHook(normalized);
            }
            String runMode = readString(map, "runMode");
            if (StringUtils.hasText(runMode)) {
                String normalizedRunMode = runMode.trim().toLowerCase(java.util.Locale.ROOT);
                if (!SkillScriptDecl.RUN_MODE_STDIO.equals(normalizedRunMode)
                        && !SkillScriptDecl.RUN_MODE_CLI.equals(normalizedRunMode)) {
                    throw new IllegalArgumentException(
                            sourceLabel(source) + "技能 " + skillId + " 脚本 " + script.getName()
                            + " runMode 非法（仅 stdio/cli）: " + runMode);
                }
                script.setRunMode(normalizedRunMode);
            }
            String output = readString(map, "output");
            if (StringUtils.hasText(output)) {
                String normalizedOutput = output.trim().toLowerCase(java.util.Locale.ROOT);
                if (!SkillScriptDecl.OUTPUT_TEXT.equals(normalizedOutput)
                        && !SkillScriptDecl.OUTPUT_JSON.equals(normalizedOutput)) {
                    throw new IllegalArgumentException(
                            sourceLabel(source) + "技能 " + skillId + " 脚本 " + script.getName()
                            + " output 非法（仅 text/json）: " + output);
                }
                script.setOutput(normalizedOutput);
            }
            script.setArgs(readStringList(map.get("args")));
            Object hintsMaxChars = map.get("hintsMaxChars");
            if (hintsMaxChars instanceof Number) {
                script.setHintsMaxChars(((Number) hintsMaxChars).intValue());
            }
            scripts.add(script);
        }
        return scripts;
    }

    private static String readString(Map<String, Object> map, String key) {
        Object value = map.get(key);
        return value != null ? String.valueOf(value).trim() : "";
    }

    private static List<String> readStringList(Object raw) {
        List<String> values = new ArrayList<>();
        if (raw instanceof List) {
            for (Object item : (List<?>) raw) {
                if (item != null && !String.valueOf(item).trim().isEmpty()) {
                    values.add(String.valueOf(item).trim());
                }
            }
        }
        return values;
    }

    private static String sourceLabel(String source) {
        return StringUtils.hasText(source) ? "[" + source + "] " : "";
    }
}
