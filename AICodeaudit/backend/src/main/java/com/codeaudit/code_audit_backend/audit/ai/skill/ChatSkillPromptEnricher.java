package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 对话链路技能解析与注入器：把命中用户消息关键词的技能规则段前置到当轮 prompt。
 * <p>
 * 与 RAG 检索增强同层（runtime 层、消息持久化之后拼接）——不落库、每轮重拼、失败开放，
 * 因此不会污染会话历史回放。仅声明了缺陷类型关键词的技能参与对话触发（通配技能不进入，
 * 仍只作用于缺陷审计），语言维度按项目配置语言做别名组匹配。
 * <p>
 * 脚本钩子：仅执行声明 {@code hook: chat} 的脚本（stdin 收对话上下文，无缺陷字段），
 * 成功结果的 hints/data 注入技能段；{@code pre_audit} 钩子依赖缺陷上下文，对话侧不执行。
 * 解析结果（{@link ChatSkillHit}）同时供 SSE 推送前端展示「已命中技能」。
 */
@Component
@Slf4j
public class ChatSkillPromptEnricher {

    private final ProjectConfigService projectConfigService;
    private final AuditSkillRegistry auditSkillRegistry;
    private final SkillPromptComposer skillPromptComposer;
    private final AiAuditLogService aiAuditLogService;

    /** 对话钩子脚本执行器（可选装配，缺席时命中技能仍注入规则段，仅无脚本增强）。 */
    @Autowired(required = false)
    private SkillScriptRunner skillScriptRunner;

    public ChatSkillPromptEnricher(ProjectConfigService projectConfigService,
                                   AuditSkillRegistry auditSkillRegistry,
                                   SkillPromptComposer skillPromptComposer,
                                   AiAuditLogService aiAuditLogService) {
        this.projectConfigService = projectConfigService;
        this.auditSkillRegistry = auditSkillRegistry;
        this.skillPromptComposer = skillPromptComposer;
        this.aiAuditLogService = aiAuditLogService;
    }

    /** 对话技能命中结果：注入段 + 前端展示/日志所需摘要。 */
    public static class ChatSkillHit {
        private final String section;
        private final String language;
        private final List<String> skillIds = new ArrayList<>();
        private final List<String> skillNames = new ArrayList<>();
        private final List<Map<String, Object>> skillViews = new ArrayList<>();
        private final List<String> matchedKeywords = new ArrayList<>();
        private final boolean scriptEnhanced;

        ChatSkillHit(String section, String language, boolean scriptEnhanced) {
            this.section = section;
            this.language = language;
            this.scriptEnhanced = scriptEnhanced;
        }

        public String getSection() { return section; }
        public String getLanguage() { return language; }
        public List<String> getSkillIds() { return skillIds; }
        public List<String> getSkillNames() { return skillNames; }
        public List<Map<String, Object>> getSkillViews() { return skillViews; }
        public List<String> getMatchedKeywords() { return matchedKeywords; }
        public boolean isScriptEnhanced() { return scriptEnhanced; }
    }

    /**
     * 解析本条消息命中的对话技能并组装注入段：关键词命中 → chat 钩子脚本（可选）→ compose → 记日志。
     * 无命中/无项目上下文/异常时返回 null（失败开放）。
     *
     * @param projectId   会话所属项目（语言来源；null 直接跳过）
     * @param sessionId   AI 会话 id（仅日志上下文）
     * @param userMessage 本轮用户原始消息（关键词匹配输入）
     */
    public ChatSkillHit resolve(Long projectId, Long sessionId, String userMessage) {
        if (projectId == null || userMessage == null || userMessage.trim().isEmpty()) {
            return null;
        }
        try {
            String language = null;
            if (projectConfigService != null) {
                ProjectConfigDTO config = projectConfigService.getProjectConfigByProjectId(projectId);
                if (config != null) {
                    language = config.getLanguage();
                }
            }
            long startedAt = System.currentTimeMillis();
            List<ResolvedSkill> skills =
                    auditSkillRegistry.resolveForChat(projectId, language, userMessage);
            if (skills.isEmpty()) {
                return null;
            }
            boolean scriptEnhanced = runChatHookScripts(skills, projectId, sessionId, language, userMessage);
            String section = skillPromptComposer.compose(skills);
            if (section == null || section.trim().isEmpty()) {
                return null;
            }
            ChatSkillHit hit = buildHit(section, language, scriptEnhanced, skills, userMessage);
            recordResolution(projectId, sessionId, hit, skills,
                    System.currentTimeMillis() - startedAt);
            return hit;
        } catch (Exception e) {
            log.warn("对话技能段解析失败，按无注入继续 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    /**
     * 命中时返回 {@code section + "\n\n" + currentPrompt}；无命中/异常时原样返回。
     * 保留给 runtime 层之外的直拼场景；controller 链路用 {@link #resolve} + SSE 展示。
     */
    public String enrich(Long projectId, Long sessionId, String userMessage, String currentPrompt) {
        if (currentPrompt == null) {
            return currentPrompt;
        }
        ChatSkillHit hit = resolve(projectId, sessionId, userMessage);
        if (hit == null) {
            return currentPrompt;
        }
        return hit.getSection() + "\n\n" + currentPrompt;
    }

    /** 执行命中技能的 chat 钩子脚本（每技能取第一个 chat 钩子；失败开放不注入）。返回是否有脚本产出入段。 */
    private boolean runChatHookScripts(List<ResolvedSkill> skills, Long projectId, Long sessionId,
                                       String language, String userMessage) {
        if (skillScriptRunner == null) {
            return false;
        }
        boolean enhanced = false;
        for (ResolvedSkill skill : skills) {
            SkillManifest manifest = skill.getManifest();
            if (manifest == null || !manifest.hasScripts()) {
                continue;
            }
            SkillScriptDecl chatScript = null;
            for (SkillScriptDecl script : manifest.getScripts()) {
                if (script.isChatHook()) {
                    chatScript = script;
                    break;
                }
            }
            if (chatScript == null) {
                continue;
            }
            Map<String, Object> input = new LinkedHashMap<>();
            input.put("skillId", manifest.getId());
            input.put("script", chatScript.getName());
            input.put("hook", SkillScriptDecl.HOOK_CHAT);
            input.put("scene", AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT);
            input.put("projectId", projectId);
            input.put("language", language);
            input.put("message", userMessage != null && userMessage.length() > 4000
                    ? userMessage.substring(0, 4000) : userMessage);
            try {
                SkillScriptOutcome outcome = skillScriptRunner.run(manifest, chatScript, input);
                if (outcome.isSuccess()) {
                    skill.setScriptName(chatScript.getName());
                    skill.setScriptHints(outcome.getHints());
                    skill.setScriptDataJson(outcome.getDataJson());
                    enhanced = true;
                }
                recordScriptRun(projectId, sessionId, manifest.getId(), chatScript.getName(), outcome);
            } catch (Exception e) {
                log.warn("对话技能脚本执行异常 skill={} script={}: {}",
                        manifest.getId(), chatScript.getName(), e.getMessage());
            }
        }
        return enhanced;
    }

    private void recordScriptRun(Long projectId, Long sessionId, String skillId, String scriptName,
                                 SkillScriptOutcome outcome) {
        if (aiAuditLogService == null) {
            return;
        }
        AiAuditLogRecord record = AiAuditLogRecord.of(
                        AiAuditLogEventType.SKILL_HOOK_EXECUTED,
                        outcome != null && outcome.isSuccess()
                                ? AiAuditLogEventType.STATUS_SUCCESS
                                : AiAuditLogEventType.STATUS_FAILED)
                .projectId(projectId)
                .sessionId(sessionId != null ? String.valueOf(sessionId) : null)
                .scene(AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT)
                .durationMs(outcome != null ? outcome.getDurationMs() : null)
                .detail("skillId", skillId)
                .detail("script", scriptName)
                .detail("hook", SkillScriptDecl.HOOK_CHAT)
                .detail("hintsCount", outcome != null && outcome.getHints() != null ? outcome.getHints().size() : 0)
                .detail("dataChars", outcome != null && outcome.getDataJson() != null ? outcome.getDataJson().length() : 0)
                .detail("message", outcome != null ? outcome.getMessage() : null);
        aiAuditLogService.record(record);
    }

    private ChatSkillHit buildHit(String section, String language, boolean scriptEnhanced,
                                  List<ResolvedSkill> skills, String userMessage) {
        ChatSkillHit hit = new ChatSkillHit(section, language, scriptEnhanced);
        Set<String> keywords = new LinkedHashSet<>();
        for (ResolvedSkill skill : skills) {
            SkillManifest m = skill.getManifest();
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("id", skill.getId());
            view.put("name", m.getName());
            view.put("version", m.getVersion());
            view.put("promptSection", m.hasPromptSection());
            view.put("tools", m.getTools() != null ? m.getTools().size() : 0);
            view.put("preAuditHook", m.hasScripts());
            view.put("globalOverridden", skill.isGlobalOverridden());
            hit.getSkillIds().add(skill.getId());
            hit.getSkillNames().add(m.getName());
            hit.getSkillViews().add(view);
            keywords.addAll(m.getTriggers().chatMatchedKeywords(userMessage));
        }
        hit.getMatchedKeywords().addAll(keywords);
        return hit;
    }

    /** 与缺陷审计的 SKILL_RESOLVED 日志同构（scene=audit_chat 区分链路）。 */
    private void recordResolution(Long projectId, Long sessionId, ChatSkillHit hit,
                                  List<ResolvedSkill> skills, long durationMs) {
        if (aiAuditLogService == null) {
            return;
        }
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.SKILL_RESOLVED, AiAuditLogEventType.STATUS_RUNNING)
                .projectId(projectId)
                .sessionId(sessionId != null ? String.valueOf(sessionId) : null)
                .scene(AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT)
                .durationMs(durationMs)
                .detail("language", hit.getLanguage())
                .detail("matchedKeywords", hit.getMatchedKeywords())
                .detail("skillIds", hit.getSkillIds())
                .detail("skills", hit.getSkillViews())
                .detail("scriptEnhanced", hit.isScriptEnhanced()));
    }
}
