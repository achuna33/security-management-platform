package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 对话链路技能段注入器：把命中用户消息关键词的技能规则段前置到当轮 prompt。
 * <p>
 * 与 RAG 检索增强同层（runtime 层、消息持久化之后拼接）——不落库、每轮重拼、失败开放，
 * 因此不会污染会话历史回放。仅声明了缺陷类型关键词的技能参与对话触发（通配技能不进入，
 * 仍只作用于缺陷审计），语言维度按项目配置语言做别名组匹配；
 * 不执行 pre_audit 脚本钩子（其 stdin-JSON 契约依赖缺陷上下文）。
 */
@Component
@Slf4j
public class ChatSkillPromptEnricher {

    private final ProjectConfigService projectConfigService;
    private final AuditSkillRegistry auditSkillRegistry;
    private final SkillPromptComposer skillPromptComposer;
    private final AiAuditLogService aiAuditLogService;

    public ChatSkillPromptEnricher(ProjectConfigService projectConfigService,
                                   AuditSkillRegistry auditSkillRegistry,
                                   SkillPromptComposer skillPromptComposer,
                                   AiAuditLogService aiAuditLogService) {
        this.projectConfigService = projectConfigService;
        this.auditSkillRegistry = auditSkillRegistry;
        this.skillPromptComposer = skillPromptComposer;
        this.aiAuditLogService = aiAuditLogService;
    }

    /**
     * 命中时返回 {@code section + "\n\n" + currentPrompt}；无项目上下文/无命中/异常时原样返回。
     *
     * @param projectId    会话所属项目（语言来源；null 直接跳过）
     * @param sessionId    AI 会话 id（仅日志上下文）
     * @param userMessage  本轮用户原始消息（关键词匹配输入）
     * @param currentPrompt 当前已拼好的 prompt（如 RAG 增强后）
     */
    public String enrich(Long projectId, Long sessionId, String userMessage, String currentPrompt) {
        if (currentPrompt == null || projectId == null
                || userMessage == null || userMessage.trim().isEmpty()) {
            return currentPrompt;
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
                return currentPrompt;
            }
            String section = skillPromptComposer.compose(skills);
            if (section == null || section.trim().isEmpty()) {
                return currentPrompt;
            }
            recordResolution(projectId, sessionId, language, userMessage, skills,
                    System.currentTimeMillis() - startedAt);
            return section + "\n\n" + currentPrompt;
        } catch (Exception e) {
            log.warn("对话技能段注入失败，按原 prompt 继续 projectId={}: {}", projectId, e.getMessage());
            return currentPrompt;
        }
    }

    /** 与缺陷审计的 SKILL_RESOLVED 日志同构（scene=audit_chat 区分链路）。 */
    private void recordResolution(Long projectId, Long sessionId, String language,
                                  String userMessage, List<ResolvedSkill> skills, long durationMs) {
        if (aiAuditLogService == null) {
            return;
        }
        List<Map<String, Object>> skillViews = new ArrayList<>();
        Set<String> matchedKeywords = new LinkedHashSet<>();
        for (ResolvedSkill skill : skills) {
            SkillManifest m = skill.getManifest();
            Map<String, Object> view = new LinkedHashMap<>();
            view.put("id", skill.getId());
            view.put("version", m.getVersion());
            view.put("promptSection", m.hasPromptSection());
            view.put("tools", m.getTools() != null ? m.getTools().size() : 0);
            view.put("preAuditHook", m.hasScripts());
            view.put("globalOverridden", skill.isGlobalOverridden());
            skillViews.add(view);
            matchedKeywords.addAll(m.getTriggers().chatMatchedKeywords(userMessage));
        }
        AiAuditLogRecord record = AiAuditLogRecord.of(
                        AiAuditLogEventType.SKILL_RESOLVED, AiAuditLogEventType.STATUS_RUNNING)
                .projectId(projectId)
                .sessionId(sessionId != null ? String.valueOf(sessionId) : null)
                .scene(AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT)
                .durationMs(durationMs)
                .detail("language", language)
                .detail("matchedKeywords", new ArrayList<>(matchedKeywords))
                .detail("skillIds", idsOf(skills))
                .detail("skills", skillViews);
        aiAuditLogService.record(record);
    }

    private static List<String> idsOf(List<ResolvedSkill> skills) {
        List<String> ids = new ArrayList<>();
        for (ResolvedSkill skill : skills) {
            ids.add(skill.getId());
        }
        return ids;
    }
}
