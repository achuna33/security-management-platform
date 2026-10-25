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

import java.nio.file.Path;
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
 * 脚本钩子：仅执行声明 {@code hook: chat} 的脚本（stdin 收对话上下文 + 项目数据 context +
 * 源码制品路径），成功结果的 hints/data 注入技能段；{@code pre_audit} 钩子依赖缺陷上下文，对话侧不执行。
 * <p>
 * 项目数据上下文：命中技能经 skill.yml {@code chatContext} 声明的数据域并集，
 * 由 {@link com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ChatContextAggregator} 聚合，
 * 数据段拼在技能规则段之后（先规则后数据）。
 * 解析结果（{@link ChatSkillHit}）同时供 SSE 推送前端展示「已命中技能」与已注入数据域。
 */
@Component
@Slf4j
public class ChatSkillPromptEnricher {

    private final ProjectConfigService projectConfigService;
    private final AuditSkillRegistry auditSkillRegistry;
    private final SkillPromptComposer skillPromptComposer;
    private final AiAuditLogService aiAuditLogService;
    private final com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ChatContextAggregator chatContextAggregator;
    private final com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectArtifactLocator projectArtifactLocator;

    /** 对话钩子脚本执行器（可选装配，缺席时命中技能仍注入规则段，仅无脚本增强）。 */
    @Autowired(required = false)
    private SkillScriptRunner skillScriptRunner;

    public ChatSkillPromptEnricher(ProjectConfigService projectConfigService,
                                   AuditSkillRegistry auditSkillRegistry,
                                   SkillPromptComposer skillPromptComposer,
                                   AiAuditLogService aiAuditLogService,
                                   com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ChatContextAggregator chatContextAggregator,
                                   com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectArtifactLocator projectArtifactLocator) {
        this.projectConfigService = projectConfigService;
        this.auditSkillRegistry = auditSkillRegistry;
        this.skillPromptComposer = skillPromptComposer;
        this.aiAuditLogService = aiAuditLogService;
        this.chatContextAggregator = chatContextAggregator;
        this.projectArtifactLocator = projectArtifactLocator;
    }

    /** 对话技能命中结果：注入段 + 前端展示/日志所需摘要。 */
    public static class ChatSkillHit {
        private final String section;
        private final String language;
        private final List<String> skillIds = new ArrayList<>();
        private final List<String> skillNames = new ArrayList<>();
        private final List<Map<String, Object>> skillViews = new ArrayList<>();
        private final List<String> matchedKeywords = new ArrayList<>();
        private final List<String> dataContexts = new ArrayList<>();
        private final boolean scriptEnhanced;
        /** 首个成功 chat 钩子脚本的结构化 data（SSE 下发前端渲染结构化卡片；可空）。 */
        private Map<String, Object> scriptResult;
        /** 首个成功脚本的 data.export 完整产物声明（落库供消息级 CSV 下载；可空）。 */
        private Map<String, Object> exportData;
        /** 首个成功脚本的 data.ingest 组件扫描快照（瞬时态，供落库组件风险；可空）。 */
        private Map<String, Object> ingestData;
        /** 本轮快照落库摘要（已同步组件风险：taskId/components/vulns；瞬时态，落库后回填）。 */
        private Map<String, Object> ingestSummary;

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
        /** 实际注入的项目数据域（chatContext 声明并成功产出）。 */
        public List<String> getDataContexts() { return dataContexts; }
        public boolean isScriptEnhanced() { return scriptEnhanced; }
        public Map<String, Object> getScriptResult() { return scriptResult; }
        public void setScriptResult(Map<String, Object> scriptResult) { this.scriptResult = scriptResult; }
        public Map<String, Object> getExportData() { return exportData; }
        public void setExportData(Map<String, Object> exportData) { this.exportData = exportData; }
        public Map<String, Object> getIngestData() { return ingestData; }
        public void setIngestData(Map<String, Object> ingestData) { this.ingestData = ingestData; }
        public Map<String, Object> getIngestSummary() { return ingestSummary; }
        public void setIngestSummary(Map<String, Object> ingestSummary) { this.ingestSummary = ingestSummary; }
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
            ProjectConfigDTO config = projectConfigService != null
                    ? projectConfigService.getProjectConfigByProjectId(projectId) : null;
            String language = config != null ? config.getLanguage() : null;
            long startedAt = System.currentTimeMillis();
            List<ResolvedSkill> skills =
                    auditSkillRegistry.resolveForChat(projectId, language, userMessage);
            if (skills.isEmpty()) {
                return null;
            }
            // 项目数据上下文：命中技能声明的数据域并集（先聚合，脚本 stdin 也要带 context）
            Set<String> contextKeys = new LinkedHashSet<>();
            for (ResolvedSkill skill : skills) {
                SkillManifest m = skill.getManifest();
                if (m != null && m.hasChatContext()) {
                    contextKeys.addAll(m.getChatContext());
                }
            }
            com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ChatContextAggregator.ChatContextBundle bundle =
                    chatContextAggregator.aggregate(projectId, sessionId, contextKeys);
            com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectArtifactLocator.LocatedArtifact artifact =
                    projectArtifactLocator.locate(config != null ? config.getFileUuid() : null);
            // 技能脚本（cli 形态）只认目录：zip 制品物化为幂等解压缓存目录，失败回退原制品路径
            Path sourceDir = projectArtifactLocator.materializeDirectory(config != null ? config.getFileUuid() : null);
            if (sourceDir == null && artifact != null) {
                sourceDir = artifact.getPath();
            }
            Map<String, Object> scriptResult = null;
            Map<String, Object> exportData = null;
            Map<String, Object> ingestData = null;
            ChatScriptProducts products = runChatHookScripts(skills, projectId, sessionId,
                    language, userMessage, bundle, artifact, sourceDir);
            if (products != null) {
                scriptResult = products.scriptResult;
                exportData = products.exportData;
                ingestData = products.ingestData;
            }
            boolean scriptEnhanced = scriptResult != null;
            String skillSection = skillPromptComposer.compose(skills);
            String section = join(skillSection, bundle != null ? bundle.getMarkdown() : null);
            if (section == null || section.trim().isEmpty()) {
                return null;
            }
            ChatSkillHit hit = buildHit(section, language, scriptEnhanced, skills, userMessage);
            hit.setScriptResult(scriptResult);
            hit.setExportData(exportData);
            hit.setIngestData(ingestData);
            if (bundle != null) {
                hit.getDataContexts().addAll(bundle.getDataContexts());
            }
            recordResolution(projectId, sessionId, hit, skills,
                    System.currentTimeMillis() - startedAt);
            return hit;
        } catch (Exception e) {
            log.warn("对话技能段解析失败，按无注入继续 projectId={}: {}", projectId, e.getMessage());
            return null;
        }
    }

    private static String join(String skillSection, String dataSection) {
        boolean hasSkill = skillSection != null && !skillSection.trim().isEmpty();
        boolean hasData = dataSection != null && !dataSection.trim().isEmpty();
        if (hasSkill && hasData) {
            return skillSection.trim() + "\n\n" + dataSection.trim();
        }
        return hasSkill ? skillSection : (hasData ? dataSection : null);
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

    /** chat 钩子脚本产物：结构化展示 data + 消息级完整导出块 + 组件扫描快照（均取首个成功脚本）。 */
    private static class ChatScriptProducts {
        final Map<String, Object> scriptResult;
        final Map<String, Object> exportData;
        final Map<String, Object> ingestData;

        ChatScriptProducts(Map<String, Object> scriptResult, Map<String, Object> exportData,
                           Map<String, Object> ingestData) {
            this.scriptResult = scriptResult;
            this.exportData = exportData;
            this.ingestData = ingestData;
        }
    }

    /** 执行命中技能的 chat 钩子脚本（每技能取第一个 chat 钩子；失败开放不注入）。
     * stdin 携带：对话上下文 + 项目数据 context（各数据域结构化数据）+ 源码制品路径。
     * 返回首个成功脚本的结构化 data 与 data.export（供 SSE 卡片与消息级下载），无则 null。 */
    private ChatScriptProducts runChatHookScripts(List<ResolvedSkill> skills, Long projectId, Long sessionId,
                                                  String language, String userMessage,
                                                  com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ChatContextAggregator.ChatContextBundle bundle,
                                                  com.codeaudit.code_audit_backend.audit.ai.skill.chatctx.ProjectArtifactLocator.LocatedArtifact artifact,
                                                  java.nio.file.Path sourceDir) {
        if (skillScriptRunner == null) {
            return null;
        }
        Map<String, Object> firstScriptData = null;
        Map<String, Object> firstExportData = null;
        Map<String, Object> firstIngestData = null;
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
            if (bundle != null && !bundle.getContextData().isEmpty()) {
                input.put("context", bundle.getContextData());
            }
            if (sourceDir != null) {
                input.put("projectSourcePath", sourceDir.toAbsolutePath().toString());
                input.put("projectSourceKind", "dir");
            }
            if (artifact != null) {
                input.put("projectFileUuid", artifact.getFileName());
            }
            try {
                SkillScriptOutcome outcome = skillScriptRunner.run(manifest, chatScript, input);
                if (outcome.isSuccess()) {
                    skill.setScriptName(chatScript.getName());
                    skill.setScriptHints(outcome.getHints());
                    skill.setScriptDataJson(outcome.getDataJson());
                    if (firstScriptData == null && outcome.getDataJson() != null) {
                        try {
                            firstScriptData = com.alibaba.fastjson2.JSON.parseObject(
                                    outcome.getDataJson());
                        } catch (Exception parseError) {
                            log.debug("脚本 dataJson 解析失败 skill={}: {}", manifest.getId(), parseError.getMessage());
                        }
                    }
                    if (firstExportData == null && outcome.getExportJson() != null) {
                        try {
                            firstExportData = com.alibaba.fastjson2.JSON.parseObject(
                                    outcome.getExportJson());
                        } catch (Exception parseError) {
                            log.debug("脚本 exportJson 解析失败 skill={}: {}", manifest.getId(), parseError.getMessage());
                        }
                    }
                    if (firstIngestData == null && outcome.getIngestJson() != null) {
                        try {
                            firstIngestData = com.alibaba.fastjson2.JSON.parseObject(
                                    outcome.getIngestJson());
                        } catch (Exception parseError) {
                            log.debug("脚本 ingestJson 解析失败 skill={}: {}", manifest.getId(), parseError.getMessage());
                        }
                    }
                }
                recordScriptRun(projectId, sessionId, manifest.getId(), chatScript.getName(), outcome);
            } catch (Exception e) {
                log.warn("对话技能脚本执行异常 skill={} script={}: {}",
                        manifest.getId(), chatScript.getName(), e.getMessage());
            }
        }
        if (firstScriptData == null && firstExportData == null && firstIngestData == null) {
            return null;
        }
        return new ChatScriptProducts(firstScriptData, firstExportData, firstIngestData);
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
                .detail("exportChars", outcome != null && outcome.getExportJson() != null ? outcome.getExportJson().length() : 0)
                .detail("ingestChars", outcome != null && outcome.getIngestJson() != null ? outcome.getIngestJson().length() : 0)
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
                .detail("dataContexts", hit.getDataContexts())
                .detail("scriptEnhanced", hit.isScriptEnhanced()));
    }
}
