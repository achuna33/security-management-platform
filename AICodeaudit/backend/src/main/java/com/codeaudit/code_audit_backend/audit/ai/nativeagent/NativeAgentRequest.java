package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import java.util.Map;

/**
 * 自建 Agent 一次调用的入参。审计走上下文链校验；聊天/报告走自由会话。
 */
public final class NativeAgentRequest {

    /** Agent 工具调用监听（批量审计动态会话的 tool 轨迹源；仅批量审计链路挂载，可为 null）。 */
    @FunctionalInterface
    public interface ToolEventListener {
        void onToolExecuted(Long defectId, int turn, String toolName, long durationMs,
                            boolean success, Map<String, Object> extras);
    }

    public enum Scene {
        AUDIT,
        CHAT,
        REPORT
    }

    private final Scene scene;
    private final Long sessionId;
    private final String prompt;
    private final String snapshotModel;
    private final String snapshotProvider;
    private final String snapshotBinding;
    private final NativeAgentAuditContext auditContext;
    private final Long projectId;
    /** 对话技能注入段（controller 解析命中后传入；runtime 层在 CHAT/REPORT 场景前置到 prompt）。 */
    private final String chatSkillSection;
    /** 工具调用旁路监听（批量审计 job SSE 的 tool 事件桥；null = 无监听）。 */
    private final ToolEventListener toolEventListener;
    /**
     * W3/TODO-168：断点续跑种子消息（失败 run 的对话留痕重建；null=常规调用）。
     * 非空时 PI 路径把它们作为 seedMessages 注入循环——已消耗的工具轮不重付。
     */
    private final java.util.List<com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage> seedMessages;

    private NativeAgentRequest(Scene scene, Long sessionId, String prompt,
                               String snapshotModel, String snapshotProvider, String snapshotBinding,
                               NativeAgentAuditContext auditContext, Long projectId) {
        this(scene, sessionId, prompt, snapshotModel, snapshotProvider, snapshotBinding,
                auditContext, projectId, null);
    }

    private NativeAgentRequest(Scene scene, Long sessionId, String prompt,
                               String snapshotModel, String snapshotProvider, String snapshotBinding,
                               NativeAgentAuditContext auditContext, Long projectId, String chatSkillSection) {
        this(scene, sessionId, prompt, snapshotModel, snapshotProvider, snapshotBinding,
                auditContext, projectId, chatSkillSection, null);
    }

    private NativeAgentRequest(Scene scene, Long sessionId, String prompt,
                               String snapshotModel, String snapshotProvider, String snapshotBinding,
                               NativeAgentAuditContext auditContext, Long projectId, String chatSkillSection,
                               ToolEventListener toolEventListener) {
        this(scene, sessionId, prompt, snapshotModel, snapshotProvider, snapshotBinding,
                auditContext, projectId, chatSkillSection, toolEventListener, null);
    }

    private NativeAgentRequest(Scene scene, Long sessionId, String prompt,
                               String snapshotModel, String snapshotProvider, String snapshotBinding,
                               NativeAgentAuditContext auditContext, Long projectId, String chatSkillSection,
                               ToolEventListener toolEventListener,
                               java.util.List<com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage> seedMessages) {
        this.scene = scene == null ? Scene.CHAT : scene;
        this.sessionId = sessionId;
        this.prompt = prompt;
        this.snapshotModel = snapshotModel;
        this.snapshotProvider = snapshotProvider;
        this.snapshotBinding = snapshotBinding;
        this.auditContext = auditContext;
        this.projectId = projectId;
        this.chatSkillSection = chatSkillSection;
        this.toolEventListener = toolEventListener;
        this.seedMessages = seedMessages;
    }

    /** 挂载工具调用监听（不可变对象：返回携带监听器的副本）。 */
    public NativeAgentRequest withToolEventListener(ToolEventListener listener) {
        return new NativeAgentRequest(scene, sessionId, prompt, snapshotModel, snapshotProvider,
                snapshotBinding, auditContext, projectId, chatSkillSection, listener, seedMessages);
    }

    /** W3/TODO-168：挂载续跑种子消息（不可变对象：返回携带种子的副本）。 */
    public NativeAgentRequest withSeedMessages(
            java.util.List<com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage> seeds) {
        return new NativeAgentRequest(scene, sessionId, prompt, snapshotModel, snapshotProvider,
                snapshotBinding, auditContext, projectId, chatSkillSection, toolEventListener, seeds);
    }

    public static NativeAgentRequest audit(Long sessionId, String prompt,
                                           String snapshotModel, String snapshotProvider, String snapshotBinding) {
        return new NativeAgentRequest(Scene.AUDIT, sessionId, prompt,
                snapshotModel, snapshotProvider, snapshotBinding, null, null);
    }

    public static NativeAgentRequest auditGraph(Long sessionId, String prompt,
                                                String snapshotModel, String snapshotProvider, String snapshotBinding,
                                                NativeAgentAuditContext auditContext) {
        Long projectId = auditContext != null ? auditContext.getProjectId() : null;
        return new NativeAgentRequest(Scene.AUDIT, sessionId, prompt,
                snapshotModel, snapshotProvider, snapshotBinding, auditContext, projectId);
    }

    public static NativeAgentRequest chat(Long sessionId, String prompt) {
        return chat(sessionId, prompt, null);
    }

    public static NativeAgentRequest chat(Long sessionId, String prompt, Long projectId) {
        return chat(sessionId, prompt, projectId, null);
    }

    /** snapshotModel：项目级 RAG 模型覆盖/系统 RAG_LLM 绑定，仅覆盖模型名（凭据沿用系统绑定条目）。 */
    public static NativeAgentRequest chat(Long sessionId, String prompt, Long projectId, String snapshotModel) {
        return new NativeAgentRequest(Scene.CHAT, sessionId, prompt, snapshotModel, null, null, null, projectId);
    }

    /** chatSkillSection：controller 解析命中的对话技能注入段（null = 本轮无技能命中）。 */
    public static NativeAgentRequest chat(Long sessionId, String prompt, Long projectId, String snapshotModel,
                                          String chatSkillSection) {
        return new NativeAgentRequest(Scene.CHAT, sessionId, prompt, snapshotModel, null, null, null, projectId,
                chatSkillSection);
    }

    public static NativeAgentRequest report(String prompt) {
        return new NativeAgentRequest(Scene.REPORT, null, prompt, null, null, null, null, null);
    }

    public static NativeAgentRequest report(String prompt, Long projectId) {
        return new NativeAgentRequest(Scene.REPORT, null, prompt, null, null, null, null, projectId);
    }

    public Scene getScene() {
        return scene;
    }

    public Long getSessionId() {
        return sessionId;
    }

    public String getPrompt() {
        return prompt;
    }

    public String getSnapshotModel() {
        return snapshotModel;
    }

    public String getSnapshotProvider() {
        return snapshotProvider;
    }

    public String getSnapshotBinding() {
        return snapshotBinding;
    }

    public NativeAgentAuditContext getAuditContext() {
        return auditContext;
    }

    public Long getProjectId() {
        return projectId;
    }

    public String getChatSkillSection() {
        return chatSkillSection;
    }

    public ToolEventListener getToolEventListener() {
        return toolEventListener;
    }

    /** W3/TODO-168：续跑种子消息（null=常规调用）。 */
    public java.util.List<com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage> getSeedMessages() {
        return seedMessages;
    }

    public boolean requireIntactContextChain() {
        return scene == Scene.AUDIT;
    }
}
