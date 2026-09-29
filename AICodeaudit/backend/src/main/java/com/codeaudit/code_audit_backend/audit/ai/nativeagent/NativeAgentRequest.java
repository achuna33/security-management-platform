package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

/**
 * 自建 Agent 一次调用的入参。审计走上下文链校验；聊天/报告走自由会话。
 */
public final class NativeAgentRequest {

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

    private NativeAgentRequest(Scene scene, Long sessionId, String prompt,
                               String snapshotModel, String snapshotProvider, String snapshotBinding,
                               NativeAgentAuditContext auditContext, Long projectId) {
        this.scene = scene == null ? Scene.CHAT : scene;
        this.sessionId = sessionId;
        this.prompt = prompt;
        this.snapshotModel = snapshotModel;
        this.snapshotProvider = snapshotProvider;
        this.snapshotBinding = snapshotBinding;
        this.auditContext = auditContext;
        this.projectId = projectId;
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

    public boolean requireIntactContextChain() {
        return scene == Scene.AUDIT;
    }
}
