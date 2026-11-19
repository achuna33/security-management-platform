package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import com.codeaudit.code_audit_backend.audit.ai.CallChainAuditContext;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 审计内循环上下文（FULL_ONCE / SEGMENTED 点名）。补码签名集合与 Orchestrator 共享，避免双补码。
 */
public final class NativeAgentAuditContext {

    public interface ChunkResolver {
        String resolve(AiAuditAnswerParser.ParsedAiAnswer parsed, Set<String> supplementedSignatures);
    }

    private Long projectId;
    private Long defectId;
    private CallChainAuditContext callChain;
    private ProjectArchiveSession archiveSession;
    private final Set<String> supplementedSignatures = new LinkedHashSet<String>();
    private int maxInnerRounds = 2;
    private int maxCharsPerRound = 24000;
    /** TODO-224：每调用轮次预算覆盖（0=不覆盖——用全局 scene.audit.turns；补码轮/段轮由编排器注入）。 */
    private int turnsOverride;
    private ChunkResolver chunkResolver;
    private boolean innerSupplementEnabled;
    private com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext evidenceContext;
    private final com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger evidenceLedger =
            new com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger();
    private final java.util.Map<String, com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle> additionalSources =
            new java.util.LinkedHashMap<String, com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle>();

    public com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext getEvidenceContext() { return evidenceContext; }

    public void setEvidenceContext(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext context) {
        evidenceContext = context;
        if (context != null) evidenceLedger.bind(context);
    }

    public com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger getEvidenceLedger() { return evidenceLedger; }

    public void registerSourceEvidence(com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle source) {
        if (source != null && source.getDeliveryReceiptId() != null) additionalSources.put(source.getDeliveryReceiptId(), source);
    }

    public void registerSupplementOutput(String output) {
        if (output == null || !output.trim().startsWith("{")) return;
        try {
            com.alibaba.fastjson2.JSONObject root = com.alibaba.fastjson2.JSON.parseObject(output);
            if (root.getIntValue("contractVersion") == 2
                    && com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch.KIND.equals(root.getString("kind"))) {
                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch batch =
                        com.alibaba.fastjson2.JSON.parseObject(output,
                                com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBatch.class);
                if (batch.getSources() != null) for (com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle source : batch.getSources()) {
                    registerSourceEvidence(source);
                }
            }
        } catch (RuntimeException ignored) { }
    }

    public java.util.List<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle> sourceEvidence() {
        java.util.List<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle> sources =
                new java.util.ArrayList<com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle>(additionalSources.values());
        if (callChain != null) {
            for (java.util.List<com.codeaudit.code_audit_backend.audit.ai.CallChainFrame> frames :
                    java.util.Arrays.asList(callChain.getFrames(), callChain.getChainFrames(), callChain.getRelatedFrames())) {
                if (frames != null) for (com.codeaudit.code_audit_backend.audit.ai.CallChainFrame frame : frames) {
                    if (frame != null && frame.getSourceEvidence() != null) {
                        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle source =
                                com.alibaba.fastjson2.JSON.parseObject(com.alibaba.fastjson2.JSON.toJSONString(frame.getSourceEvidence()),
                                        com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle.class);
                        source.setContent(frame.getMethodBlock());
                        sources.add(source);
                    }
                }
            }
        }
        return sources;
    }

    /**
     * TODO-212/PR-A（TODO-213）：控制范式标记——缺陷类型属「控制缺失型」
     * （{@link com.codeaudit.code_audit_backend.audit.ai.AuditParadigmRouting}）时，
     * PI 路径为该次审计派生带检索工具（search_security_config/read_source_file）的工具箱视图。
     */
    private boolean controlParadigm;

    /**
     * TODO-222：秘密范式标记——缺陷类型属硬编码凭证族
     * （{@link com.codeaudit.code_audit_backend.audit.ai.AuditParadigmRouting#isSecretParadigm}）时，
     * PI 路径为该次审计派生带检索工具（read_source_file/grep_source）的工具箱视图，
     * 供三问中 credential_usage（常量用途追踪）与 exposure_context（配置覆盖核查）跨文件自证。
     */
    private boolean secretParadigm;

    /** S9/TODO-077 Phase C：取消桥——编排器取消传导到运行时（AgentGraphRunner onTurnStarted 回查）。 */
    private volatile boolean cancelled;

    public Long getProjectId() {
        return projectId;
    }

    public void setProjectId(Long projectId) {
        this.projectId = projectId;
    }

    public Long getDefectId() {
        return defectId;
    }

    public void setDefectId(Long defectId) {
        this.defectId = defectId;
    }

    public CallChainAuditContext getCallChain() {
        return callChain;
    }

    public void setCallChain(CallChainAuditContext callChain) {
        this.callChain = callChain;
    }

    public ProjectArchiveSession getArchiveSession() {
        return archiveSession;
    }

    public void setArchiveSession(ProjectArchiveSession archiveSession) {
        this.archiveSession = archiveSession;
    }

    public Set<String> getSupplementedSignatures() {
        return supplementedSignatures;
    }

    public int getMaxInnerRounds() {
        return maxInnerRounds;
    }

    public void setMaxInnerRounds(int maxInnerRounds) {
        this.maxInnerRounds = Math.max(0, maxInnerRounds);
    }

    public int getMaxCharsPerRound() {
        return maxCharsPerRound;
    }

    public void setMaxCharsPerRound(int maxCharsPerRound) {
        this.maxCharsPerRound = maxCharsPerRound;
    }

    public int getTurnsOverride() {
        return turnsOverride;
    }

    public void setTurnsOverride(int turnsOverride) {
        this.turnsOverride = Math.max(0, turnsOverride);
    }

    public ChunkResolver getChunkResolver() {
        return chunkResolver;
    }

    public void setChunkResolver(ChunkResolver chunkResolver) {
        this.chunkResolver = chunkResolver;
    }

    public boolean isInnerSupplementEnabled() {
        return innerSupplementEnabled;
    }

    public void setInnerSupplementEnabled(boolean innerSupplementEnabled) {
        this.innerSupplementEnabled = innerSupplementEnabled;
    }

    public boolean isControlParadigm() {
        return controlParadigm;
    }

    public void setControlParadigm(boolean controlParadigm) {
        this.controlParadigm = controlParadigm;
    }

    public boolean isSecretParadigm() {
        return secretParadigm;
    }

    public void setSecretParadigm(boolean secretParadigm) {
        this.secretParadigm = secretParadigm;
    }

    public boolean isCancelled() {
        return cancelled;
    }

    public void setCancelled(boolean cancelled) {
        this.cancelled = cancelled;
    }
}
