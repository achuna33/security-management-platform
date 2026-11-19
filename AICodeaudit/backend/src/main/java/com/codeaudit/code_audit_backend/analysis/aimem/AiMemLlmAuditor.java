package com.codeaudit.code_audit_backend.analysis.aimem;

import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventRecord;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventService;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisRunService;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import com.codeaudit.code_audit_backend.analysis.UnifiedFindingFingerprint;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.scan.ScanProgressReporter;
import com.codeaudit.code_audit_backend.scan.ScanStage;
import com.codeaudit.code_audit_backend.model.AnalysisRun;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;

@Component
@RequiredArgsConstructor
public class AiMemLlmAuditor {

    private static final ObjectMapper CHECKPOINT_MAPPER = new ObjectMapper();
    private static final String SHARD_PROGRESS_KEY = "shardProgress";

    private final AiMemEngineProperties properties;
    private final AiMemPlaybookResources playbookResources;
    private final SkillEngineInvoker skillEngineInvoker;
    private final PiAgentAuditor piAgentAuditor;
    private final AgentExecutionEventService executionEventService;

    /** Optional for lightweight/unit deployments; production persists run checkpoints. */
    @Autowired(required = false)
    private AnalysisRunService analysisRunService;

    public AiMemAuditOutcome run(AnalysisRequest request, Path artifactPath,
                                 AiMemRunContext runContext) throws IOException {
        String degradedReason = null;
        List<AuditLlmMessage> conversation = new ArrayList<AuditLlmMessage>();
        List<UnifiedFinding> agentCheckpointFindings = new ArrayList<UnifiedFinding>();
        com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger.Continuation continuation = null;
        if (properties.isAgentEnabled() && piAgentAuditor != null) {
            runContext.checkAbort();
            ScanProgressReporter reporter = request.getScanExecutionContext() != null
                    ? request.getScanExecutionContext().getProgressReporter() : null;
            PiAgentAuditor.AiMemAgentOutcome agentOutcome = null;
            try {
                agentOutcome = piAgentAuditor.runOutcome(
                        request, artifactPath, reporter, runContext, conversation);
            } catch (IOException | RuntimeException unsupported) {
                if (!isToolCapabilityError(unsupported)) {
                    throw unsupported;
                }
                // A few gateways accept ordinary chat but reject a request
                // containing tools.  Preserve the failure reason and continue
                // through the bounded compatibility path; that path is forced
                // PARTIAL below, so a large artifact cannot look exhaustive.
                degradedReason = "AI_MEM_AGENT_TOOLS_UNSUPPORTED";
            }
            if (agentOutcome != null) {
                continuation = agentOutcome.continuation();
                List<UnifiedFinding> agentFindings = agentOutcome.getFindings();
                if (agentOutcome.isSubmitted()) {
                    Map<String, Object> summary = agentOutcome.getAuditSummary();
                    if (summary == null) {
                        summary = AuditSummaryValidator.partialFallback("agent omitted auditSummary");
                    }
                    // TODO-160：透传 Agent 轮数给引擎预算绑定（BUDGET_TURNS 界）
                    return new AiMemAuditOutcome(agentFindings, null, summary,
                            agentOutcome.getTurnsUsed());
                }
                // A provider can end the tool loop after emitting a useful
                // checkpoint but before submit_findings.  Preserve those rows when
                // the compatibility one-shot path is used; previously the
                // fallback silently replaced them with its bounded excerpt.
                if (agentFindings != null) {
                    agentCheckpointFindings.addAll(agentFindings);
                }
                if (!StringUtils.hasText(degradedReason)) {
                    degradedReason = "AI_MEM_AGENT_TO_ONESHOT";
                }
            }
        }
        runContext.checkAbort();
        long started = System.currentTimeMillis();
        int turn = (int) conversation.stream().filter(message -> "assistant".equals(message.getRole())).count() + 1;
        event(request, "RUN_START", "RUNNING", turn, null, null, null, fields("degradedReason", degradedReason));
        try {
            boolean hasContext = !conversation.isEmpty()
                    && !"AI_MEM_AGENT_TOOLS_UNSUPPORTED".equals(degradedReason);
            String prompt;
            if (hasContext) {
                AuditLlmMessage instruction = AuditLlmMessage.system(
                        "工具执行阶段已经结束，现在仅整理已有审计证据。不要调用工具，必须以 findings JSON 对象输出结论。");
                conversation.add(instruction);
                event(request, "MESSAGE", "SUCCESS", turn, "system", null, null, fields("content", instruction.getContent()));
                prompt = "请基于上文全部工具输出和已收集的证据完成审计，不要重新开始。"
                        + "只输出一个 findings JSON；除 findings 外必须带 auditSummary（status、inventory、coverage、unresolved、exclusions、limitations、reviewPasses）；每条对象必须有 title,type,severity,file,line,methodName,description,recommendation,ruleCode,proofStatus,confidence,evidence,httpRequests；evidence 必须非空，未知值用 0、空字符串或空数组，必填字段禁止 null。"
                        + "有 HTTP 入口时 httpRequests 至少给出一个含 raw 的完整请求（Host: target.invalid）；没有入口时传空数组并说明缺失原因，禁止编造请求。"
                        + "不要只查鉴权或第一个 Sink；至少逐项复核入口/身份、注入/数据流、文件/跨边界、业务状态、配置/部署五类 pass，并保留同一入口的兄弟分支和独立 Sink。仅在已有证据支持时报告发现；确无发现输出 {\"findings\":[]}。";
            } else {
                // Providers which reject tools used to receive only the first
                // ranked window.  Run bounded, deterministic source shards so
                // sibling controllers/configuration are not silently dropped.
                return runOneShotShards(request, artifactPath, runContext, agentCheckpointFindings,
                        degradedReason, started, turn);
            }
            conversation.add(AuditLlmMessage.user(prompt));
            event(request, "MESSAGE", "SUCCESS", turn, "user", null, null, fields("content", prompt));
            event(request, "MODEL_REQUEST", "RUNNING", turn, null, null, null,
                    fields("messageCount", conversation.size(), "preservedContext", hasContext));
            long modelStarted = System.currentTimeMillis();
            AuditLlmResult result;
            try {
                result = hasContext ? continuation == null ? skillEngineInvoker.completeTurn(conversation, null, null)
                        : skillEngineInvoker.completeTurnWithEvidence(conversation, null, null, continuation)
                        : fromStream(skillEngineInvoker.stream(null, prompt, null));
            } catch (RuntimeException error) {
                event(request, "MODEL_RESPONSE", "FAILED", turn, null, null,
                        System.currentTimeMillis() - modelStarted,
                        fields("errorCode", error.getClass().getSimpleName(), "errorMessage", error.getMessage()));
                throw error;
            }
            boolean failed = result == null || result.isTimedOut() || StringUtils.hasText(result.getError())
                    || !result.hasAnswer() || !isExpectedTerminalResult(result);
            event(request, "MODEL_RESPONSE", failed ? "FAILED" : "SUCCESS", turn, null,
                    result != null ? result.getModel() : null, System.currentTimeMillis() - modelStarted,
                    result == null ? fields("errorCode", "EMPTY_RESPONSE")
                            : fields("promptTokens", result.getPromptTokens(), "completionTokens", result.getCompletionTokens(),
                                    "finishReason", result.getFinishReason(), "timedOut", result.isTimedOut(),
                                    "errorCode", result.getErrorCode(), "errorMessage", result.getError()));
            if (result == null) {
                throw new IOException("AI 技能引擎未返回模型结果");
            }
            runContext.recordUsage(result);
            if (result.hasAnswer() || StringUtils.hasText(result.getFullThinking()) || result.hasToolCalls()) {
                event(request, "MESSAGE", "SUCCESS", turn, "assistant", result.getModel(), null,
                        fields("content", result.getFullAnswer(), "reasoningContent", result.getFullThinking(),
                                "toolCalls", result.getToolCalls()));
            }
            runContext.checkAbort();
            if (result.isTimedOut()) {
                throw new IOException("AI 技能引擎模型响应超时，审计尚未完成");
            }
            if (StringUtils.hasText(result.getError())) {
                throw new IOException("AI 技能引擎模型调用失败，审计尚未完成: " + result.getError());
            }
            if (!isExpectedTerminalResult(result)) {
                throw new IOException("AI 技能引擎模型异常结束（finishReason="
                        + result.getFinishReason() + "），审计尚未完成");
            }
            ParsedFindings parsed = completeFindings(result.getFullAnswer());
            List<UnifiedFinding> findings = mergeFindings(agentCheckpointFindings, parsed.findings);
            event(request, "RUN_END", "SUCCESS", turn, null, result.getModel(),
                    System.currentTimeMillis() - started, fields("findingCount", findings.size()));
            Map<String, Object> summary = parsed.auditSummary != null
                    ? parsed.auditSummary
                    : AuditSummaryValidator.partialFallback("one-shot output omitted auditSummary");
            // The one-shot path only receives a bounded, ranked source excerpt;
            // it has no complete find/read trace and therefore must never claim
            // an exhaustive audit even if the model says COMPLETE.
            summary = AuditSummaryValidator.forcePartial(summary,
                    StringUtils.hasText(degradedReason)
                            ? "bounded one-shot fallback: " + degradedReason
                            : "one-shot source context was bounded");
            summary.remove("evidenceDelivery");
            if (result.getEvidenceDelivery() != null) {
                summary.put("evidenceDelivery", com.alibaba.fastjson2.JSON.toJSON(result.getEvidenceDelivery()));
            } else {
                com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport unproven =
                        new com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport();
                unproven.getLimitations().add("ONESHOT_DELIVERY_UNPROVEN");
                summary.put("evidenceDelivery", com.alibaba.fastjson2.JSON.toJSON(unproven));
            }
            return new AiMemAuditOutcome(findings, degradedReason, summary);
        } catch (IOException | RuntimeException error) {
            event(request, "RUN_END", runContext.isCancelled() ? "CANCELLED" : "FAILED", turn,
                    null, null, System.currentTimeMillis() - started,
                    fields("errorCode", error instanceof AiMemRunAbortedException
                            ? ((AiMemRunAbortedException) error).getCode() : error.getClass().getSimpleName(),
                            "errorMessage", error.getMessage()));
            throw error;
        }
    }

    /**
     * Compatibility path for a model gateway without function/tool support.
     * Each shard is independently bounded, parsed and merged; if a later shard
     * fails, earlier findings are returned with an explicit PARTIAL debt rather
     * than being discarded or presented as a clean project-wide result.
     */
    private AiMemAuditOutcome runOneShotShards(AnalysisRequest request, Path artifactPath,
                                                AiMemRunContext runContext,
                                                List<UnifiedFinding> checkpointFindings,
                                                String degradedReason, long started, int turn)
            throws IOException {
        int shardSize = Math.max(1, properties.getMaxFiles());
        AiMemSourceInventory.SourceShardPage firstPage = AiMemSourceInventory.readShardPage(
                artifactPath, shardSize, properties.getMaxFileChars(), properties.getOneShotMaxShards(), 0);
        int totalCandidates = firstPage.getTotalCandidates();
        int totalShards = shardCount(totalCandidates, shardSize);
        ShardCheckpoint checkpoint = loadShardCheckpoint(request,
                firstPage.getInventoryFingerprint(), totalCandidates, shardSize, totalShards);
        int startOffset = checkpoint.nextOffset;
        if (startOffset > totalCandidates) {
            checkpoint = ShardCheckpoint.empty();
            startOffset = 0;
        }
        // A legacy checkpoint only had a page-local completed count.  Bind it
        // to the old page width before loading the corresponding source page.
        if (startOffset == 0 && checkpoint.completed > 0 && checkpoint.legacy) {
            startOffset = Math.min(totalCandidates, checkpoint.completed * shardSize);
        }
        AiMemSourceInventory.SourceShardPage page = startOffset == 0
                ? firstPage
                : AiMemSourceInventory.readShardPage(artifactPath, shardSize,
                        properties.getMaxFileChars(), properties.getOneShotMaxShards(), startOffset);
        List<List<AiMemSourceInventory.SourceSnippet>> shards = page.getShards();
        if (shards.isEmpty() && totalCandidates == 0) {
            shards = new ArrayList<List<AiMemSourceInventory.SourceSnippet>>();
            shards.add(new ArrayList<AiMemSourceInventory.SourceSnippet>());
            totalShards = 1;
        }
        List<String> shardKeys = shardKeys(shards);
        List<UnifiedFinding> findings = new ArrayList<UnifiedFinding>(checkpoint.findings);
        AiMemShardDelivery shardDelivery = new AiMemShardDelivery(checkpoint.completed);
        Map<String, Object> summary = shardDelivery.attach(unprovenShardDelivery(checkpoint.summary));
        int completed = checkpoint.completed;
        String effectiveDegradedReason = StringUtils.hasText(degradedReason)
                ? degradedReason : "AI_MEM_ONESHOT_SHARDED";
        persistShardCheckpoint(request, shardKeys, completed, totalShards, findings, summary,
                null, null, "RUNNING", startOffset, totalCandidates,
                firstPage.getInventoryFingerprint(), page.hasMore());
        reportShardProgress(request, completed, totalShards);
        for (int index = 0; index < shards.size(); index++) {
            int globalShard = Math.min(totalShards, completed + 1);
            runContext.checkAbort();
            EvidenceDeliveryLedger shardLedger = new EvidenceDeliveryLedger();
            String prompt = buildPrompt(request, shards.get(index), shardLedger);
            int sourceCandidates = 0;
            for (AiMemSourceInventory.SourceSnippet snippet : shards.get(index)) {
                if (snippet.getSourceEvidence() != null) sourceCandidates++;
            }
            prompt += "\n当前为源码分片 " + globalShard + "/" + totalShards
                    + "。只基于本分片报告有证据的发现；分片之间可能存在跨文件调用链，"
                    + "不要把本分片当作全项目完整审计，auditSummary.status 必须使用 PARTIAL，"
                    + "并在 unresolved/limitations 写明需要跨分片复核。\n";
            event(request, "MESSAGE", "SUCCESS", turn, "user", null, null,
                    fields("content", prompt, "shard", globalShard, "shardCount", totalShards,
                            "candidateOffset", page.getStartOffset() + index * shardSize));
            event(request, "MODEL_REQUEST", "RUNNING", turn, null, null, null,
                    fields("messageCount", 1, "preservedContext", false,
                            "shard", globalShard, "shardCount", totalShards));
            long modelStarted = System.currentTimeMillis();
            AuditLlmResult result;
            int shardOffset = Math.min(totalCandidates, page.getStartOffset() + index * shardSize);
            try {
                try {
                    result = fromStream(skillEngineInvoker.streamWithEvidence(null, prompt, null, null, null,
                            null, true, false, shardLedger));
                } finally {
                    shardDelivery.record(globalShard, shardOffset, prompt, shards.get(index).size(),
                            sourceCandidates, shardLedger.report());
                    summary = shardDelivery.attach(unprovenShardDelivery(summary));
                }
            } catch (RuntimeException error) {
                if (completed == 0 || error instanceof AiMemRunAbortedException) {
                    persistShardCheckpoint(request, shardKeys, completed, totalShards, findings, summary,
                            globalShard, error.getMessage(), "FAILED", shardOffset, totalCandidates,
                            firstPage.getInventoryFingerprint(), page.hasMore());
                    throw error;
                }
                return partialShardOutcome(request, runContext, checkpointFindings, findings, summary,
                        effectiveDegradedReason, started, turn, globalShard, error.getMessage(), shardKeys,
                        completed, totalShards, shardOffset, totalCandidates,
                        firstPage.getInventoryFingerprint(), page.hasMore());
            }
            boolean failed = result == null || result.isTimedOut() || StringUtils.hasText(result.getError())
                    || !result.hasAnswer() || !isExpectedTerminalResult(result);
            event(request, "MODEL_RESPONSE", failed ? "FAILED" : "SUCCESS", turn, null,
                    result != null ? result.getModel() : null, System.currentTimeMillis() - modelStarted,
                    result == null ? fields("errorCode", "EMPTY_RESPONSE", "shard", globalShard)
                            : fields("promptTokens", result.getPromptTokens(),
                                    "completionTokens", result.getCompletionTokens(),
                                    "finishReason", result.getFinishReason(), "timedOut", result.isTimedOut(),
                                    "errorCode", result.getErrorCode(), "errorMessage", result.getError(),
                                    "shard", globalShard, "shardCount", totalShards));
            if (result == null) {
                if (completed == 0) {
                    persistShardCheckpoint(request, shardKeys, completed, totalShards, findings, summary,
                            globalShard, "empty model response", "FAILED", shardOffset, totalCandidates,
                            firstPage.getInventoryFingerprint(), page.hasMore());
                    throw new IOException("AI 技能引擎未返回模型结果");
                }
                return partialShardOutcome(request, runContext, checkpointFindings, findings, summary,
                        effectiveDegradedReason, started, turn, globalShard, "empty model response", shardKeys,
                        completed, totalShards, shardOffset, totalCandidates,
                        firstPage.getInventoryFingerprint(), page.hasMore());
            }
            runContext.recordUsage(result);
            if (result.hasAnswer() || StringUtils.hasText(result.getFullThinking())) {
                event(request, "MESSAGE", "SUCCESS", turn, "assistant", result.getModel(), null,
                        fields("content", result.getFullAnswer(), "reasoningContent", result.getFullThinking(),
                                "shard", globalShard, "shardCount", totalShards));
            }
            if (result.isTimedOut() || StringUtils.hasText(result.getError())
                    || !isExpectedTerminalResult(result)) {
                String reason = result.isTimedOut() ? "model response timed out"
                        : StringUtils.hasText(result.getError()) ? result.getError()
                        : "model finishReason=" + result.getFinishReason();
                if (completed == 0) {
                    persistShardCheckpoint(request, shardKeys, completed, totalShards, findings, summary,
                            globalShard, reason, "FAILED", shardOffset, totalCandidates,
                            firstPage.getInventoryFingerprint(), page.hasMore());
                    throw new IOException("AI 技能引擎模型调用失败，审计尚未完成: " + reason);
                }
                return partialShardOutcome(request, runContext, checkpointFindings, findings, summary,
                        effectiveDegradedReason, started, turn, globalShard, reason, shardKeys,
                        completed, totalShards, shardOffset, totalCandidates,
                        firstPage.getInventoryFingerprint(), page.hasMore());
            }
            ParsedFindings parsed;
            try {
                parsed = completeFindings(result.getFullAnswer());
            } catch (IOException invalid) {
                if (completed == 0) {
                    persistShardCheckpoint(request, shardKeys, completed, totalShards, findings, summary,
                            globalShard, invalid.getMessage(), "FAILED", shardOffset, totalCandidates,
                            firstPage.getInventoryFingerprint(), page.hasMore());
                    throw invalid;
                }
                return partialShardOutcome(request, runContext, checkpointFindings, findings, summary,
                        effectiveDegradedReason, started, turn, globalShard, invalid.getMessage(), shardKeys,
                        completed, totalShards, shardOffset, totalCandidates,
                        firstPage.getInventoryFingerprint(), page.hasMore());
            }
            findings = mergeFindings(findings, parsed.findings);
            summary = shardDelivery.attach(unprovenShardDelivery(mergeAuditSummaries(summary, parsed.auditSummary)));
            int nextOffset = Math.min(totalCandidates, page.getStartOffset() + (index + 1) * shardSize);
            completed = totalCandidates == 0
                    ? 1 : Math.min(totalShards, shardCount(nextOffset, shardSize));
            persistShardCheckpoint(request, shardKeys, completed, totalShards, findings, summary,
                    null, null, "RUNNING", nextOffset, totalCandidates,
                    firstPage.getInventoryFingerprint(), page.hasMore());
            reportShardProgress(request, completed, totalShards);
        }
        List<UnifiedFinding> merged = mergeFindings(checkpointFindings, findings);
        if (page.hasMore()) {
            Map<String, Object> pageSummary = AuditSummaryValidator.forcePartial(summary,
                    "bounded one-shot source page completed " + completed + "/" + totalShards
                            + "; more source candidates remain and require a resumable retry");
            attachShardProgress(pageSummary, shardKeys, completed, totalShards, null, null, "RUNNING",
                    page.getNextOffset(), totalCandidates, firstPage.getInventoryFingerprint(), true);
            addShardDebt(pageSummary, completed, totalShards, null);
            persistShardCheckpoint(request, shardKeys, completed, totalShards, findings, summary,
                    null, null, "RUNNING", page.getNextOffset(), totalCandidates,
                    firstPage.getInventoryFingerprint(), true);
            event(request, "RUN_END", "PARTIAL", turn, null, null,
                    System.currentTimeMillis() - started,
                    fields("findingCount", merged.size(), "shardCount", totalShards,
                            "completedShards", completed,
                            "remainingCandidates", totalCandidates - page.getNextOffset(),
                            "degradedReason", effectiveDegradedReason));
            return new AiMemAuditOutcome(merged, effectiveDegradedReason, pageSummary);
        }
        Map<String, Object> finalSummary = AuditSummaryValidator.forcePartial(summary,
                "bounded one-shot source shards completed " + completed + "/" + totalShards
                        + "; cross-shard call chains still require a resumable tool audit");
        attachShardProgress(finalSummary, shardKeys, completed, totalShards, null, null, "COMPLETE",
                totalCandidates, totalCandidates, firstPage.getInventoryFingerprint(), false);
        addShardDebt(finalSummary, completed, totalShards, null);
        event(request, "RUN_END", "PARTIAL", turn, null, null,
                System.currentTimeMillis() - started,
                fields("findingCount", merged.size(), "shardCount", totalShards,
                        "completedShards", completed, "degradedReason", effectiveDegradedReason));
        return new AiMemAuditOutcome(merged, effectiveDegradedReason, finalSummary);
    }

    private AiMemAuditOutcome partialShardOutcome(AnalysisRequest request, AiMemRunContext runContext,
                                                   List<UnifiedFinding> checkpointFindings,
                                                   List<UnifiedFinding> findings,
                                                   Map<String, Object> summary,
                                                   String degradedReason, long started, int turn,
                                                   int failedShard, String reason, List<String> shardKeys,
                                                   int completed, int total, int nextOffset,
                                                   int totalCandidates, String inventoryFingerprint,
                                                   boolean hasMore) {
        List<UnifiedFinding> merged = mergeFindings(checkpointFindings, findings);
        Map<String, Object> partial = AuditSummaryValidator.forcePartial(summary,
                "one-shot shard " + failedShard + " failed after earlier shards: "
                        + defaultText(reason, "unknown shard failure"));
        attachShardProgress(partial, shardKeys, completed, total, failedShard, reason, "FAILED",
                nextOffset, totalCandidates, inventoryFingerprint, hasMore);
        addShardDebt(partial, completed, total, reason);
        persistShardCheckpoint(request, shardKeys, completed, total, findings, summary,
                failedShard, reason, "FAILED", nextOffset, totalCandidates,
                inventoryFingerprint, hasMore);
        event(request, "RUN_END", "PARTIAL", turn, null, null,
                System.currentTimeMillis() - started,
                fields("findingCount", merged.size(), "failedShard", failedShard,
                        "degradedReason", degradedReason, "partial", true));
        return new AiMemAuditOutcome(merged, degradedReason, partial);
    }

    /**
     * Restore a deterministic one-shot cursor after a worker restart/retry.
     * The artifact hash and ordered shard paths are part of the identity; a
     * changed upload never reuses findings from the previous artifact.
     */
    private ShardCheckpoint loadShardCheckpoint(AnalysisRequest request,
                                                 String inventoryFingerprint,
                                                 int totalCandidates, int shardSize,
                                                 int totalShards) {
        if (analysisRunService == null || request == null
                || !StringUtils.hasText(request.getAnalysisRunId())) {
            return ShardCheckpoint.empty();
        }
        AnalysisRun run;
        try {
            run = analysisRunService.find(request.getAnalysisRunId()).orElse(null);
        } catch (RuntimeException ignored) {
            return ShardCheckpoint.empty();
        }
        if (run == null || run.getStatus() == AnalysisRun.RunStatus.CANCELLED
                || !StringUtils.hasText(run.getAuditSummaryJson())) {
            return ShardCheckpoint.empty();
        }
        try {
            Map<?, ?> envelope = CHECKPOINT_MAPPER.readValue(run.getAuditSummaryJson(), Map.class);
            Object rawProgress = envelope.get(SHARD_PROGRESS_KEY);
            if (!(rawProgress instanceof Map)) {
                return ShardCheckpoint.empty();
            }
            Map<?, ?> progress = (Map<?, ?>) rawProgress;
            if (progress.get("mode") != null
                    && !"ONE_SHOT".equals(String.valueOf(progress.get("mode")))) {
                return ShardCheckpoint.empty();
            }
            if (run.getStatus() == AnalysisRun.RunStatus.COMPLETED) {
                Object resumable = progress.get("resumable");
                if (!(resumable instanceof Boolean) || !((Boolean) resumable).booleanValue()) {
                    return ShardCheckpoint.empty();
                }
            }
            String expectedSha = request.getArtifactSha256();
            String storedSha = progress.get("artifactSha256") == null
                    ? "" : String.valueOf(progress.get("artifactSha256"));
            if (StringUtils.hasText(expectedSha) && !expectedSha.equalsIgnoreCase(storedSha)) {
                return ShardCheckpoint.empty();
            }
            String storedFingerprint = progress.get("inventoryFingerprint") == null
                    ? "" : String.valueOf(progress.get("inventoryFingerprint"));
            if (StringUtils.hasText(storedFingerprint)
                    && !storedFingerprint.equalsIgnoreCase(defaultText(inventoryFingerprint, ""))) {
                return ShardCheckpoint.empty();
            }
            int completed = number(progress.get("completed"));
            completed = Math.max(0, Math.min(completed, totalShards));
            int nextOffset = number(progress.get("nextOffset"));
            if (nextOffset <= 0 && completed > 0) {
                nextOffset = Math.min(totalCandidates, completed * Math.max(1, shardSize));
            }
            nextOffset = Math.max(0, Math.min(nextOffset, totalCandidates));
            List<UnifiedFinding> findings = decodeFindings(progress.get("checkpointFindings"));
            Map<String, Object> summary = mapCopy(progress.get("summary"));
            boolean legacy = !StringUtils.hasText(storedFingerprint)
                    || progress.get("nextOffset") == null;
            return new ShardCheckpoint(completed, nextOffset, findings, summary, legacy);
        } catch (Exception ignored) {
            // A corrupt/legacy progress row must not prevent a fresh bounded
            // audit; the resulting run will overwrite it with a new cursor.
            return ShardCheckpoint.empty();
        }
    }

    private void persistShardCheckpoint(AnalysisRequest request, List<String> shardKeys,
                                        int completed, int total, List<UnifiedFinding> findings,
                                        Map<String, Object> summary, Integer failedShard,
                                        String failure, String status, int nextOffset,
                                        int totalCandidates, String inventoryFingerprint,
                                        boolean hasMore) {
        if (analysisRunService == null || request == null
                || !StringUtils.hasText(request.getAnalysisRunId())) {
            return;
        }
        Map<String, Object> envelope = summary == null
                ? AuditSummaryValidator.partialFallback("one-shot shard progress is in flight")
                : mapCopy(summary);
        if (envelope == null) {
            envelope = AuditSummaryValidator.partialFallback("one-shot shard progress is in flight");
        }
        attachShardProgress(envelope, shardKeys, completed, total, failedShard, failure, status,
                nextOffset, totalCandidates, inventoryFingerprint, hasMore);
        Map<String, Object> progress = mapCopy(envelope.get(SHARD_PROGRESS_KEY));
        if (progress == null) {
            return;
        }
        // Keep the accumulated public summary alongside the private cursor.
        // Without this snapshot a retry could restore completed findings but
        // silently drop unresolved/coverage counters from earlier shards.
        Map<String, Object> summarySnapshot = mapCopy(envelope);
        if (summarySnapshot != null) {
            summarySnapshot.remove(SHARD_PROGRESS_KEY);
            progress.put("summary", summarySnapshot);
        }
        // Findings are needed to resume without re-running completed shards.
        // They stay in the private checkpoint envelope and are removed from
        // the public final summary below.
        try {
            progress.put("checkpointFindings", CHECKPOINT_MAPPER.convertValue(
                    findings == null ? Collections.emptyList() : findings, List.class));
            progress.put("artifactSha256", defaultText(request.getArtifactSha256(), ""));
            envelope.put(SHARD_PROGRESS_KEY, progress);
            analysisRunService.saveAuditProgress(request.getAnalysisRunId(), envelope);
        } catch (RuntimeException ignored) {
            // Checkpointing is best effort; the live run still returns its
            // findings and explicitly reports PARTIAL if a shard is missing.
        }
    }

    private static void attachShardProgress(Map<String, Object> summary, List<String> shardKeys,
                                            int completed, int total, Integer failedShard,
                                            String failure, String status, int nextOffset,
                                            int totalCandidates, String inventoryFingerprint,
                                            boolean hasMore) {
        if (summary == null) {
            return;
        }
        Map<String, Object> progress = new LinkedHashMap<String, Object>();
        progress.put("version", Integer.valueOf(AuditSummaryValidator.SHARD_PROGRESS_VERSION));
        progress.put("mode", "ONE_SHOT");
        progress.put("status", defaultText(status, completed >= total ? "COMPLETE" : "RUNNING"));
        progress.put("completed", Integer.valueOf(Math.max(0, Math.min(completed, Math.max(1, total)))));
        progress.put("total", Integer.valueOf(Math.max(0, total)));
        progress.put("nextShard", Integer.valueOf(completed < total ? completed + 1 : 0));
        progress.put("resumable", Boolean.valueOf(hasMore || completed < total));
        progress.put("nextOffset", Integer.valueOf(Math.max(0, nextOffset)));
        progress.put("totalCandidates", Integer.valueOf(Math.max(0, totalCandidates)));
        progress.put("hasMore", Boolean.valueOf(hasMore));
        if (StringUtils.hasText(inventoryFingerprint)) {
            progress.put("inventoryFingerprint", inventoryFingerprint);
        }
        if (shardKeys != null) {
            progress.put("shardKeys", new ArrayList<String>(shardKeys));
        }
        if (failedShard != null) {
            progress.put("failedShard", failedShard);
        }
        if (StringUtils.hasText(failure)) {
            progress.put("failure", failure);
        }
        summary.put(SHARD_PROGRESS_KEY, progress);
    }

    private void reportShardProgress(AnalysisRequest request, int completed, int total) {
        if (request == null || request.getScanExecutionContext() == null
                || request.getScanExecutionContext().getProgressReporter() == null) {
            return;
        }
        int safeTotal = Math.max(1, total);
        int percent = 18 + (int) Math.round(64D * Math.max(0, Math.min(completed, safeTotal)) / safeTotal);
        request.getScanExecutionContext().getProgressReporter().update(percent, ScanStage.AI_AUDIT,
                "AI_MEM 兼容分片 " + completed + "/" + total
                        + (completed < total ? "（可从下一分片续跑）" : "（分片已遍历）"));
    }

    private static List<String> shardKeys(List<List<AiMemSourceInventory.SourceSnippet>> shards) {
        List<String> keys = new ArrayList<String>();
        if (shards == null) {
            return keys;
        }
        for (int i = 0; i < shards.size(); i++) {
            List<AiMemSourceInventory.SourceSnippet> shard = shards.get(i);
            StringBuilder key = new StringBuilder().append(i + 1).append(':');
            if (shard != null) {
                for (AiMemSourceInventory.SourceSnippet snippet : shard) {
                    if (snippet != null) {
                        // Paths alone are not a safe resume identity: an upload can
                        // replace a file in-place while keeping the same ordered
                        // shard paths.  Bind the cursor to the bounded text that was
                        // actually sent to the provider (and to its truncation bit)
                        // so a retry never reuses findings from an older revision.
                        key.append(snippet.getPath()).append('#')
                                .append(stableSnippetDigest(snippet)).append('|');
                    }
                }
            }
            keys.add(key.toString());
        }
        return keys;
    }

    private static String stableSnippetDigest(AiMemSourceInventory.SourceSnippet snippet) {
        if (snippet == null) {
            return "null";
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            String content = snippet.getContent() == null ? "" : snippet.getContent();
            digest.update(content.getBytes(StandardCharsets.UTF_8));
            digest.update((byte) (snippet.isTruncated() ? 1 : 0));
            byte[] bytes = digest.digest();
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte value : bytes) {
                hex.append(Character.forDigit((value >>> 4) & 0x0f, 16));
                hex.append(Character.forDigit(value & 0x0f, 16));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException impossible) {
            // SHA-256 is required by every Java runtime.  Keep a deterministic
            // fallback for unusual providers rather than disabling resume safety.
            return Integer.toHexString((snippet.getContent() == null ? "" : snippet.getContent()).hashCode())
                    + (snippet.isTruncated() ? ":truncated" : ":full");
        }
    }

    private static boolean sameStrings(List<?> raw, List<String> expected) {
        if (raw == null || expected == null || raw.size() != expected.size()) {
            return false;
        }
        for (int i = 0; i < expected.size(); i++) {
            if (!expected.get(i).equals(String.valueOf(raw.get(i)))) {
                return false;
            }
        }
        return true;
    }

    private static int number(Object value) {
        if (value instanceof Number) {
            return Math.max(0, ((Number) value).intValue());
        }
        try {
            return value == null ? 0 : Math.max(0, Integer.parseInt(String.valueOf(value)));
        } catch (NumberFormatException ignored) {
            return 0;
        }
    }

    private static int shardCount(int candidates, int shardSize) {
        int safeCandidates = Math.max(0, candidates);
        int safeSize = Math.max(1, shardSize);
        if (safeCandidates == 0) {
            return 0;
        }
        return (safeCandidates + safeSize - 1) / safeSize;
    }

    private static List<UnifiedFinding> decodeFindings(Object value) {
        if (!(value instanceof List)) {
            return new ArrayList<UnifiedFinding>();
        }
        List<UnifiedFinding> result = new ArrayList<UnifiedFinding>();
        for (Object item : (List<?>) value) {
            if (!(item instanceof Map)) {
                continue;
            }
            try {
                UnifiedFinding finding = CHECKPOINT_MAPPER.convertValue(item, UnifiedFinding.class);
                if (finding != null) {
                    result.add(finding);
                }
            } catch (IllegalArgumentException ignored) {
                // Ignore one malformed checkpoint row; later runtime parsing
                // still validates all new model output strictly.
            }
        }
        return result;
    }

    private static Map<String, Object> mapCopy(Object value) {
        if (!(value instanceof Map)) {
            return null;
        }
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
            if (entry.getKey() != null) {
                result.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        }
        return result;
    }

    private static final class ShardCheckpoint {
        private final int completed;
        private final int nextOffset;
        private final List<UnifiedFinding> findings;
        private final Map<String, Object> summary;
        private final boolean legacy;

        private ShardCheckpoint(int completed, int nextOffset,
                                List<UnifiedFinding> findings,
                                Map<String, Object> summary, boolean legacy) {
            this.completed = completed;
            this.nextOffset = Math.max(0, nextOffset);
            this.findings = findings == null ? new ArrayList<UnifiedFinding>() : findings;
            this.summary = summary;
            this.legacy = legacy;
        }

        private static ShardCheckpoint empty() {
            return new ShardCheckpoint(0, 0, new ArrayList<UnifiedFinding>(), null, false);
        }
    }

    @SuppressWarnings("unchecked")
    private static void addShardDebt(Map<String, Object> summary, int completed, int total, String failure) {
        if (summary == null) {
            return;
        }
        Object raw = summary.get("unresolved");
        if (!(raw instanceof List)) {
            return;
        }
        List<Object> unresolved = (List<Object>) raw;
        Map<String, Object> debt = new LinkedHashMap<String, Object>();
        debt.put("kind", "runtime");
        debt.put("id", "oneshot-shards");
        debt.put("reason", "bounded source shard progress " + Math.max(0, completed) + "/" + Math.max(1, total)
                + (StringUtils.hasText(failure) ? "; failed: " + failure : ""));
        debt.put("nextAction", completed < total
                ? "resume from shard " + (Math.max(0, completed) + 1)
                : "rerun with a tool-capable provider to reconcile cross-file callers and sinks");
        boolean present = false;
        for (Object item : unresolved) {
            if (item instanceof Map && "oneshot-shards".equals(String.valueOf(((Map<?, ?>) item).get("id")))) {
                present = true;
                break;
            }
        }
        if (!present) {
            unresolved.add(debt);
        }
    }

    private static Map<String, Object> unprovenShardDelivery(Map<String, Object> summary) {
        Map<String, Object> result = AuditSummaryValidator.copy(summary);
        if (result == null) result = AuditSummaryValidator.partialFallback("source shard omitted auditSummary");
        com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport unproven =
                new com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport();
        unproven.getLimitations().add("ONESHOT_SHARD_DELIVERY_UNPROVEN");
        result.put("evidenceDelivery", com.alibaba.fastjson2.JSON.toJSON(unproven));
        return result;
    }

    private static Map<String, Object> mergeAuditSummaries(Map<String, Object> previous,
                                                             Map<String, Object> current) {
        if (previous == null) {
            return AuditSummaryValidator.copy(current);
        }
        if (current == null) {
            return AuditSummaryValidator.copy(previous);
        }
        Map<String, Object> merged = AuditSummaryValidator.copy(previous);
        if (merged == null) {
            merged = new LinkedHashMap<String, Object>();
        }
        mergeSummaryCounts(merged, current, "inventory", "services");
        mergeSummaryCounts(merged, current, "coverage", null);
        mergeSummaryArray(merged, current, "unresolved");
        mergeSummaryArray(merged, current, "exclusions");
        mergeSummaryArray(merged, current, "limitations");
        mergeSummaryArray(merged, current, "reviewPasses");
        merged.put("status", "PARTIAL");
        return merged;
    }

    @SuppressWarnings("unchecked")
    private static void mergeSummaryCounts(Map<String, Object> target, Map<String, Object> source,
                                            String section, String maxField) {
        Object targetRaw = target.get(section);
        Object sourceRaw = source.get(section);
        if (!(targetRaw instanceof Map) || !(sourceRaw instanceof Map)) {
            return;
        }
        Map<String, Object> values = new LinkedHashMap<String, Object>((Map<String, Object>) targetRaw);
        target.put(section, values);
        for (Map.Entry<?, ?> entry : ((Map<?, ?>) sourceRaw).entrySet()) {
            if (entry.getKey() == null || !(entry.getValue() instanceof Number)) {
                continue;
            }
            String key = String.valueOf(entry.getKey());
            int incoming = Math.max(0, ((Number) entry.getValue()).intValue());
            int existing = values.get(key) instanceof Number
                    ? Math.max(0, ((Number) values.get(key)).intValue()) : 0;
            values.put(key, Integer.valueOf(maxField != null && maxField.equals(key)
                    ? Math.max(existing, incoming) : existing + incoming));
        }
    }

    @SuppressWarnings("unchecked")
    private static void mergeSummaryArray(Map<String, Object> target, Map<String, Object> source, String key) {
        Object targetRaw = target.get(key);
        Object sourceRaw = source.get(key);
        if (!(targetRaw instanceof List) || !(sourceRaw instanceof java.util.Collection)) {
            return;
        }
        List<Object> values = new ArrayList<Object>((List<Object>) targetRaw);
        target.put(key, values);
        for (Object item : (java.util.Collection<?>) sourceRaw) {
            if (!values.contains(item)) {
                values.add(item);
            }
        }
    }

    private ParsedFindings completeFindings(String answer) throws IOException {
        JSONArray raw = AiMemFindingParser.extractArray(answer);
        if (raw == null) {
            throw new IOException("AI 技能引擎未产出有效 findings JSON，审计尚未完成");
        }
        List<UnifiedFinding> findings;
        try {
            // Keep the legacy cardinality check first so malformed/truncated arrays
            // are reported with their useful valid/total counts.
            findings = AiMemFindingParser.parse(answer, Math.max(1, raw.size()));
        } catch (RuntimeException invalid) {
            throw new IOException("AI 技能引擎 findings 包含无效条目，审计尚未完成", invalid);
        }
        if (findings.size() != raw.size()) {
            throw new IOException("AI 技能引擎 findings 包含无效条目（有效 " + findings.size()
                    + "/" + raw.size() + "），审计尚未完成");
        }
        if (findings.size() > Math.max(1, properties.getMaxFindings())) {
            throw new IOException("AI 技能引擎 findings 超过配置的数量上限，无法完整保存，审计尚未完成");
        }
        try {
            // Validate finding rows and the single top-level envelope first.  A
            // one-shot model may overclaim COMPLETE coverage; that claim is
            // downgraded below after we retain its counters and debt instead of
            // rejecting otherwise useful findings.
            AiMemFindingParser.parseStrict(answer, Math.max(1, raw.size()), false);
        } catch (RuntimeException invalid) {
            throw new IOException("AI 技能引擎 findings 包含无效条目，审计尚未完成: "
                    + invalid.getMessage(), invalid);
        }
        Map<String, Object> auditSummary = AiMemFindingParser.extractAuditSummary(answer);
        if (auditSummary != null) {
            String summaryError = AuditSummaryValidator.validate(auditSummary);
            if (summaryError != null) {
                auditSummary = AuditSummaryValidator.forcePartial(auditSummary,
                        "one-shot auditSummary downgraded: " + summaryError);
            }
        }
        return new ParsedFindings(findings, auditSummary);
    }

    private static final class ParsedFindings {
        private final List<UnifiedFinding> findings;
        private final Map<String, Object> auditSummary;

        private ParsedFindings(List<UnifiedFinding> findings, Map<String, Object> auditSummary) {
            this.findings = findings;
            this.auditSummary = auditSummary;
        }
    }

    static List<UnifiedFinding> mergeFindings(List<UnifiedFinding> first,
                                               List<UnifiedFinding> second) {
        java.util.LinkedHashMap<String, UnifiedFinding> merged =
                new java.util.LinkedHashMap<String, UnifiedFinding>();
        addFindings(merged, first);
        addFindings(merged, second);
        return new ArrayList<UnifiedFinding>(merged.values());
    }

    private static void addFindings(Map<String, UnifiedFinding> target,
                                    List<UnifiedFinding> findings) {
        if (findings == null) {
            return;
        }
        for (UnifiedFinding finding : findings) {
            if (finding == null) {
                continue;
            }
            String key;
            try {
                key = UnifiedFindingFingerprint.compute(finding);
            } catch (RuntimeException ignored) {
                key = "fallback-" + target.size() + "-" + String.valueOf(finding.getTitle());
            }
            if (!target.containsKey(key)) {
                target.put(key, finding);
            }
        }
    }

    private static AuditLlmResult fromStream(SkillEngineInvoker.EngineStreamOutcome outcome) {
        if (outcome == null) {
            return null;
        }
        AuditLlmResult result = new AuditLlmResult();
        result.setFullAnswer(outcome.getFullAnswer());
        result.setFullThinking(outcome.getFullThinking());
        result.setModel(outcome.getModel());
        result.setError(outcome.getError());
        result.setErrorCode(outcome.getErrorCode());
        result.setFinishReason(outcome.getFinishReason());
        result.setTimedOut(outcome.isTimedOut());
        result.setToolCalls(outcome.getToolCalls());
        result.setPromptTokens(outcome.getPromptTokens());
        result.setCompletionTokens(outcome.getCompletionTokens());
        return result;
    }

    /**
     * One-shot fallback has no tool execution loop.  A provider terminal status such as
     * {@code length} therefore cannot be treated as a complete audit even when the prefix
     * happens to parse as JSON; otherwise truncated findings could be persisted as success.
     */
    private static boolean isExpectedTerminalResult(AuditLlmResult result) {
        if (result == null || result.hasToolCalls()) {
            return false;
        }
        if (!StringUtils.hasText(result.getFinishReason())) {
            // Compatible gateways sometimes omit finish_reason; the answer validator below
            // remains authoritative in that case.
            return true;
        }
        String reason = result.getFinishReason().trim().toLowerCase(java.util.Locale.ROOT);
        return "stop".equals(reason) || "end_turn".equals(reason);
    }

    /** Identify a provider capability error without swallowing ordinary model failures. */
    static boolean isToolCapabilityError(Throwable error) {
        Throwable current = error;
        int depth = 0;
        while (current != null && depth++ < 8) {
            String message = current.getMessage();
            String value = message == null ? "" : message.toLowerCase(java.util.Locale.ROOT);
            boolean mentionsTools = value.contains("tool") || value.contains("function call")
                    || value.contains("function_call") || value.contains("input_schema");
            boolean rejectsCapability = value.contains("unsupported") || value.contains("not support")
                    || value.contains("doesn't support") || value.contains("does not support")
                    || value.contains("unknown field") || value.contains("invalid parameter")
                    || value.contains("未支持") || value.contains("不支持")
                    || value.contains("不兼容");
            if (mentionsTools && rejectsCapability) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private void event(AnalysisRequest request, String type, String status, int turn, String role,
                       String model, Long durationMs, Map<String, Object> payload) {
        payload.put("phase", "ONE_SHOT");
        executionEventService.record(AgentExecutionEventRecord.builder()
                .runId(request.getAnalysisRunId()).projectId(request.getProjectId()).taskId(request.getTaskId())
                .eventType(type).status(status).turn(turn).role(role).model(model).durationMs(durationMs)
                .payload(payload).build());
    }

    private static Map<String, Object> fields(Object... fields) {
        Map<String, Object> result = new LinkedHashMap<String, Object>();
        for (int i = 0; i < fields.length; i += 2) {
            if (fields[i + 1] != null) {
                result.put((String) fields[i], fields[i + 1]);
            }
        }
        return result;
    }

    private String buildPrompt(AnalysisRequest request, List<AiMemSourceInventory.SourceSnippet> sources) {
        return buildPrompt(request, sources, null);
    }

    private String buildPrompt(AnalysisRequest request, List<AiMemSourceInventory.SourceSnippet> sources,
                               EvidenceDeliveryLedger ledger) {
        StringBuilder prompt = new StringBuilder();
        prompt.append("你正在作为 AICodeaudit 的「AI 技能引擎」做一次 headless 安全代码审计。\n");
        prompt.append("平台项目 ID（即 playbook 中的 project 名称，无需再询问）: ")
                .append(request.getProjectId()).append("\n");
        prompt.append("语言: ").append(defaultText(request.getLanguage(), "auto")).append("\n");
        prompt.append("制品: ").append(defaultText(request.getArtifactPath(), "")).append("\n\n");
        prompt.append(playbookResources.loadPlaybookExcerpt()).append("\n\n");
        prompt.append("## 任务\n");
        prompt.append("阅读下列源码摘录，做多类别安全审计，不要只寻找权限问题：先覆盖入口/身份与 IDOR，再覆盖 SQL/ORM、命令/脚本、模板/表达式、路径/文件、URL/SSRF、反序列化、XSS、上传/解压、业务状态/竞态、配置/部署和跨服务/子进程边界。每个候选都要追踪完整调用链、异常/默认/拒绝分支及所有 caller；注入/RCE 只有在证据链闭合时标记 PROVEN，否则保留 CANDIDATE。\n");
        prompt.append("有真实 HTTP 入口时，httpRequests 至少提供一个元素用 raw 保存完整 HTTP 请求：首行为 METHOD /path HTTP/1.1，包含 Host: target.invalid；多步利用逐步提供。没有 HTTP 入口时传空数组并说明缺失原因，禁止编造请求。\n");
        prompt.append("必须同时输出 auditSummary，包含 status、inventory、coverage、unresolved、exclusions、limitations、reviewPasses；任何未读取、截断、动态目标或预算限制都使用 PARTIAL。\n");
        prompt.append("本次输入是按优先级截取的有限源码窗口，不是完整清单；即使当前摘录没有发现问题，status 也必须使用 PARTIAL，并在 unresolved/limitations 写明未纳入的文件和调用链。\n");
        prompt.append("只输出一个 JSON 对象，格式（evidence 至少一个步骤，未知必填值不要使用 null）：\n");
        prompt.append("{\"findings\":[{\"title\":\"...\",\"type\":\"ACCESS_CONTROL|IDOR|SQL_INJECTION|...\",");
        prompt.append("\"severity\":\"CRITICAL|HIGH|MEDIUM|LOW|INFO\",\"file\":\"相对路径\",\"line\":1,\"methodName\":\"...\",");
        prompt.append("\"description\":\"证据化描述\",\"recommendation\":\"修复建议\",");
        prompt.append("\"ruleCode\":\"AUTHZ_MISSING_GUARD\",\"proofStatus\":\"CANDIDATE\",");
        prompt.append("\"confidence\":0.6,\"evidence\":[{\"sequence\":1,\"kind\":\"source\",\"role\":\"sink\",\"file\":\"相对路径\",\"line\":1,\"methodName\":\"...\",\"description\":\"关键代码证据\"}],\"httpRequests\":[]}],\"auditSummary\":{\"status\":\"PARTIAL\",\"inventory\":{\"filesDiscovered\":0,\"filesReviewed\":0,\"filesPartial\":0,\"filesSkipped\":0,\"filesUnread\":0,\"artifactsDiscovered\":0,\"services\":0},\"coverage\":{\"entriesDiscovered\":0,\"entriesReviewed\":0,\"callablesReviewed\":0,\"branchesDiscovered\":0,\"branchesReviewed\":0,\"sinksDiscovered\":0,\"sinksReviewed\":0,\"callersReconciled\":0},\"unresolved\":[],\"exclusions\":[],\"limitations\":[],\"reviewPasses\":[]}}\n");
        prompt.append("没有发现问题则 findings 为空数组。禁止输出 JSON 以外的文字。\n\n");
        prompt.append("## 源码摘录\n");
        if (sources == null || sources.isEmpty()) {
            prompt.append("（未抽取到源码文件）\n");
            return prompt.toString();
        }
        for (AiMemSourceInventory.SourceSnippet snippet : sources) {
            SourceEvidenceBundle source = snippet.getSourceEvidence();
            if (ledger != null && source != null) {
                ledger.registerInitialSources(Collections.singletonList(source));
                SourceEvidenceBundle metadata = com.alibaba.fastjson2.JSON.parseObject(
                        com.alibaba.fastjson2.JSON.toJSONString(source), SourceEvidenceBundle.class);
                metadata.setContent(null);
                prompt.append(com.alibaba.fastjson2.JSON.toJSONString(metadata)).append('\n');
            }
            prompt.append("### ").append(snippet.getPath()).append("\n```\n")
                    .append(snippet.getContent()).append("\n```\n\n");
        }
        return prompt.toString();
    }

    private static String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
