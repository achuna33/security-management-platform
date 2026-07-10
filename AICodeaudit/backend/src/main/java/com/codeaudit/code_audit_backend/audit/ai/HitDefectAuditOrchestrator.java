package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.component.ComponentVulnerabilityAiBridgeService;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.utils.DifyStreamClient;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

/**
 * 批量 hit 漏洞 AI 审计：每漏洞一次 Dify（可迭代补码），有界并发。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class HitDefectAuditOrchestrator {

    private static final String INPUT_KEY_LLM_MODEL = "llm_model";
    private static final String SCENE_DEFECT_AUDIT = "defect_audit";

    private final VulnerabilityService vulnerabilityService;
    private final ProjectConfigService projectConfigService;
    private final CallChainCodeExtractor callChainCodeExtractor;
    private final CallChainSendModeSelector callChainSendModeSelector;
    private final AuditPromptBuilder auditPromptBuilder;
    private final EnvVariableRepository envVariableRepository;
    private final ProjectDifyWorkflowService projectDifyWorkflowService;
    private final AiChatSessionService aiChatSessionService;
    private final AiAuditLogService aiAuditLogService;

    @Value("${ai.audit.dify-concurrency:4}")
    private int defaultDifyConcurrency;

    @Value("${ai.audit.max-iterations:2}")
    private int maxIterations;

    @Value("${ai.audit.segment.max-rounds:8}")
    private int segmentMaxRounds;

    @Value("${ai.audit.dify-timeout-seconds:180}")
    private int difyTimeoutSeconds;

    @Value("${ai.audit.structured-repair-enabled:true}")
    private boolean structuredRepairEnabled;

    private final ExecutorService batchExecutor = new ThreadPoolExecutor(
            2,
            16,
            60L,
            TimeUnit.SECONDS,
            new LinkedBlockingQueue<Runnable>(200),
            new ThreadPoolExecutor.CallerRunsPolicy()
    );

    public void auditBatch(HitDefectAuditOptions options, HitDefectAuditProgressReporter reporter) {
        String sessionId = UUID.randomUUID().toString();
        Long projectId = options.getProjectId();
        if (projectId == null) {
            reporter.onError("projectId is null");
            return;
        }

        String scene = options.getScene() != null ? options.getScene() : SCENE_DEFECT_AUDIT;
        reporter.onStart(sessionId, scene);

        Long systemId = options.getSystemId();
        if (systemId == null || systemId <= 0) {
            systemId = aiChatSessionService.resolveSystemIdByProject(projectId);
        }
        final Long batchSystemId = systemId;
        final String difyUserId = projectId > 0 ? "project-" + projectId : "audit-user";
        final String operator = LogUtils.resolveUsername();
        final long batchStartedAt = System.currentTimeMillis();
        log.info("批量漏洞审计 projectId={} scene={} difyUser={} perDefectSession=true",
                projectId, scene, difyUserId);

        HitDefectAuditModelSnapshot modelSnapshot = resolveModelSnapshot(options);
        aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.BATCH_START, AiAuditLogEventType.STATUS_RUNNING)
                .operator(operator)
                .projectId(projectId)
                .systemId(batchSystemId)
                .sessionId(sessionId)
                .scene(scene)
                .modelName(modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null)
                .detail("force", options.isForce())
                .detail("skipAudited", options.isSkipAudited())
                .detail("defectIds", options.getDefectIds()));

        reporter.onProcessing(0, 0, null, "workflow_sync");
        String workflowErr = projectDifyWorkflowService.ensureReady(projectId, modelSnapshot);
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.WORKFLOW_ENSURE,
                        workflowErr == null ? AiAuditLogEventType.STATUS_SUCCESS : AiAuditLogEventType.STATUS_FAILED)
                .operator(operator)
                .projectId(projectId)
                .systemId(batchSystemId)
                .sessionId(sessionId)
                .scene(scene)
                .modelName(modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null)
                .error(workflowErr != null ? "workflow_ensure_failed" : null, workflowErr));
        if (workflowErr != null) {
            reporter.onError(workflowErr);
            return;
        }

        List<VulnerabilityDTO> all = vulnerabilityService.getVulnerabilitiesByProjectId(projectId);
        boolean hitFailToAi = options.isHitFailToAi() || getHitFailToAi();
        Set<Long> selectedIds = normalizeDefectIds(options.getDefectIds());
        final boolean explicitSelection = !selectedIds.isEmpty();

        List<VulnerabilityDTO> candidates = all.stream()
                .filter(v -> !explicitSelection || (v.getId() != null && selectedIds.contains(v.getId())))
                // 显式指定漏洞时允许 hit=false（用户主动单条/子集审计）；批量仍要求 hit 或 Hit_faile_to_ai
                .filter(v -> explicitSelection
                        || isScaVulnerability(v)
                        || (v.getHit() != null && (v.getHit() || hitFailToAi)))
                .filter(v -> !options.isSkipAudited() || options.isForce()
                        || v.getAiAuditConclusion() == null || v.getAiAuditConclusion().trim().isEmpty())
                .collect(Collectors.toList());

        if (explicitSelection && candidates.isEmpty()) {
            log.warn("指定漏洞未命中候选 projectId={} defectIds={}", projectId, selectedIds);
        }

        List<Map<String, Object>> defectMaps = candidates.stream()
                .map(this::toDefectMap)
                .collect(Collectors.toList());

        Map<String, Long> byType = candidates.stream()
                .collect(Collectors.groupingBy(
                        v -> v.getType() != null ? v.getType() : "unknown",
                        Collectors.counting()));
        reporter.onStats(candidates.size(), byType);

        if (candidates.isEmpty()) {
            aiAuditLogService.record(AiAuditLogRecord.of(AiAuditLogEventType.BATCH_COMPLETE, AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(operator)
                    .projectId(projectId)
                    .systemId(batchSystemId)
                    .sessionId(sessionId)
                    .scene(scene)
                    .durationMs(System.currentTimeMillis() - batchStartedAt)
                    .difyCalls(0)
                    .detail("total", 0)
                    .detail("processed", 0)
                    .detail("skipped", 0)
                    .detail("failed", 0));
            reporter.onDone(HitDefectAuditBatchResult.builder()
                    .sessionId(sessionId)
                    .total(0)
                    .processed(0)
                    .skippedCount(0)
                    .failedCount(0)
                    .chainNodesProcessed(0)
                    .defects(defectMaps)
                    .status("done")
                    .build());
            return;
        }

        ProjectConfigDTO projectConfig = projectConfigService.getProjectConfigByProjectId(projectId);
        String fileUuid = projectConfig != null ? projectConfig.getFileUuid() : null;

        int concurrency = options.getConcurrency() > 0
                ? Math.min(options.getConcurrency(), defaultDifyConcurrency * 2)
                : defaultDifyConcurrency;
        Semaphore difySemaphore = new Semaphore(Math.max(1, concurrency));

        AtomicInteger completed = new AtomicInteger(0);
        AtomicInteger processed = new AtomicInteger(0);
        AtomicInteger skipped = new AtomicInteger(0);
        AtomicInteger failed = new AtomicInteger(0);
        AtomicInteger chainNodes = new AtomicInteger(0);
        int total = candidates.size();

        try (ProjectArchiveSession archiveSession = callChainCodeExtractor.openArchiveSession(fileUuid)) {
            if (archiveSession.isZipReady()) {
                log.info("批量审计复用 ZIP 会话 projectId={} fileUuid={}", projectId, fileUuid);
            }
            AtomicInteger orderCounter = new AtomicInteger(0);
            List<CompletableFuture<Void>> futures = new ArrayList<>();
            for (VulnerabilityDTO vuln : candidates) {
                final int defectIndex = orderCounter.incrementAndGet();
                futures.add(CompletableFuture.runAsync(() -> {
                    if (reporter.isCancelled() || options.isCancelled()) {
                        return;
                    }
                    try {
                        difySemaphore.acquire();
                        try {
                            if (reporter.isCancelled() || options.isCancelled()) {
                                return;
                            }
                            long oneStartedAt = System.currentTimeMillis();
                            aiAuditLogService.record(AiAuditLogRecord.of(
                                            AiAuditLogEventType.DEFECT_AUDIT_START, AiAuditLogEventType.STATUS_RUNNING)
                                    .operator(operator)
                                    .projectId(projectId)
                                    .systemId(batchSystemId)
                                    .defectId(vuln.getId())
                                    .sessionId(sessionId)
                                    .scene(scene)
                                    .modelName(modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null)
                                    .detail("defectIndex", defectIndex)
                                    .detail("defectTotal", total));
                            AuditOneResult one = auditOne(vuln, archiveSession, projectId, scene,
                                    difyUserId, batchSystemId, options.isForce(), modelSnapshot,
                                    reporter, defectIndex, total);
                            long oneDuration = System.currentTimeMillis() - oneStartedAt;
                            if (one.skipped) {
                                skipped.incrementAndGet();
                                aiAuditLogService.record(AiAuditLogRecord.of(
                                                AiAuditLogEventType.DEFECT_AUDIT_SKIPPED, AiAuditLogEventType.STATUS_SKIPPED)
                                        .operator(operator)
                                        .projectId(projectId)
                                        .systemId(batchSystemId)
                                        .defectId(vuln.getId())
                                        .sessionId(sessionId)
                                        .scene(scene)
                                        .durationMs(oneDuration)
                                        .error(one.skipCode, one.skipMessage)
                                        .detail("sendMode", one.sendMode)
                                        .detail("sendReason", one.sendReason));
                                reporter.onSkipped(HitDefectAuditIssuePayload.builder()
                                        .defectId(vuln.getId())
                                        .status("skipped")
                                        .code(one.skipCode)
                                        .message(one.skipMessage)
                                        .modelSnapshot(modelSnapshot)
                                        .build());
                            } else if (one.failed) {
                                failed.incrementAndGet();
                                aiAuditLogService.record(AiAuditLogRecord.of(
                                                AiAuditLogEventType.DEFECT_AUDIT_FAILED, AiAuditLogEventType.STATUS_FAILED)
                                        .operator(operator)
                                        .projectId(projectId)
                                        .systemId(batchSystemId)
                                        .defectId(vuln.getId())
                                        .sessionId(sessionId)
                                        .scene(scene)
                                        .durationMs(oneDuration)
                                        .difyCalls(one.difyCalls)
                                        .modelName(modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null)
                                        .error(one.errorCode, one.errorMessage)
                                        .detail("sendMode", one.sendMode)
                                        .detail("sendReason", one.sendReason)
                                        .detail("segmentBatches", one.segmentBatches));
                                reporter.onFailed(HitDefectAuditIssuePayload.builder()
                                        .defectId(vuln.getId())
                                        .status("failed")
                                        .code(one.errorCode)
                                        .message(one.errorMessage)
                                        .modelSnapshot(modelSnapshot)
                                        .build());
                            } else {
                                processed.incrementAndGet();
                                chainNodes.addAndGet(one.difyCalls);
                                aiAuditLogService.record(AiAuditLogRecord.of(
                                                AiAuditLogEventType.DEFECT_AUDIT_COMPLETE, AiAuditLogEventType.STATUS_SUCCESS)
                                        .operator(operator)
                                        .projectId(projectId)
                                        .systemId(batchSystemId)
                                        .defectId(vuln.getId())
                                        .sessionId(sessionId)
                                        .scene(scene)
                                        .durationMs(oneDuration)
                                        .difyCalls(one.difyCalls)
                                        .modelName(modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null)
                                        .detail("sendMode", one.sendMode)
                                        .detail("sendReason", one.sendReason)
                                        .detail("segmentBatches", one.segmentBatches)
                                        .detail("frameCount", one.frameCount)
                                        .detail("totalCodeChars", one.totalCodeChars));
                            }
                        } finally {
                            difySemaphore.release();
                        }
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                    } finally {
                        completed.incrementAndGet();
                    }
                }, batchExecutor));
            }

            CompletableFuture.allOf(futures.toArray(new CompletableFuture[0])).join();

            if (archiveSession.isZipReady()) {
                log.info("批量审计 ZIP 缓存统计 projectId={} cachedClasses={}",
                        projectId, archiveSession.getCachedClassCount());
            }

            if (reporter.isCancelled()) {
                aiAuditLogService.record(AiAuditLogRecord.of(
                                AiAuditLogEventType.BATCH_COMPLETE, AiAuditLogEventType.STATUS_CANCELLED)
                        .operator(operator)
                        .projectId(projectId)
                        .systemId(batchSystemId)
                        .sessionId(sessionId)
                        .scene(scene)
                        .durationMs(System.currentTimeMillis() - batchStartedAt)
                        .difyCalls(chainNodes.get())
                        .detail("total", total)
                        .detail("processed", processed.get())
                        .detail("skipped", skipped.get())
                        .detail("failed", failed.get()));
                reporter.onDone(HitDefectAuditBatchResult.builder()
                        .sessionId(sessionId)
                        .total(total)
                        .processed(processed.get())
                        .skippedCount(skipped.get())
                        .failedCount(failed.get())
                        .chainNodesProcessed(chainNodes.get())
                        .defects(defectMaps)
                        .status("cancelled")
                        .build());
                return;
            }

            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.BATCH_COMPLETE, AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(operator)
                    .projectId(projectId)
                    .systemId(batchSystemId)
                    .sessionId(sessionId)
                    .scene(scene)
                    .durationMs(System.currentTimeMillis() - batchStartedAt)
                    .difyCalls(chainNodes.get())
                    .modelName(modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null)
                    .detail("total", total)
                    .detail("processed", processed.get())
                    .detail("skipped", skipped.get())
                    .detail("failed", failed.get()));
            reporter.onDone(HitDefectAuditBatchResult.builder()
                    .sessionId(sessionId)
                    .total(total)
                    .processed(processed.get())
                    .skippedCount(skipped.get())
                    .failedCount(failed.get())
                    .chainNodesProcessed(chainNodes.get())
                    .defects(defectMaps)
                    .status("done")
                    .build());
        } catch (Exception e) {
            log.error("批量审计归档会话异常 projectId={}: {}", projectId, e.getMessage(), e);
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.BATCH_COMPLETE, AiAuditLogEventType.STATUS_FAILED)
                    .operator(operator)
                    .projectId(projectId)
                    .systemId(batchSystemId)
                    .sessionId(sessionId)
                    .scene(scene)
                    .durationMs(System.currentTimeMillis() - batchStartedAt)
                    .error("batch_exception", e.getMessage()));
            reporter.onError(e.getMessage());
        }
    }

    private AuditOneResult auditOne(VulnerabilityDTO vuln, ProjectArchiveSession archiveSession, Long projectId,
                                    String scene, String difyUserId, Long systemId, boolean forceReaudit,
                                    HitDefectAuditModelSnapshot modelSnapshot,
                                    HitDefectAuditProgressReporter reporter,
                                    int defectIndex, int defectTotal) {
        Long defectId = vuln.getId();
        if (isScaVulnerability(vuln)) {
            return auditOneSca(vuln, projectId, scene, difyUserId, systemId, forceReaudit, modelSnapshot,
                    reporter, defectIndex, defectTotal);
        }
        if (vuln.getCallGraph() == null || vuln.getCallGraph().trim().isEmpty()) {
            return AuditOneResult.skipped(HitDefectAuditIssueCode.NO_CALL_GRAPH, "漏洞缺少调用链，已跳过 AI 审计");
        }

        reporter.onProcessing(defectIndex, defectTotal, defectId, "extracting");
        CallChainAuditContext ctx = callChainCodeExtractor.buildContext(vuln, archiveSession);
        if (ctx == null || !ctx.hasResolvableFrames()) {
            return AuditOneResult.skipped(HitDefectAuditIssueCode.NO_FRAMES, "未能解析到可用代码帧，已跳过 AI 审计");
        }

        CallChainSendPlan sendPlan = callChainSendModeSelector.plan(ctx);
        if (sendPlan.getMode() == CallChainSendMode.SEGMENTED) {
            return auditOneSegmented(vuln, archiveSession, ctx, sendPlan, projectId, scene, difyUserId,
                    systemId, forceReaudit, modelSnapshot, reporter, defectIndex, defectTotal);
        }
        return auditOneFullOnce(vuln, archiveSession, ctx, sendPlan, projectId, scene, difyUserId,
                systemId, forceReaudit, modelSnapshot, reporter, defectIndex, defectTotal);
    }

    /** 方案 A：一次性发送（预算裁剪后的全量展示帧）+ 按需 method 补码。 */
    private AuditOneResult auditOneFullOnce(VulnerabilityDTO vuln, ProjectArchiveSession archiveSession,
                                            CallChainAuditContext ctx, CallChainSendPlan sendPlan,
                                            Long projectId, String scene, String difyUserId, Long systemId,
                                            boolean forceReaudit, HitDefectAuditModelSnapshot modelSnapshot,
                                            HitDefectAuditProgressReporter reporter,
                                            int defectIndex, int defectTotal) {
        Long defectId = vuln.getId();
        AiChatSession chatSession = aiChatSessionService.resolveOrCreateForDefect(
                systemId, projectId, defectId);
        if (forceReaudit) {
            aiChatSessionService.clearConversationId(chatSession);
        }
        String conversationId = aiChatSessionService.resolveConversationId(chatSession, null);

        DifyStreamClient difyClient = projectDifyWorkflowService.resolveStreamClient(projectId);
        Map<String, Object> inputs = buildChatInputs(scene, modelSnapshot);

        int difyCalls = 0;
        String supplementBlocks = "";
        Set<String> supplementedSignatures = new HashSet<>();
        String lastFullAnswer = null;
        AiAuditAnswerParser.ParsedAiAnswer lastParsed = null;

        for (int iteration = 0; iteration < maxIterations; iteration++) {
            if (reporter.isCancelled()) {
                return AuditOneResult.failed(HitDefectAuditIssueCode.CANCELLED, "审计已取消")
                        .withSendMeta(sendPlan);
            }
            reporter.onProcessing(defectIndex, defectTotal, defectId, "dify");
            reporter.onStreamThinkingStart(defectId);

            String prompt = auditPromptBuilder.buildPrompt(ctx);
            if (supplementBlocks != null && !supplementBlocks.isEmpty()) {
                prompt = prompt + "\n\n## 补充代码（按需请求）\n" + supplementBlocks;
            }
            aiChatSessionService.persistMessage(chatSession, "user", "prompt",
                    "[漏洞#" + defectId + "] " + prompt, null, modelSnapshot);
            reporter.onPromptSent(defectId, prompt);

            long t0 = System.currentTimeMillis();
            DifyStreamOutcome outcome = invokeDifyStream(difyClient, prompt, inputs, difyUserId,
                    conversationId, defectId, reporter);
            if (outcome.error == null
                    && outcome.conversationId != null && !outcome.conversationId.isEmpty()) {
                conversationId = outcome.conversationId;
                aiChatSessionService.persistConversationId(chatSession, conversationId);
            }
            difyCalls++;
            log.info("漏洞 AI 审计 FULL_ONCE defectId={} iteration={} difyMs={} frames={} promptChars={} user={} conv={}",
                    defectId, iteration, System.currentTimeMillis() - t0, ctx.getFrames().size(), prompt.length(),
                    difyUserId, conversationId);

            boolean timedOut = HitDefectAuditIssueCode.TIMEOUT.equals(outcome.errorCode);
            boolean hasPartial = outcome.fullAnswer != null && !outcome.fullAnswer.trim().isEmpty();

            if (outcome.error != null && !(timedOut && hasPartial)) {
                String readable = DifyStreamClient.humanizeModelError(outcome.error);
                reporter.onStreamMessageComplete(defectId);
                aiChatSessionService.persistMessage(chatSession, "assistant", "error",
                        "[漏洞#" + defectId + "] " + readable, null, modelSnapshot);
                return AuditOneResult.failed(
                                outcome.errorCode != null ? outcome.errorCode : HitDefectAuditIssueCode.MODEL_REQUEST_FAILED,
                                readable)
                        .withSendMeta(sendPlan)
                        .withDifyCalls(difyCalls);
            }
            reporter.onStreamMessageComplete(defectId);
            if (hasPartial) {
                lastFullAnswer = outcome.fullAnswer;
                String thinkingToSave = outcome.fullThinking != null && !outcome.fullThinking.trim().isEmpty()
                        ? outcome.fullThinking
                        : null;
                aiChatSessionService.persistMessage(chatSession, "assistant", "response",
                        "[漏洞#" + defectId + "] " + outcome.fullAnswer, thinkingToSave, modelSnapshot);
            } else {
                String emptyHint = timedOut
                        ? ("模型响应超时（" + difyTimeoutSeconds + " 秒）且未返回有效内容，请稍后重试")
                        : "模型未返回有效内容。请确认 Dify 工作流已发布、所选模型供应商可用，并在 Dify 运行日志中查看详情。";
                aiChatSessionService.persistMessage(chatSession, "assistant", "error",
                        "[漏洞#" + defectId + "] " + emptyHint, null, modelSnapshot);
                return AuditOneResult.failed(
                                timedOut ? HitDefectAuditIssueCode.TIMEOUT : HitDefectAuditIssueCode.MODEL_EMPTY_RESPONSE,
                                emptyHint)
                        .withSendMeta(sendPlan)
                        .withDifyCalls(difyCalls);
            }

            AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(outcome.fullAnswer);
            lastParsed = parsed;
            if (!timedOut && parsed.needsMoreCode() && iteration < maxIterations - 1) {
                String methodHint = parsed.method;
                CallChainFrame frame = ctx.resolveFrameByMethodHint(methodHint);
                if (frame != null && frame.getLogicalSignature() != null) {
                    String sig = frame.getLogicalSignature();
                    if (!supplementedSignatures.contains(sig)) {
                        supplementedSignatures.add(sig);
                        String fullBlock = frame.getMethodBlock();
                        if (fullBlock == null || fullBlock.isEmpty()) {
                            fullBlock = callChainCodeExtractor.loadFullMethodBlock(archiveSession, sig);
                            if ((fullBlock == null || fullBlock.isEmpty())
                                    && frame.getNormalizedSignature() != null) {
                                fullBlock = callChainCodeExtractor.loadFullMethodBlock(
                                        archiveSession, frame.getNormalizedSignature());
                            }
                        }
                        String chunk;
                        if (fullBlock != null && !fullBlock.isEmpty()) {
                            ctx.applyMethodBlockToFrame(frame, fullBlock);
                            callChainCodeExtractor.refreshPromptPayload(ctx);
                            chunk = callChainCodeExtractor.buildSupplementCodeBlocks(
                                    CallChainFrame.builder()
                                            .logicalSignature(frame.getLogicalSignature())
                                            .normalizedSignature(frame.getNormalizedSignature())
                                            .className(frame.getClassName())
                                            .methodName(frame.getMethodName())
                                            .file(frame.getFile())
                                            .line(frame.getLine())
                                            .role(frame.getRole())
                                            .codeSource(CallChainFrame.CodeSource.PROJECT)
                                            .fullCode(true)
                                            .methodBlock(fullBlock)
                                            .index(frame.getIndex())
                                            .build());
                        } else {
                            chunk = callChainCodeExtractor.buildMissingNotice(frame);
                        }
                        if (chunk != null && !chunk.isEmpty()) {
                            supplementBlocks = supplementBlocks.isEmpty()
                                    ? chunk
                                    : supplementBlocks + "\n\n" + chunk;
                            continue;
                        }
                    }
                }
            }

            // 无结构化 JSON/固定字段（或超时截断）→ 同一会话强制补全一轮
            if (!parsed.hasStructuredConclusion()) {
                StructuredRepairResult repaired = tryStructuredRepair(
                        difyClient, inputs, difyUserId, conversationId, chatSession,
                        defectId, modelSnapshot, reporter, defectIndex, defectTotal, difyCalls);
                difyCalls = repaired.difyCalls;
                if (repaired.conversationId != null) {
                    conversationId = repaired.conversationId;
                }
                if (repaired.parsed != null && repaired.fullAnswer != null) {
                    lastFullAnswer = repaired.fullAnswer;
                    lastParsed = repaired.parsed;
                    parsed = repaired.parsed;
                }
            }

            return persistAuditAnswer(defectId, lastFullAnswer != null ? lastFullAnswer : outcome.fullAnswer,
                    parsed, modelSnapshot, reporter, defectIndex, defectTotal, difyCalls)
                    .withSendMeta(sendPlan);
        }

        if (lastFullAnswer != null && !lastFullAnswer.trim().isEmpty()) {
            log.warn("漏洞 AI 审计达到最大补码轮次，回退保存最后一次有效回复 defectId={} difyCalls={}",
                    defectId, difyCalls);
            return persistAuditAnswer(defectId, lastFullAnswer, lastParsed, modelSnapshot,
                    reporter, defectIndex, defectTotal, difyCalls).withSendMeta(sendPlan);
        }
        return AuditOneResult.failed(HitDefectAuditIssueCode.MAX_ITERATIONS_EXHAUSTED,
                        "达到最大补码轮次仍未得到可落库结论")
                .withSendMeta(sendPlan)
                .withDifyCalls(difyCalls);
    }

    /**
     * 方案 B：分段发送。第 0 批关键窗口（入口+Sink+邻近），后续按批补发中间帧；
     * 同一 conversation 多轮，模型 status=processing 时自动推进下一批。
     */
    private AuditOneResult auditOneSegmented(VulnerabilityDTO vuln, ProjectArchiveSession archiveSession,
                                             CallChainAuditContext ctx, CallChainSendPlan sendPlan,
                                             Long projectId, String scene, String difyUserId, Long systemId,
                                             boolean forceReaudit, HitDefectAuditModelSnapshot modelSnapshot,
                                             HitDefectAuditProgressReporter reporter,
                                             int defectIndex, int defectTotal) {
        Long defectId = vuln.getId();
        List<List<CallChainFrame>> batches = sendPlan.getBatches();
        if (batches == null || batches.isEmpty()) {
            return auditOneFullOnce(vuln, archiveSession, ctx, sendPlan, projectId, scene, difyUserId,
                    systemId, forceReaudit, modelSnapshot, reporter, defectIndex, defectTotal);
        }

        AiChatSession chatSession = aiChatSessionService.resolveOrCreateForDefect(
                systemId, projectId, defectId);
        if (forceReaudit) {
            aiChatSessionService.clearConversationId(chatSession);
        }
        String conversationId = aiChatSessionService.resolveConversationId(chatSession, null);
        DifyStreamClient difyClient = projectDifyWorkflowService.resolveStreamClient(projectId);
        Map<String, Object> inputs = buildChatInputs(scene, modelSnapshot);

        int difyCalls = 0;
        int nextBatchIndex = 0;
        int maxRounds = Math.max(batches.size() + 1, segmentMaxRounds);
        String lastFullAnswer = null;
        AiAuditAnswerParser.ParsedAiAnswer lastParsed = null;
        Set<String> supplementedSignatures = new HashSet<>();

        log.info("漏洞 AI 审计 SEGMENTED defectId={} batches={} frames={} reason={}",
                defectId, batches.size(), sendPlan.getFrameCount(), sendPlan.getReason());

        for (int round = 0; round < maxRounds; round++) {
            if (reporter.isCancelled()) {
                return AuditOneResult.failed(HitDefectAuditIssueCode.CANCELLED, "审计已取消")
                        .withSendMeta(sendPlan)
                        .withDifyCalls(difyCalls);
            }

            String prompt;
            if (round == 0) {
                applyBatchToContext(ctx, batches.get(0));
                prompt = auditPromptBuilder.buildSegmentedFirstPrompt(ctx, sendPlan);
                nextBatchIndex = 1;
            } else if (nextBatchIndex < batches.size()) {
                List<CallChainFrame> batch = batches.get(nextBatchIndex);
                String blocks = callChainCodeExtractor.formatCodeBlocks(batch);
                prompt = auditPromptBuilder.buildSegmentedFollowUpPrompt(
                        nextBatchIndex, batches.size(), blocks);
                nextBatchIndex++;
            } else {
                prompt = auditPromptBuilder.buildSegmentedConcludePrompt();
            }

            reporter.onProcessing(defectIndex, defectTotal, defectId, "dify");
            reporter.onStreamThinkingStart(defectId);
            aiChatSessionService.persistMessage(chatSession, "user", "prompt",
                    "[漏洞#" + defectId + "][分段" + (round + 1) + "] " + prompt, null, modelSnapshot);
            reporter.onPromptSent(defectId, prompt);

            long t0 = System.currentTimeMillis();
            DifyStreamOutcome outcome = invokeDifyStream(difyClient, prompt, inputs, difyUserId,
                    conversationId, defectId, reporter);
            if (outcome.error == null
                    && outcome.conversationId != null && !outcome.conversationId.isEmpty()) {
                conversationId = outcome.conversationId;
                aiChatSessionService.persistConversationId(chatSession, conversationId);
            }
            difyCalls++;
            log.info("漏洞 AI 审计 SEGMENTED defectId={} round={} nextBatch={}/{} difyMs={} promptChars={}",
                    defectId, round, nextBatchIndex, batches.size(),
                    System.currentTimeMillis() - t0, prompt.length());

            boolean timedOut = HitDefectAuditIssueCode.TIMEOUT.equals(outcome.errorCode);
            boolean hasPartial = outcome.fullAnswer != null && !outcome.fullAnswer.trim().isEmpty();

            if (outcome.error != null && !(timedOut && hasPartial)) {
                String readable = DifyStreamClient.humanizeModelError(outcome.error);
                reporter.onStreamMessageComplete(defectId);
                aiChatSessionService.persistMessage(chatSession, "assistant", "error",
                        "[漏洞#" + defectId + "] " + readable, null, modelSnapshot);
                return AuditOneResult.failed(
                                outcome.errorCode != null ? outcome.errorCode : HitDefectAuditIssueCode.MODEL_REQUEST_FAILED,
                                readable)
                        .withSendMeta(sendPlan)
                        .withDifyCalls(difyCalls);
            }
            reporter.onStreamMessageComplete(defectId);
            if (!hasPartial) {
                String emptyHint = timedOut
                        ? ("模型响应超时（" + difyTimeoutSeconds + " 秒）且未返回有效内容，请稍后重试")
                        : "模型未返回有效内容。请确认 Dify 工作流已发布、所选模型供应商可用，并在 Dify 运行日志中查看详情。";
                aiChatSessionService.persistMessage(chatSession, "assistant", "error",
                        "[漏洞#" + defectId + "] " + emptyHint, null, modelSnapshot);
                return AuditOneResult.failed(
                                timedOut ? HitDefectAuditIssueCode.TIMEOUT : HitDefectAuditIssueCode.MODEL_EMPTY_RESPONSE,
                                emptyHint)
                        .withSendMeta(sendPlan)
                        .withDifyCalls(difyCalls);
            }

            lastFullAnswer = outcome.fullAnswer;
            String thinkingToSave = outcome.fullThinking != null && !outcome.fullThinking.trim().isEmpty()
                    ? outcome.fullThinking
                    : null;
            aiChatSessionService.persistMessage(chatSession, "assistant", "response",
                    "[漏洞#" + defectId + "] " + outcome.fullAnswer, thinkingToSave, modelSnapshot);

            AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(outcome.fullAnswer);
            lastParsed = parsed;
            // 超时截断且无结构化结论：直接补全，不再推进下一批
            if (timedOut && !parsed.hasStructuredConclusion()) {
                StructuredRepairResult repaired = tryStructuredRepair(
                        difyClient, inputs, difyUserId, conversationId, chatSession,
                        defectId, modelSnapshot, reporter, defectIndex, defectTotal, difyCalls);
                difyCalls = repaired.difyCalls;
                if (repaired.conversationId != null) {
                    conversationId = repaired.conversationId;
                }
                if (repaired.parsed != null && repaired.fullAnswer != null) {
                    lastFullAnswer = repaired.fullAnswer;
                    lastParsed = repaired.parsed;
                    return persistAuditAnswer(defectId, lastFullAnswer, lastParsed, modelSnapshot,
                            reporter, defectIndex, defectTotal, difyCalls).withSendMeta(sendPlan);
                }
            }

            // 模型点名某帧补码：优先插入补充，不打断分段推进
            if (parsed.needsMoreCode()) {
                String chunk = resolveSupplementChunk(ctx, archiveSession, parsed.method, supplementedSignatures);
                if (chunk != null && !chunk.isEmpty()) {
                    // 下一轮用 follow-up 前先把补码并入本轮后的对话：通过再发一轮短补码
                    // 若还有未发批次，继续推进；否则用补码作为下一轮 prompt 内容
                    if (nextBatchIndex >= batches.size()) {
                        String methodPrompt = "## 按需补充代码\n" + chunk
                                + "\n\n请结合补充代码给出最终结论（status=success）。";
                        // 将补码作为下一轮内容：回退 nextBatch 标记并改用临时单批
                        // 简化：直接在本循环末尾 continue 前把 prompt 换成补码——用再入一轮
                        reporter.onProcessing(defectIndex, defectTotal, defectId, "dify");
                        reporter.onStreamThinkingStart(defectId);
                        aiChatSessionService.persistMessage(chatSession, "user", "prompt",
                                "[漏洞#" + defectId + "][补码] " + methodPrompt, null, modelSnapshot);
                        reporter.onPromptSent(defectId, methodPrompt);
                        DifyStreamOutcome suppOutcome = invokeDifyStream(difyClient, methodPrompt, inputs,
                                difyUserId, conversationId, defectId, reporter);
                        if (suppOutcome.error == null
                                && suppOutcome.conversationId != null && !suppOutcome.conversationId.isEmpty()) {
                            conversationId = suppOutcome.conversationId;
                            aiChatSessionService.persistConversationId(chatSession, conversationId);
                        }
                        difyCalls++;
                        reporter.onStreamMessageComplete(defectId);
                        if (suppOutcome.error != null) {
                            String readable = DifyStreamClient.humanizeModelError(suppOutcome.error);
                            return AuditOneResult.failed(
                                            suppOutcome.errorCode != null
                                                    ? suppOutcome.errorCode
                                                    : HitDefectAuditIssueCode.MODEL_REQUEST_FAILED,
                                            readable)
                                    .withSendMeta(sendPlan)
                                    .withDifyCalls(difyCalls);
                        }
                        if (suppOutcome.fullAnswer != null && !suppOutcome.fullAnswer.trim().isEmpty()) {
                            lastFullAnswer = suppOutcome.fullAnswer;
                            lastParsed = AiAuditAnswerParser.parse(suppOutcome.fullAnswer);
                            aiChatSessionService.persistMessage(chatSession, "assistant", "response",
                                    "[漏洞#" + defectId + "] " + suppOutcome.fullAnswer,
                                    suppOutcome.fullThinking, modelSnapshot);
                            // 补码后：仅在已有明确二选一结论时落库；「还不确定」则继续分段
                            if (lastParsed.hasFinalConclusion() && !lastParsed.shouldContinueSegmented()) {
                                if (!lastParsed.hasStructuredConclusion()) {
                                    StructuredRepairResult repaired = tryStructuredRepair(
                                            difyClient, inputs, difyUserId, conversationId, chatSession,
                                            defectId, modelSnapshot, reporter, defectIndex, defectTotal, difyCalls);
                                    difyCalls = repaired.difyCalls;
                                    if (repaired.conversationId != null) {
                                        conversationId = repaired.conversationId;
                                    }
                                    if (repaired.parsed != null && repaired.fullAnswer != null) {
                                        lastFullAnswer = repaired.fullAnswer;
                                        lastParsed = repaired.parsed;
                                    }
                                }
                                return persistAuditAnswer(defectId, lastFullAnswer, lastParsed, modelSnapshot,
                                        reporter, defectIndex, defectTotal, difyCalls).withSendMeta(sendPlan);
                            }
                        }
                    }
                }
            }

            // 已有明确结论（是/否漏洞）→ 落库结束；「还不确定」或 processing → 继续下一批
            if (parsed.hasFinalConclusion() && !parsed.shouldContinueSegmented()) {
                String answerToSave = outcome.fullAnswer;
                if (!parsed.hasStructuredConclusion()) {
                    StructuredRepairResult repaired = tryStructuredRepair(
                            difyClient, inputs, difyUserId, conversationId, chatSession,
                            defectId, modelSnapshot, reporter, defectIndex, defectTotal, difyCalls);
                    difyCalls = repaired.difyCalls;
                    if (repaired.conversationId != null) {
                        conversationId = repaired.conversationId;
                    }
                    if (repaired.parsed != null && repaired.fullAnswer != null) {
                        answerToSave = repaired.fullAnswer;
                        parsed = repaired.parsed;
                        lastFullAnswer = repaired.fullAnswer;
                        lastParsed = repaired.parsed;
                    }
                }
                return persistAuditAnswer(defectId, answerToSave, parsed, modelSnapshot,
                        reporter, defectIndex, defectTotal, difyCalls).withSendMeta(sendPlan);
            }

            // 还不确定 / processing：还有未发批次则继续；否则进入收束轮（下一轮 conclude）
            if (nextBatchIndex < batches.size()) {
                continue;
            }
            // 已发完所有批次且本轮已是 conclude 仍 processing → 落库最后回复
            if (round > 0 && nextBatchIndex >= batches.size()
                    && prompt.startsWith("## 分段审计收束")) {
                break;
            }
        }

        if (lastFullAnswer != null && !lastFullAnswer.trim().isEmpty()) {
            log.warn("漏洞 AI 分段审计达到最大轮次，回退保存最后一次有效回复 defectId={} difyCalls={} batches={}",
                    defectId, difyCalls, batches.size());
            if (lastParsed == null || !lastParsed.hasStructuredConclusion()) {
                StructuredRepairResult repaired = tryStructuredRepair(
                        difyClient, inputs, difyUserId, conversationId, chatSession,
                        defectId, modelSnapshot, reporter, defectIndex, defectTotal, difyCalls);
                difyCalls = repaired.difyCalls;
                if (repaired.parsed != null && repaired.fullAnswer != null) {
                    lastFullAnswer = repaired.fullAnswer;
                    lastParsed = repaired.parsed;
                }
            }
            return persistAuditAnswer(defectId, lastFullAnswer, lastParsed, modelSnapshot,
                    reporter, defectIndex, defectTotal, difyCalls).withSendMeta(sendPlan);
        }
        return AuditOneResult.failed(HitDefectAuditIssueCode.MAX_ITERATIONS_EXHAUSTED,
                        "分段审计达到最大轮次仍未得到可落库结论")
                .withSendMeta(sendPlan)
                .withDifyCalls(difyCalls);
    }

    private void applyBatchToContext(CallChainAuditContext ctx, List<CallChainFrame> batch) {
        if (ctx == null || batch == null) {
            return;
        }
        ctx.setFrames(new ArrayList<CallChainFrame>(batch));
        ctx.setCodeBlocks(callChainCodeExtractor.formatCodeBlocks(batch));
        String primary = "";
        for (int i = batch.size() - 1; i >= 0; i--) {
            CallChainFrame f = batch.get(i);
            if (f.getMethodBlock() != null && !f.getMethodBlock().isEmpty()) {
                primary = f.getMethodBlock();
                break;
            }
        }
        ctx.setPrimaryCode(primary);
        ctx.setPromptCharCount(ctx.getCodeBlocks() != null ? ctx.getCodeBlocks().length() : 0);
    }

    private String resolveSupplementChunk(CallChainAuditContext ctx, ProjectArchiveSession archiveSession,
                                          String methodHint, Set<String> supplementedSignatures) {
        CallChainFrame frame = ctx.resolveFrameByMethodHint(methodHint);
        if (frame == null || frame.getLogicalSignature() == null) {
            return null;
        }
        String sig = frame.getLogicalSignature();
        if (supplementedSignatures.contains(sig)) {
            return null;
        }
        supplementedSignatures.add(sig);
        String fullBlock = frame.getMethodBlock();
        if (fullBlock == null || fullBlock.isEmpty()) {
            fullBlock = callChainCodeExtractor.loadFullMethodBlock(archiveSession, sig);
            if ((fullBlock == null || fullBlock.isEmpty()) && frame.getNormalizedSignature() != null) {
                fullBlock = callChainCodeExtractor.loadFullMethodBlock(
                        archiveSession, frame.getNormalizedSignature());
            }
        }
        if (fullBlock != null && !fullBlock.isEmpty()) {
            ctx.applyMethodBlockToFrame(frame, fullBlock);
            return callChainCodeExtractor.buildSupplementCodeBlocks(
                    CallChainFrame.builder()
                            .logicalSignature(frame.getLogicalSignature())
                            .normalizedSignature(frame.getNormalizedSignature())
                            .className(frame.getClassName())
                            .methodName(frame.getMethodName())
                            .file(frame.getFile())
                            .line(frame.getLine())
                            .role(frame.getRole())
                            .codeSource(CallChainFrame.CodeSource.PROJECT)
                            .fullCode(true)
                            .methodBlock(fullBlock)
                            .index(frame.getIndex())
                            .build());
        }
        return callChainCodeExtractor.buildMissingNotice(frame);
    }

    private AuditOneResult persistAuditAnswer(Long defectId,
                                              String fullAnswer,
                                              AiAuditAnswerParser.ParsedAiAnswer parsed,
                                              HitDefectAuditModelSnapshot modelSnapshot,
                                              HitDefectAuditProgressReporter reporter,
                                              int defectIndex,
                                              int defectTotal,
                                              int difyCalls) {
        String toSave = parsed != null && parsed.cleanAnswer != null && !parsed.cleanAnswer.trim().isEmpty()
                ? parsed.cleanAnswer
                : (fullAnswer != null ? fullAnswer.trim() : "");
        if (toSave.isEmpty()) {
            return AuditOneResult.failed(HitDefectAuditIssueCode.MODEL_EMPTY_RESPONSE, "模型返回内容为空，无法落库");
        }
        String conclusion = parsed != null ? parsed.isVulnerable : null;
        if (conclusion == null || conclusion.trim().isEmpty()) {
            boolean looksLikeJson = toSave.indexOf('{') >= 0 && toSave.indexOf('}') > toSave.indexOf('{');
            log.warn("漏洞 AI 审计完成但结论解析失败（未得到是漏洞/不是漏洞） defectId={} difyCalls={} "
                            + "status={} method={} looksLikeJson={} fullAnswerChars={} cleanAnswerChars={} preview={}",
                    defectId,
                    difyCalls,
                    parsed != null ? parsed.status : null,
                    parsed != null ? parsed.method : null,
                    looksLikeJson,
                    fullAnswer != null ? fullAnswer.length() : 0,
                    parsed != null && parsed.cleanAnswer != null ? parsed.cleanAnswer.length() : 0,
                    AiAuditAnswerParser.previewForLog(toSave, 500));
        } else {
            log.info("漏洞 AI 审计结论已解析 defectId={} conclusion={} difyCalls={}",
                    defectId, conclusion, difyCalls);
        }
        try {
            reporter.onProcessing(defectIndex, defectTotal, defectId, "saving");
            vulnerabilityService.saveVulnerabilityAiAuditResult(defectId, toSave, conclusion, modelSnapshot);
            VulnerabilityDTO saved = vulnerabilityService.getVulnerabilityById(defectId);
            String savedConclusion = saved != null ? saved.getAiAuditConclusion() : conclusion;
            String savedResult = saved != null && StringUtils.hasText(saved.getAiAuditResult())
                    ? saved.getAiAuditResult()
                    : toSave;
            reporter.onSaved(HitDefectAuditSavedPayload.builder()
                    .defectId(defectId)
                    .status("saved")
                    .aiAuditConclusion(savedConclusion)
                    .aiAuditResult(savedResult)
                    .defect(saved)
                    .modelSnapshot(modelSnapshot)
                    .build());
            return AuditOneResult.ok(difyCalls);
        } catch (Exception e) {
            log.error("AI 审计结果落库失败 defectId={}: {}", defectId, e.getMessage(), e);
            return AuditOneResult.failed(HitDefectAuditIssueCode.PERSIST_FAILED, "审计结果落库失败: " + e.getMessage());
        }
    }

    private AuditOneResult auditOneSca(VulnerabilityDTO vuln, Long projectId, String scene,
                                       String difyUserId, Long systemId, boolean forceReaudit,
                                       HitDefectAuditModelSnapshot modelSnapshot,
                                       HitDefectAuditProgressReporter reporter,
                                       int defectIndex, int defectTotal) {
        Long defectId = vuln.getId();
        reporter.onProcessing(defectIndex, defectTotal, defectId, "sca_prompt");

        AiChatSession chatSession = aiChatSessionService.resolveOrCreateForDefect(
                systemId, projectId, defectId);
        if (forceReaudit) {
            aiChatSessionService.clearConversationId(chatSession);
        }
        String conversationId = aiChatSessionService.resolveConversationId(chatSession, null);
        DifyStreamClient difyClient = projectDifyWorkflowService.resolveStreamClient(projectId);
        Map<String, Object> inputs = buildChatInputs(scene, modelSnapshot);

        String scaBody = buildScaAuditBody(vuln);
        String prompt = auditPromptBuilder.buildPrompt(
                ComponentVulnerabilityAiBridgeService.SCA_VULN_TYPE,
                vuln.getSlink(),
                "",
                scaBody,
                scaBody,
                "第三方组件已知漏洞（SCA）");

        reporter.onProcessing(defectIndex, defectTotal, defectId, "dify");
        reporter.onStreamThinkingStart(defectId);
        aiChatSessionService.persistMessage(chatSession, "user", "prompt",
                "[组件漏洞#" + defectId + "] " + prompt, null, modelSnapshot);
        reporter.onPromptSent(defectId, prompt);

        DifyStreamOutcome outcome = invokeDifyStream(difyClient, prompt, inputs, difyUserId,
                conversationId, defectId, reporter);
        if (outcome.error == null
                && outcome.conversationId != null && !outcome.conversationId.isEmpty()) {
            aiChatSessionService.persistConversationId(chatSession, outcome.conversationId);
        }
        if (outcome.error != null) {
            reporter.onStreamMessageComplete(defectId);
            aiChatSessionService.persistMessage(chatSession, "assistant", "error",
                    "[组件漏洞#" + defectId + "] " + outcome.error, null, modelSnapshot);
            return AuditOneResult.failed(
                    outcome.errorCode != null ? outcome.errorCode : HitDefectAuditIssueCode.MODEL_REQUEST_FAILED,
                    outcome.error);
        }
        reporter.onStreamMessageComplete(defectId);
        if (outcome.fullAnswer != null && !outcome.fullAnswer.trim().isEmpty()) {
            String thinkingToSave = outcome.fullThinking != null && !outcome.fullThinking.trim().isEmpty()
                    ? outcome.fullThinking
                    : null;
            aiChatSessionService.persistMessage(chatSession, "assistant", "response",
                    "[组件漏洞#" + defectId + "] " + outcome.fullAnswer, thinkingToSave, modelSnapshot);
        }

        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(outcome.fullAnswer);
        if (outcome.fullAnswer == null || outcome.fullAnswer.trim().isEmpty()) {
            return AuditOneResult.failed(HitDefectAuditIssueCode.MODEL_EMPTY_RESPONSE, "模型未返回有效内容");
        }
        return persistAuditAnswer(defectId, outcome.fullAnswer, parsed, modelSnapshot,
                reporter, defectIndex, defectTotal, 1);
    }

    private String buildScaAuditBody(VulnerabilityDTO vuln) {
        StringBuilder body = new StringBuilder();
        body.append("组件坐标: ").append(vuln.getFile() != null ? vuln.getFile() : "").append("\n");
        body.append("版本: ").append(vuln.getLine() != null ? vuln.getLine() : "").append("\n");
        body.append("漏洞 ID: ").append(vuln.getName() != null ? vuln.getName() : "").append("\n");
        body.append("严重度: ").append(vuln.getSeverity() != null ? vuln.getSeverity() : "").append("\n");
        if (vuln.getDescription() != null) {
            body.append("摘要: ").append(vuln.getDescription()).append("\n");
        }
        if (vuln.getRecommendation() != null) {
            body.append("参考: ").append(vuln.getRecommendation()).append("\n");
        }
        if (vuln.getCallGraph() != null && !vuln.getCallGraph().trim().isEmpty()) {
            body.append("上下文 JSON:\n").append(vuln.getCallGraph());
        }
        return body.toString();
    }

    private boolean isScaVulnerability(VulnerabilityDTO vuln) {
        return vuln != null && vuln.getType() != null
                && ComponentVulnerabilityAiBridgeService.SCA_VULN_TYPE.equalsIgnoreCase(vuln.getType());
    }

    private DifyStreamOutcome invokeDifyStream(DifyStreamClient client, String prompt, Map<String, Object> inputs,
                                                String userId, String conversationId, Long activeDefectId,
                                                HitDefectAuditProgressReporter reporter) {
        final String[] resultConvId = {conversationId};
        final StringBuilder fullAnswer = new StringBuilder();
        final StringBuilder fullThinking = new StringBuilder();
        final String[] lastFingerprint = {""};
        java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
        final String[] errorHolder = {null};
        final String[] errorCodeHolder = {null};
        final AtomicBoolean timedOut = new AtomicBoolean(false);

        DifyStreamClient.StreamHandle handle = client.sendStreamingMessage(
                prompt,
                inputs,
                userId,
                conversationId,
                event -> {
                    try {
                        if (timedOut.get()) {
                            return;
                        }
                        String thinking = event.getThinking();
                        String answer = event.getAnswer();
                        String msg = event.getMessage();
                        boolean workflowFailed =
                                event.getEventType() != null
                                        && "workflow_finished".equalsIgnoreCase(event.getEventType())
                                        && DifyStreamClient.isWorkflowFailureMessage(msg);
                        if (workflowFailed) {
                            errorHolder[0] = msg;
                            errorCodeHolder[0] = HitDefectAuditIssueCode.WORKFLOW_FAILED;
                            reporter.onStreamEvent(activeDefectId, "error", null, msg);
                            return;
                        }
                        String answerChunk = null;
                        if (answer != null && !answer.isEmpty()
                                && !DifyStreamClient.isWorkflowControlEvent(answer)) {
                            answerChunk = answer;
                        } else if (msg != null && !msg.isEmpty()
                                && !DifyStreamClient.isWorkflowControlEvent(msg)
                                && !DifyStreamClient.isWorkflowFailureMessage(msg)) {
                            answerChunk = msg;
                        }
                        String fingerprint = String.join("||",
                                String.valueOf(event.getEventType()),
                                String.valueOf(thinking),
                                String.valueOf(answerChunk),
                                String.valueOf(event.getConversationId()));
                        if (Objects.equals(lastFingerprint[0], fingerprint)) {
                            return;
                        }
                        lastFingerprint[0] = fingerprint;
                        if (thinking != null && !thinking.isEmpty()) {
                            fullThinking.append(thinking);
                        }
                        if (answerChunk != null) {
                            fullAnswer.append(answerChunk);
                        }
                        reporter.onStreamEvent(activeDefectId, "message", thinking, answerChunk);
                    } catch (Exception e) {
                        log.warn("流式事件上报失败: {}", e.getMessage());
                    }
                },
                finalConvId -> {
                    if (finalConvId != null && !finalConvId.isEmpty()) {
                        resultConvId[0] = finalConvId;
                    }
                    latch.countDown();
                },
                error -> {
                    if (!timedOut.get()) {
                        errorHolder[0] = DifyStreamClient.humanizeModelError(error);
                        errorCodeHolder[0] = HitDefectAuditIssueCode.MODEL_REQUEST_FAILED;
                    }
                    latch.countDown();
                }
        );

        try {
            boolean completedInTime = latch.await(difyTimeoutSeconds, TimeUnit.SECONDS);
            if (!completedInTime && errorHolder[0] == null) {
                timedOut.set(true);
                errorHolder[0] = "模型响应超时（" + difyTimeoutSeconds + " 秒），请稍后重试";
                errorCodeHolder[0] = HitDefectAuditIssueCode.TIMEOUT;
                // 必须断开底层 HTTP，否则 thinking token 会继续推送，前端一直「思考中」
                handle.cancel();
                log.warn("Dify 流式调用超时已强制断开 defectId={} timeoutSeconds={}",
                        activeDefectId, difyTimeoutSeconds);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            timedOut.set(true);
            handle.cancel();
            errorHolder[0] = "审计线程被中断";
            errorCodeHolder[0] = HitDefectAuditIssueCode.INTERRUPTED;
        }

        DifyStreamOutcome outcome = new DifyStreamOutcome();
        outcome.conversationId = resultConvId[0];
        String answerText = fullAnswer.toString();
        String thinkingText = fullThinking.toString();
        outcome.fullThinking = thinkingText;
        // 部分模型/工作流只推 thinking、不推 answer：用 thinking 兜底，避免空响应失败
        if ((answerText == null || answerText.trim().isEmpty())
                && thinkingText != null && !thinkingText.trim().isEmpty()) {
            log.warn("Dify 流式仅返回 thinking，无 answer，已用 thinking 兜底落库 defectId={} thinkingChars={}",
                    activeDefectId, thinkingText.length());
            outcome.fullAnswer = thinkingText;
        } else {
            outcome.fullAnswer = answerText;
        }
        // 超时也保留已收到的部分内容，便于后续结构化补全
        if (timedOut.get() && outcome.fullAnswer != null && !outcome.fullAnswer.trim().isEmpty()) {
            log.warn("Dify 流式超时但已收到部分内容 defectId={} partialChars={} timeoutSeconds={}",
                    activeDefectId, outcome.fullAnswer.length(), difyTimeoutSeconds);
        }
        outcome.error = errorHolder[0];
        outcome.errorCode = errorCodeHolder[0];
        if (outcome.error == null && (outcome.fullAnswer == null || outcome.fullAnswer.trim().isEmpty())) {
            log.warn("Dify 流式调用完成但无有效 answer defectId={} conversationId={}",
                    activeDefectId, outcome.conversationId);
            outcome.errorCode = HitDefectAuditIssueCode.MODEL_EMPTY_RESPONSE;
        } else if (outcome.error == null && DifyStreamClient.isWorkflowFailureMessage(outcome.fullAnswer)) {
            outcome.error = DifyStreamClient.humanizeModelError(outcome.fullAnswer);
            outcome.fullAnswer = "";
            outcome.errorCode = HitDefectAuditIssueCode.WORKFLOW_FAILED;
        }
        return outcome;
    }

    /**
     * 同一 conversation 再发一轮短提示，强制模型只输出 JSON 结论。
     */
    private StructuredRepairResult tryStructuredRepair(
            DifyStreamClient difyClient,
            Map<String, Object> inputs,
            String difyUserId,
            String conversationId,
            AiChatSession chatSession,
            Long defectId,
            HitDefectAuditModelSnapshot modelSnapshot,
            HitDefectAuditProgressReporter reporter,
            int defectIndex,
            int defectTotal,
            int difyCallsSoFar) {
        StructuredRepairResult result = new StructuredRepairResult();
        result.difyCalls = difyCallsSoFar;
        result.conversationId = conversationId;
        if (!structuredRepairEnabled || reporter.isCancelled()) {
            return result;
        }
        String repairPrompt = auditPromptBuilder.buildStructuredRepairPrompt();
        reporter.onProcessing(defectIndex, defectTotal, defectId, "dify");
        reporter.onStreamThinkingStart(defectId);
        aiChatSessionService.persistMessage(chatSession, "user", "prompt",
                "[漏洞#" + defectId + "][结构化补全] " + repairPrompt, null, modelSnapshot);
        reporter.onPromptSent(defectId, repairPrompt);

        long t0 = System.currentTimeMillis();
        DifyStreamOutcome outcome = invokeDifyStream(difyClient, repairPrompt, inputs, difyUserId,
                conversationId, defectId, reporter);
        result.difyCalls = difyCallsSoFar + 1;
        if (outcome.conversationId != null && !outcome.conversationId.isEmpty()) {
            result.conversationId = outcome.conversationId;
            aiChatSessionService.persistConversationId(chatSession, outcome.conversationId);
        }
        reporter.onStreamMessageComplete(defectId);
        log.info("漏洞 AI 结构化补全 defectId={} difyMs={} ok={} answerChars={}",
                defectId, System.currentTimeMillis() - t0,
                outcome.error == null && outcome.fullAnswer != null,
                outcome.fullAnswer != null ? outcome.fullAnswer.length() : 0);

        if (outcome.error != null) {
            log.warn("结构化补全失败 defectId={} error={}", defectId, outcome.error);
            return result;
        }
        if (outcome.fullAnswer == null || outcome.fullAnswer.trim().isEmpty()) {
            return result;
        }
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(outcome.fullAnswer);
        String thinkingToSave = outcome.fullThinking != null && !outcome.fullThinking.trim().isEmpty()
                ? outcome.fullThinking
                : null;
        aiChatSessionService.persistMessage(chatSession, "assistant", "response",
                "[漏洞#" + defectId + "] " + outcome.fullAnswer, thinkingToSave, modelSnapshot);
        if (parsed.hasStructuredConclusion() || parsed.hasFinalConclusion()) {
            result.fullAnswer = outcome.fullAnswer;
            result.parsed = parsed;
        } else {
            log.warn("结构化补全仍无可用结论 defectId={} preview={}",
                    defectId, AiAuditAnswerParser.previewForLog(outcome.fullAnswer, 200));
        }
        return result;
    }

    private static final class StructuredRepairResult {
        int difyCalls;
        String conversationId;
        String fullAnswer;
        AiAuditAnswerParser.ParsedAiAnswer parsed;
    }

    private Map<String, Object> toDefectMap(VulnerabilityDTO vulnerability) {
        Map<String, Object> defect = new HashMap<>();
        defect.put("id", vulnerability.getId());
        defect.put("projectId", vulnerability.getProjectId());
        defect.put("severity", vulnerability.getSeverity() != null ? vulnerability.getSeverity().toUpperCase() : "");
        defect.put("ruleName", vulnerability.getDescription());
        defect.put("name", vulnerability.getName());
        defect.put("ruleType", vulnerability.getType());
        defect.put("methodName", vulnerability.getMethodName() != null ? vulnerability.getMethodName() : "");
        defect.put("className", vulnerability.getFile());
        defect.put("lineNumber", vulnerability.getLine() != null ? vulnerability.getLine() : "");
        defect.put("status", vulnerability.getStatus());
        defect.put("file", vulnerability.getFile());
        defect.put("recommendation", vulnerability.getRecommendation());
        defect.put("sourceLink", vulnerability.getSourceLink());
        defect.put("slink", vulnerability.getSlink());
        defect.put("callGraph", vulnerability.getCallGraph());
        defect.put("hit", vulnerability.getHit());
        return defect;
    }

    private Map<String, Object> buildChatInputs(String scene, HitDefectAuditModelSnapshot modelSnapshot) {
        Map<String, Object> inputs = new HashMap<>();
        String model = modelSnapshot != null ? modelSnapshot.getLlmModelAudit() : null;
        if ("rag_chat".equals(scene)) {
            model = modelSnapshot != null ? modelSnapshot.getLlmModelRag() : null;
        }
        if (!StringUtils.hasText(model)) {
            model = readEnabledEnv("DIFY_LLM_MODEL_AUDIT");
            if ("rag_chat".equals(scene)) {
                model = readEnabledEnv("DIFY_LLM_MODEL_RAG");
            }
        }
        if (model != null && !model.isEmpty()) {
            inputs.put(INPUT_KEY_LLM_MODEL, model);
        }
        return inputs;
    }

    private HitDefectAuditModelSnapshot resolveModelSnapshot(HitDefectAuditOptions options) {
        HitDefectAuditModelSnapshot provided = options.getModelSnapshot();
        return HitDefectAuditModelSnapshot.builder()
                .llmModelAudit(firstNonBlank(
                        provided != null ? provided.getLlmModelAudit() : null,
                        readEnabledEnv("DIFY_LLM_MODEL_AUDIT")))
                .llmModelAuditProvider(provided != null ? provided.getLlmModelAuditProvider() : null)
                .llmModelRag(firstNonBlank(
                        provided != null ? provided.getLlmModelRag() : null,
                        readEnabledEnv("DIFY_LLM_MODEL_RAG")))
                .llmModelRagProvider(provided != null ? provided.getLlmModelRagProvider() : null)
                .build();
    }

    private boolean getHitFailToAi() {
        try {
            EnvVariable v = envVariableRepository.findByVarName("Hit_faile_to_ai").orElse(null);
            return v != null && v.isEnabled() && "YES".equalsIgnoreCase(v.getVarValue());
        } catch (Exception e) {
            return false;
        }
    }

    private static Set<Long> normalizeDefectIds(List<Long> defectIds) {
        if (defectIds == null || defectIds.isEmpty()) {
            return Collections.emptySet();
        }
        return defectIds.stream()
                .filter(Objects::nonNull)
                .filter(id -> id > 0)
                .collect(Collectors.toCollection(HashSet::new));
    }

    private String readEnvValue(String key, String defaultValue) {
        EnvVariable env = envVariableRepository.findByVarName(key).orElse(null);
        if (env != null && env.isEnabled() && env.getVarValue() != null && !env.getVarValue().trim().isEmpty()) {
            return env.getVarValue().trim();
        }
        return defaultValue;
    }

    private String readEnabledEnv(String key) {
        EnvVariable var = envVariableRepository.findByVarName(key).orElse(null);
        if (var == null || !var.isEnabled() || var.getVarValue() == null) {
            return "";
        }
        return var.getVarValue().trim();
    }

    private String firstNonBlank(String... values) {
        if (values == null) {
            return "";
        }
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return "";
    }

    private static final class DifyStreamOutcome {
        String conversationId;
        String fullAnswer;
        String fullThinking;
        String error;
        String errorCode;
    }

    private static final class AuditOneResult {
        final boolean skipped;
        final boolean failed;
        final String skipCode;
        final String skipMessage;
        final String errorCode;
        final String errorMessage;
        final int difyCalls;
        final String sendMode;
        final String sendReason;
        final Integer segmentBatches;
        final Integer frameCount;
        final Integer totalCodeChars;

        private AuditOneResult(boolean skipped, boolean failed,
                               String skipCode, String skipMessage,
                               String errorCode, String errorMessage,
                               int difyCalls,
                               String sendMode, String sendReason,
                               Integer segmentBatches, Integer frameCount, Integer totalCodeChars) {
            this.skipped = skipped;
            this.failed = failed;
            this.skipCode = skipCode;
            this.skipMessage = skipMessage;
            this.errorCode = errorCode;
            this.errorMessage = errorMessage;
            this.difyCalls = difyCalls;
            this.sendMode = sendMode;
            this.sendReason = sendReason;
            this.segmentBatches = segmentBatches;
            this.frameCount = frameCount;
            this.totalCodeChars = totalCodeChars;
        }

        static AuditOneResult skipped(String code, String message) {
            return new AuditOneResult(true, false, code, message, null, null, 0, null, null, null, null, null);
        }

        static AuditOneResult failed(String code, String message) {
            return new AuditOneResult(false, true, null, null, code, message, 0, null, null, null, null, null);
        }

        static AuditOneResult ok(int difyCalls) {
            return new AuditOneResult(false, false, null, null, null, null, difyCalls, null, null, null, null, null);
        }

        AuditOneResult withSendMeta(CallChainSendPlan plan) {
            if (plan == null) {
                return this;
            }
            return new AuditOneResult(skipped, failed, skipCode, skipMessage, errorCode, errorMessage, difyCalls,
                    plan.getMode() != null ? plan.getMode().name() : null,
                    plan.getReason(),
                    plan.batchCount(),
                    plan.getFrameCount(),
                    plan.getTotalCodeChars());
        }

        AuditOneResult withDifyCalls(int calls) {
            return new AuditOneResult(skipped, failed, skipCode, skipMessage, errorCode, errorMessage, calls,
                    sendMode, sendReason, segmentBatches, frameCount, totalCodeChars);
        }
    }
}
