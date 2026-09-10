package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditBatchJobService;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditModelSnapshot;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOptions;
import com.codeaudit.code_audit_backend.audit.ai.HitDefectAuditOrchestrator;
import com.codeaudit.code_audit_backend.audit.ai.ProjectDifyWorkflowService;
import com.codeaudit.code_audit_backend.audit.ai.SseHitDefectAuditProgressReporter;
import com.codeaudit.code_audit_backend.audit.ai.VulnerabilityAuditPathService;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.VulnerabilityAuditPath;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import com.codeaudit.code_audit_backend.utils.DifyClient;
import com.codeaudit.code_audit_backend.utils.DifyStreamClient;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.entity.AiChatSession;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import com.codeaudit.code_audit_backend.repository.AiChatSessionRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.AiAuditRuntimeCacheService;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.util.StringUtils;
import org.springframework.scheduling.annotation.Scheduled;
import javax.annotation.PreDestroy;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;

@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class AIAuditController {

    private static final Logger logger = LoggerFactory.getLogger(AIAuditController.class);
    private static final String INPUT_KEY_LLM_MODEL = "llm_model";
    private final DifyClient difyClient;
    private final EnvVariableRepository envVariableRepository;
    private final AiChatSessionRepository aiChatSessionRepository;
    private final AiChatMessageRepository aiChatMessageRepository;
    private final ProjectRepository projectRepository;
    private final HitDefectAuditOrchestrator hitDefectAuditOrchestrator;
    private final AiAuditBatchJobService aiAuditBatchJobService;
    private final ProjectDifyWorkflowService projectDifyWorkflowService;
    private final AiAuditRuntimeCacheService runtimeCache;
    private final AiAuditLogService aiAuditLogService;
    private final VulnerabilityAuditPathService vulnerabilityAuditPathService;
    private final VulnerabilityService vulnerabilityService;
    private final ObjectMapper objectMapper;
    @Value("${uploadFilePath}")
    private String uploadFilePath;
    @Value("${ai.audit.skip-audited-default:true}")
    private boolean skipAuditedDefault;

    private static final long CHAT_REQUEST_DEDUP_TTL_MS = 120_000L;
    private final java.util.concurrent.ExecutorService defectAuditExecutor =
            new java.util.concurrent.ThreadPoolExecutor(
                    2,
                    12,
                    60L,
                    java.util.concurrent.TimeUnit.SECONDS,
                    new java.util.concurrent.LinkedBlockingQueue<Runnable>(120),
                    new java.util.concurrent.ThreadPoolExecutor.CallerRunsPolicy()
            );
    private final ScheduledExecutorService heartbeatScheduler =
            java.util.concurrent.Executors.newScheduledThreadPool(2);

    /** 每小时清理超过 2 小时未使用的 conversationId 缓存 */
    @Scheduled(fixedDelay = 3_600_000)
    public void evictStaleConversationIds() {
        runtimeCache.evictStaleConversationIds(2 * 3_600_000L);
    }

    /**
     * 兜底回收 SSE 会话残留（内存优化阶段 3）。
     *
     * <p>{@code responseQueue} / {@code processingFlags} 原本只在会话正常结束时移除，
     * 客户端异常断开（关浏览器、断网、进程被杀）时条目会永久驻留。
     *
     * <p>阈值 6 小时远大于任何正常会话时长（SSE 本身设的是 {@code Long.MAX_VALUE} 超时，
     * 但实际审计会话以分钟计），因此不会打断进行中的会话，
     * 回收的都是客户端早已消失、永远不会再被读取的条目。
     */
    @Scheduled(fixedDelay = 3_600_000)
    public void evictStaleSseSessions() {
        runtimeCache.evictStaleSessions(6 * 3_600_000L);
    }

    /** null systemId/projectId 统一转为哨兵 0，确保唯一键对 NULL 作用域正常约束 */
    private static long scopeId(Long v) { return v != null ? v : 0L; }

    /**
     * 批量 hit 漏洞 AI 审计（SSE）。
     * <p>
     * Dify 会话按漏洞自动管理：{@code scene=defect_audit:{vulnerabilityId}}，
     * {@code user=project-{projectId}}。参数 {@code conversationId} 已废弃，传入将被忽略。
     */
    @GetMapping(value = "/hit-defects", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter getHitDefects(@RequestParam Long projectId,
                                    @RequestParam(required = false) String userId,
                                    @RequestParam(required = false) Long systemId,
                                    @RequestParam(required = false) String scene,
                                    @RequestParam(required = false) String llmModelAudit,
                                    @RequestParam(required = false) String llmModelAuditProvider,
                                    @RequestParam(required = false) String llmModelRag,
                                    @RequestParam(required = false) String llmModelRagProvider,
                                    @RequestParam(required = false) String conversationId,
                                    @RequestParam(required = false) String token,
                                    @RequestParam(required = false, defaultValue = "true") boolean skipAudited,
                                    @RequestParam(required = false, defaultValue = "false") boolean force,
                                    @RequestParam(required = false) Integer concurrency,
                                    @RequestParam(required = false) Long jobId,
                                    @RequestParam(required = false) List<Long> defectIds,
                                    @RequestParam(required = false) Long pathId,
                                    @RequestParam(required = false) String pathKeyHash,
                                    HttpServletRequest request,
                                    HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-cache, no-transform");
        response.setHeader("X-Accel-Buffering", "no");
        response.setHeader("Connection", "keep-alive");
        final String resolvedScene = scene == null || scene.trim().isEmpty()
                ? AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT
                : normalizeScene(scene);
        if (conversationId != null && !conversationId.trim().isEmpty()) {
            logger.warn("hit-defects 忽略已废弃参数 conversationId（批量审计按 defect_audit:{{漏洞ID}} 自动管理 Dify 会话）"
                    + " projectId={} scene={}", projectId, resolvedScene);
        }
        List<Long> normalizedDefectIds = normalizeDefectIds(defectIds);
        HitDefectAuditModelSnapshot modelSnapshot = HitDefectAuditModelSnapshot.builder()
                .llmModelAudit(trimToNull(llmModelAudit))
                .llmModelAuditProvider(trimToNull(llmModelAuditProvider))
                .llmModelRag(trimToNull(llmModelRag))
                .llmModelRagProvider(trimToNull(llmModelRagProvider))
                .build();
        logger.info("hit-defects projectId={} scene={} skipAudited={} force={} jobId={} defectIds={} pathId={} pathKeyHash={}",
                projectId, resolvedScene, skipAudited, force, jobId, normalizedDefectIds, pathId, pathKeyHash);
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.HIT_DEFECTS_SSE, AiAuditLogEventType.STATUS_RUNNING)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .systemId(systemId)
                .jobId(jobId)
                .scene(resolvedScene)
                .modelName(trimToNull(llmModelAudit))
                .detail("force", force)
                .detail("skipAudited", skipAudited)
                .detail("defectIds", normalizedDefectIds)
                .detail("defectCount", normalizedDefectIds.size())
                .detail("pathId", pathId)
                .detail("pathKeyHash", trimToNull(pathKeyHash)));

        SseEmitter emitter = new SseEmitter(Long.MAX_VALUE);
        String sessionId = UUID.randomUUID().toString();
        runtimeCache.getResponseQueue().put(sessionId, new ArrayList<>());
        final java.util.concurrent.atomic.AtomicBoolean cancelled = new java.util.concurrent.atomic.AtomicBoolean(false);
        runtimeCache.getProcessingFlags().put(sessionId, true);
        // 记录会话创建时刻，供 SSE 异常断开时的兜底回收（见 evictStaleSseSessions）
        runtimeCache.registerSession(sessionId);

        if (projectId == null) {
            try {
                Map<String, Object> errorData = ErrorResponses.toHttpBody(
                        ErrorCode.BAD_REQUEST, "projectId is null", null);
                emitter.send(SseEmitter.event().name("error").data(errorData));
                emitter.complete();
            } catch (Exception ignored) {
            }
            return emitter;
        }

        if (jobId != null && jobId > 0) {
            runHitDefectsJobSubscribe(jobId, emitter, sessionId, cancelled);
            return emitter;
        }

        final boolean effectiveSkip = force ? false : (skipAudited || skipAuditedDefault);
        // 指定单条/子集时默认 force，便于重新审计
        final boolean effectiveForce = force || !normalizedDefectIds.isEmpty();
        HitDefectAuditOptions options = HitDefectAuditOptions.builder()
                .projectId(projectId)
                .systemId(systemId)
                .userId(userId)
                .scene(resolvedScene)
                .skipAudited(effectiveForce ? false : effectiveSkip)
                .force(effectiveForce)
                .concurrency(concurrency != null ? concurrency : (!normalizedDefectIds.isEmpty() ? 1 : 0))
                .defectIds(normalizedDefectIds)
                .pathId(pathId)
                .pathKeyHash(trimToNull(pathKeyHash))
                .modelSnapshot(modelSnapshot)
                .build();

        try {
            defectAuditExecutor.submit(() -> {
                try {
                    SseHitDefectAuditProgressReporter reporter =
                            new SseHitDefectAuditProgressReporter(emitter, cancelled);
                    hitDefectAuditOrchestrator.auditBatch(options, reporter);
                } catch (Exception e) {
                    logger.error("hit-defects batch failed: {}", e.getMessage(), e);
                    try {
                        Map<String, Object> errorData = ErrorResponses.toHttpBody(
                                ErrorCode.INTERNAL_ERROR, e.getMessage(), null);
                        emitter.send(SseEmitter.event().name("error").data(errorData));
                        emitter.completeWithError(e);
                    } catch (Exception ex) {
                        logger.error("Error sending error event: {}", ex.getMessage());
                    }
                } finally {
                    runtimeCache.getProcessingFlags().put(sessionId, false);
                    runtimeCache.getResponseQueue().remove(sessionId);
                }
            });
        } catch (java.util.concurrent.RejectedExecutionException rex) {
            logger.error("缺陷审计任务提交失败: {}", rex.getMessage());
            try {
                Map<String, Object> errorData = ErrorResponses.toHttpBody(
                        ErrorCode.SERVICE_UNAVAILABLE,
                        "系统繁忙，缺陷审计任务队列已满，请稍后重试", null);
                emitter.send(SseEmitter.event().name("error").data(errorData));
            } catch (Exception ignored) {
            } finally {
                runtimeCache.getResponseQueue().remove(sessionId);
                runtimeCache.getProcessingFlags().remove(sessionId);
                runtimeCache.evictSessionQueues(java.util.Collections.singletonList(sessionId));
                emitter.complete();
            }
        }
        return emitter;
    }

    /**
     * 查询项目 Dify 工作流是否就绪（不创建）。
     * 单漏洞审计前可先调用：若 needsConfig=true，需先配置代码审计模型。
     */
    @GetMapping("/workflow/readiness")
    public ResponseEntity<Map<String, Object>> getWorkflowReadiness(@RequestParam Long projectId) {
        if (projectId == null || projectId <= 0) {
            Map<String, Object> err = ErrorResponses.toHttpBody(
                    ErrorCode.BAD_REQUEST, "projectId 无效", null);
            err.put("ready", false);
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus()).body(err);
        }
        return ResponseEntity.ok(projectDifyWorkflowService.getReadiness(projectId));
    }

    /**
     * 确保项目 Dify 工作流就绪：无 API Key 时按模型配置创建/同步工作流。
     */
    @PostMapping("/workflow/ensure")
    public ResponseEntity<Map<String, Object>> ensureWorkflow(@RequestParam Long projectId,
                                                              @RequestParam(required = false) String llmModelAudit,
                                                              @RequestParam(required = false) String llmModelAuditProvider,
                                                              @RequestParam(required = false) String llmModelRag,
                                                              @RequestParam(required = false) String llmModelRagProvider) {
        if (projectId == null || projectId <= 0) {
            Map<String, Object> err = ErrorResponses.toHttpBody(
                    ErrorCode.BAD_REQUEST, "projectId 无效", null);
            err.put("ready", false);
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus()).body(err);
        }
        HitDefectAuditModelSnapshot modelSnapshot = HitDefectAuditModelSnapshot.builder()
                .llmModelAudit(trimToNull(llmModelAudit))
                .llmModelAuditProvider(trimToNull(llmModelAuditProvider))
                .llmModelRag(trimToNull(llmModelRag))
                .llmModelRagProvider(trimToNull(llmModelRagProvider))
                .build();
        return ResponseEntity.ok(projectDifyWorkflowService.ensureReadyDetailed(projectId, modelSnapshot));
    }

    @PostMapping("/hit-defects/jobs")
    public ResponseEntity<Map<String, Object>> createHitDefectsJob(
            @RequestParam Long projectId,
            @RequestParam(required = false, defaultValue = "true") boolean skipAudited,
            @RequestParam(required = false, defaultValue = "false") boolean force,
            @RequestParam(required = false) Integer concurrency) {
        boolean effectiveSkip = force ? false : (skipAudited || skipAuditedDefault);
        Long jobId = aiAuditBatchJobService.createAndStart(projectId, effectiveSkip, force,
                concurrency != null ? concurrency : 0);
        Map<String, Object> body = new HashMap<>();
        body.put("jobId", jobId);
        body.put("status", "running");
        return ResponseEntity.ok(body);
    }

    @GetMapping("/hit-defects/jobs/{jobId}")
    public ResponseEntity<Map<String, Object>> getHitDefectsJob(@PathVariable Long jobId) {
        return ResponseEntity.ok(aiAuditBatchJobService.getJobStatus(jobId));
    }

    @PostMapping("/hit-defects/jobs/{jobId}/cancel")
    public ResponseEntity<Map<String, Object>> cancelHitDefectsJob(@PathVariable Long jobId) {
        aiAuditBatchJobService.requestCancel(jobId);
        Map<String, Object> body = new HashMap<>();
        body.put("jobId", jobId);
        body.put("status", "cancel_requested");
        return ResponseEntity.ok(body);
    }

    private void runHitDefectsJobSubscribe(Long jobId, SseEmitter emitter, String sessionId,
                                           java.util.concurrent.atomic.AtomicBoolean cancelled) {
        defectAuditExecutor.submit(() -> {
            try {
                aiAuditBatchJobService.subscribeProgress(jobId, emitter, cancelled);
            } catch (Exception e) {
                logger.error("job subscribe failed jobId={}: {}", jobId, e.getMessage());
                try {
                    Map<String, Object> errorData = ErrorResponses.toHttpBody(
                            ErrorCode.INTERNAL_ERROR, e.getMessage(), null);
                    emitter.send(SseEmitter.event().name("error").data(errorData));
                    emitter.complete();
                } catch (Exception ignored) {
                }
            } finally {
                runtimeCache.getProcessingFlags().remove(sessionId);
                runtimeCache.evictSessionQueues(java.util.Collections.singletonList(sessionId));
                runtimeCache.getResponseQueue().remove(sessionId);
            }
        });
    }

    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    @GetMapping("/chat-queue")
    public ResponseEntity<List<Map<String, Object>>> getChatQueue(@RequestParam String sessionId) {
        List<Map<String, Object>> queue = runtimeCache.getResponseQueue().getOrDefault(sessionId, new ArrayList<>());
        return ResponseEntity.ok(queue);
    }

    @PostMapping("/chat-queue/clear")
    public ResponseEntity<Map<String, Object>> clearQueue(@RequestParam String sessionId) {
        runtimeCache.getResponseQueue().remove(sessionId);
        runtimeCache.getProcessingFlags().remove(sessionId);
        runtimeCache.evictSessionQueues(java.util.Collections.singletonList(sessionId));
        Map<String, Object> result = new HashMap<>();
        result.put("status", "cleared");
        return ResponseEntity.ok(result);
    }

    private void addToQueue(String sessionId, Map<String, Object> data) {
        List<Map<String, Object>> queue = runtimeCache.getResponseQueue().get(sessionId);
        if (queue != null) {
            queue.add(data);
        }
    }

    private void sendSseEvent(SseEmitter emitter, String eventName, Map<String, Object> data) {
        try {
            emitter.send(SseEmitter.event().name(eventName).data(data));
        } catch (Exception e) {
            logger.error("Error sending SSE event: {}", e.getMessage());
        }
    }

    private static List<Long> normalizeDefectIds(List<Long> defectIds) {
        if (defectIds == null || defectIds.isEmpty()) {
            return Collections.emptyList();
        }
        return defectIds.stream()
                .filter(Objects::nonNull)
                .filter(id -> id > 0)
                .distinct()
                .collect(Collectors.toList());
    }

    private String readEnvValue(String key, String defaultValue) {
        try {
            EnvVariable env = envVariableRepository.findByVarName(key).orElse(null);
            if (env != null && env.isEnabled() && env.getVarValue() != null && !env.getVarValue().trim().isEmpty()) {
                return env.getVarValue().trim();
            }
        } catch (Exception e) {
            logger.warn("读取环境变量失败 key={} err={}", key, e.getMessage());
        }
        return defaultValue;
    }

    /**
     * 流式调用 Dify 并实时将 thinking/answer token 推送给前端 SSE。
     * 使用 CountDownLatch 等待异步流完成后再返回，以保证多缺陷串行处理。
     *
     * @param userKey       会话 key（userId 或 sessionId），用于 Dify userId 字段
     * @param fullAnswerOut 出参，用于接收 AI 完整回答文本（可传 null 忽略）
     * @return 最终 conversationId
     */
    private String sendMessageWithStream(SseEmitter emitter, String sessionId, String userKey,
                                         String conversationId,
                                         String Type, String Slink, String Stack, String code,
                                         String[] fullAnswerOut,
                                         Long projectId,
                                         AiChatSession chatSession,
                                         String scene) {
        try {
            String prompt = buildPrompt(Type, Slink, Stack, code);
            Map<String, Object> inputs = buildChatInputs(scene);
            persistChatMessage(chatSession, "user", "prompt", prompt, null);

            logger.info("===== 流式发送给 Dify ===== userKey={} conversationId={}", userKey, conversationId);
            logDifyInputMeta("hit-defects", inputs);

            // 1. 通知前端：新缺陷分析开始（清空上一条 streaming 状态）
            Map<String, Object> startData = new HashMap<>();
            startData.put("event", "thinking_start");
            emitter.send(SseEmitter.event().name("message").data(startData));

            final String[] resultConvId = {conversationId};
            // 累积 AI 完整回答（供调用方解析 is_vulnerable 等字段）
            final StringBuilder fullAnswerBuilder = new StringBuilder();
            final String[] lastDefectEventFingerprint = {""};
            java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);

            projectDifyWorkflowService.resolveStreamClient(projectId).sendStreamingMessage(
                prompt, inputs, userKey, conversationId,
                event -> {
                    try {
                        // 2. 把每个 thinking / answer token 实时推送给前端
                        String thinking = event.getThinking();
                        String answer   = event.getAnswer();
                        String msg      = event.getMessage();
                        boolean workflowFailed =
                                event.getEventType() != null
                                        && "workflow_finished".equalsIgnoreCase(event.getEventType())
                                        && DifyStreamClient.isWorkflowFailureMessage(msg);
                        if (workflowFailed) {
                            Map<String, Object> d = ErrorResponses.toHttpBody(
                                    ErrorCode.AUDIT_WORKFLOW_FAILED, msg, null);
                            d.put("event", "error");
                            d.put("thinking", "");
                            d.put("answer", msg);
                            emitter.send(SseEmitter.event().name("message").data(d));
                            // 记入 answer 出参，供 complete 时识别为失败
                            fullAnswerBuilder.setLength(0);
                            fullAnswerBuilder.append(msg);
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
                        String eventFingerprint = String.join("||",
                                String.valueOf(event.getEventType()),
                                String.valueOf(thinking),
                                String.valueOf(answerChunk),
                                String.valueOf(event.getConversationId()));
                        if (Objects.equals(lastDefectEventFingerprint[0], eventFingerprint)) {
                            return;
                        }
                        lastDefectEventFingerprint[0] = eventFingerprint;

                        if (thinking != null && !thinking.isEmpty()) {
                            Map<String, Object> d = new HashMap<>();
                            d.put("event", "message");
                            d.put("thinking", thinking);
                            d.put("answer", "");
                            emitter.send(SseEmitter.event().name("message").data(d));
                        }

                        if (answerChunk != null) {
                            // 实时累积完整回答
                            fullAnswerBuilder.append(answerChunk);
                            Map<String, Object> d = new HashMap<>();
                            d.put("event", "message");
                            d.put("thinking", "");
                            d.put("answer", answerChunk);
                            emitter.send(SseEmitter.event().name("message").data(d));
                        }
                    } catch (Exception e) {
                        logger.error("SSE token 推送失败: {}", e.getMessage());
                    }
                },
                finalConvId -> {
                    // 3. 流结束：持久化 conversationId，通知前端当前消息完成
                    if (finalConvId != null && !finalConvId.isEmpty()) {
                        resultConvId[0] = finalConvId;
                        logger.info("getHitDefects 获取到 conversationId={}", finalConvId);
                    }
                    String built = fullAnswerBuilder.toString();
                    if (DifyStreamClient.isWorkflowFailureMessage(built)) {
                        String readable = DifyStreamClient.humanizeModelError(built);
                        if (fullAnswerOut != null) {
                            fullAnswerOut[0] = "";
                        }
                        persistChatMessage(chatSession, "assistant", "error", readable, null);
                    } else {
                        if (fullAnswerOut != null) {
                            fullAnswerOut[0] = built;
                        }
                        persistChatMessage(chatSession, "assistant", "response", built, null);
                    }
                    if (resultConvId[0] != null && !resultConvId[0].isEmpty()) {
                        chatSession.setConversationId(resultConvId[0]);
                    }
                    chatSession.setLastMessageAt(new Date());
                    aiChatSessionRepository.save(chatSession);
                    try {
                        Map<String, Object> completeData = new HashMap<>();
                        completeData.put("event", "message_complete");
                        emitter.send(SseEmitter.event().name("message").data(completeData));
                    } catch (Exception e) {
                        logger.error("SSE message_complete 推送失败: {}", e.getMessage());
                    }
                    latch.countDown();
                },
                error -> {
                    String readable = DifyStreamClient.humanizeModelError(error);
                    logger.error("Dify 流式错误: {}", readable);
                    // 出错时也写入出参（避免外部等到 null）
                    if (fullAnswerOut != null) {
                        fullAnswerOut[0] = fullAnswerBuilder.toString();
                    }
                    persistChatMessage(chatSession, "assistant", "error", readable, null);
                    chatSession.setLastMessageAt(new Date());
                    aiChatSessionRepository.save(chatSession);
                    try {
                        Map<String, Object> errData = ErrorResponses.toHttpBody(
                                ErrorCode.AUDIT_MODEL_REQUEST_FAILED, readable, null);
                        errData.put("event", "error");
                        errData.put("thinking", "");
                        errData.put("answer", "分析出错: " + readable);
                        emitter.send(SseEmitter.event().name("message").data(errData));
                        Map<String, Object> completData = new HashMap<>();
                        completData.put("event", "message_complete");
                        emitter.send(SseEmitter.event().name("message").data(completData));
                    } catch (Exception e) {
                        logger.error("SSE 错误事件推送失败: {}", e.getMessage());
                    }
                    latch.countDown();
                }
            );

            // 等待流结束（最长 120 秒）
            latch.await(120, java.util.concurrent.TimeUnit.SECONDS);
            return resultConvId[0];

        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            logger.error("等待 Dify 流式响应被中断");
            return conversationId;
        } catch (Exception e) {
            logger.error("sendMessageWithStream 失败: {}", e.getMessage());
            return conversationId;
        }
    }

    @PostMapping("/test-dify")
    public ResponseEntity<Map<String, Object>> testDify(@RequestBody Map<String, String> request) {
        logger.info("Received request to test Dify");

        try {
            String type = request.getOrDefault("type", "SQL注入");
            String slink = request.getOrDefault("slink", "PreparedStatement.execute()");
            String stack = request.getOrDefault("stack", "api.java→userService.java→dbUtils.java:25");
            String code = request.getOrDefault("code", "String sql = \"SELECT * FROM users WHERE id = \" + userId; PreparedStatement stmt = conn.prepareStatement(sql); stmt.execute();");

            sendMessage(type, slink, stack, code);

            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.TEST_DIFY, AiAuditLogEventType.STATUS_SUCCESS)
                    .operator(LogUtils.resolveUsername())
                    .detail("type", type));

            Map<String, Object> response = new HashMap<>();
            response.put("status", "success");
            response.put("message", "Message sent to Dify successfully");
            return ResponseEntity.ok(response);
        } catch (Exception e) {
            logger.error("Failed to test Dify: {}", e.getMessage());
            aiAuditLogService.record(AiAuditLogRecord.of(
                            AiAuditLogEventType.TEST_DIFY, AiAuditLogEventType.STATUS_FAILED)
                    .operator(LogUtils.resolveUsername())
                    .error("test_dify_failed", e.getMessage()));
            Map<String, Object> response = ErrorResponses.toHttpBody(
                    ErrorCode.BAD_GATEWAY, "Failed to send message to Dify: " + e.getMessage(), null);
            return ResponseEntity.status(ErrorCode.BAD_GATEWAY.getHttpStatus()).body(response);
        }
    }

    @GetMapping(value = "/stream-chat", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter streamChat(@RequestParam String type,
                                  @RequestParam String slink,
                                  @RequestParam String stack,
                                  @RequestParam String code,
                                  @RequestParam(required = false) String userId,
                                  @RequestParam(required = false) Long systemId,
                                  @RequestParam(required = false) Long projectId) {
        SseEmitter emitter = new SseEmitter(Long.MAX_VALUE);
        final ScheduledFuture<?> streamHbTask = startHeartbeat(emitter, "stream-chat");
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.STREAM_CHAT, AiAuditLogEventType.STATUS_RUNNING)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .systemId(systemId)
                .scene(AiAuditRuntimeCacheService.SCENE_STREAM_CHAT)
                .detail("type", type)
                .detail("promptChars", code != null ? code.length() : 0));
        emitter.onCompletion(() -> stopHeartbeat(streamHbTask));
        emitter.onTimeout(() -> stopHeartbeat(streamHbTask));
        emitter.onError((ex) -> stopHeartbeat(streamHbTask));

        // 以 projectId 为会话键，一个项目一个 session
        final String resolvedUserId = projectId != null && projectId > 0
                ? "project-" + projectId
                : (userId != null && !userId.isEmpty() ? userId : "audit-user");
        // 与主聊天共用同一会话，避免 stream-chat 与 chat 分裂成两个 conversation
        final String sharedChatScene = AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
        AiChatSession streamSession = resolveOrCreateChatSession(resolvedUserId, systemId, projectId, sharedChatScene);
        String existingConvId = streamSession.getConversationId();
        if (existingConvId == null || existingConvId.isEmpty()) {
            AiAuditRuntimeCacheService.ConvEntry existingEntry = runtimeCache.getConversationIds().get(AiAuditRuntimeCacheService.projectConvKey(scopeId(projectId), sharedChatScene));
            existingConvId = existingEntry != null ? existingEntry.id : null;
        }
        final String finalExistingConvId = existingConvId;

        try {
            String prompt = buildPrompt(type, slink, stack, code);
            Map<String, Object> inputs = buildChatInputs(AiAuditRuntimeCacheService.SCENE_STREAM_CHAT);
            persistChatMessage(streamSession, "user", "prompt", prompt, null);
            final StringBuilder streamAnswerBuilder = new StringBuilder();
            final String[] workflowFailureMessage = {null};

            logger.info("========== 发送给 Dify 的内容 ==========");
            logger.info("Type: {}", type);
            logger.info("Slink: {}", slink);
            logger.info("Stack: {}", stack);
            logger.info("Code: {}", code);
            logger.info("UserId: {}", resolvedUserId);
            logger.info("ConversationId: {}", finalExistingConvId);
            logDifyInputMeta("stream-chat", inputs);
            logger.info("==========================================");
            final String[] lastStreamChatFingerprint = {""};

            projectDifyWorkflowService.resolveStreamClient(projectId).sendStreamingMessage(
                prompt,
                inputs,
                resolvedUserId,
                finalExistingConvId,
                event -> {
                    try {
                        String fingerprint = String.join("||",
                                String.valueOf(event.getEventType()),
                                String.valueOf(event.getThinking()),
                                String.valueOf(event.getAnswer()),
                                String.valueOf(event.getMessage()),
                                String.valueOf(event.getConversationId()));
                        if (Objects.equals(lastStreamChatFingerprint[0], fingerprint)) {
                            return;
                        }
                        lastStreamChatFingerprint[0] = fingerprint;

                        boolean workflowFailed =
                                event.getEventType() != null
                                        && "workflow_finished".equalsIgnoreCase(event.getEventType())
                                        && DifyStreamClient.isWorkflowFailureMessage(event.getMessage());
                        if (workflowFailed) {
                            workflowFailureMessage[0] = event.getMessage();
                            logger.error("stream-chat Dify工作流失败: {}", event.getMessage());
                            Map<String, Object> errData = ErrorResponses.toHttpBody(
                                    ErrorCode.AUDIT_WORKFLOW_FAILED, event.getMessage(), null);
                            errData.put("event", "error");
                            errData.put("thinking", "");
                            errData.put("answer", event.getMessage());
                            errData.put("fullAnswer", event.getMessage());
                            emitter.send(SseEmitter.event().name("message").data(errData));
                            return;
                        }

                        Map<String, Object> eventData = new HashMap<>();
                        eventData.put("event", event.getEventType());
                        eventData.put("thinking", event.getThinking());
                        eventData.put("answer", event.getAnswer());
                        eventData.put("message", event.getMessage());
                        String answerChunk = null;
                        if (event.getAnswer() != null && !event.getAnswer().isEmpty()
                                && !DifyStreamClient.isWorkflowControlEvent(event.getAnswer())) {
                            answerChunk = event.getAnswer();
                        } else if (event.getMessage() != null && !event.getMessage().isEmpty()
                                && !DifyStreamClient.isWorkflowControlEvent(event.getMessage())
                                && !DifyStreamClient.isWorkflowFailureMessage(event.getMessage())) {
                            answerChunk = event.getMessage();
                        }
                        if (answerChunk != null && !answerChunk.isEmpty()) {
                            streamAnswerBuilder.append(answerChunk);
                        }
                        emitter.send(SseEmitter.event()
                            .name("message")
                            .data(eventData));
                    } catch (Exception e) {
                        logger.error("Error sending SSE event: {}", e.getMessage());
                    }
                },
                finalConvId -> {
                    // 流结束时持久化会话 ID，供下次请求复用
                    try {
                        if (finalConvId != null && !finalConvId.isEmpty()) {
                            runtimeCache.getConversationIds().put(AiAuditRuntimeCacheService.projectConvKey(scopeId(projectId), sharedChatScene), new AiAuditRuntimeCacheService.ConvEntry(finalConvId));
                            streamSession.setConversationId(finalConvId);
                            logger.info("stream-chat 保存 conversationId={} projectId={}", finalConvId, projectId);
                        }
                        if (workflowFailureMessage[0] != null) {
                            persistAssistantOutcome(streamSession, null, workflowFailureMessage[0]);
                        } else {
                            persistAssistantOutcome(streamSession, streamAnswerBuilder.toString(), null);
                        }
                        streamSession.setLastMessageAt(new Date());
                        aiChatSessionRepository.save(streamSession);
                        Map<String, Object> completeData = new HashMap<>();
                        completeData.put("status", "complete");
                        emitter.send(SseEmitter.event()
                            .name("complete")
                            .data(completeData));
                        emitter.complete();
                    } catch (Exception e) {
                        logger.error("Error completing SSE: {}", e.getMessage());
                    }
                },
                error -> {
                    logger.error("Dify stream error: {}", error);
                    try {
                        String readable = DifyStreamClient.humanizeModelError(error);
                        persistChatMessage(streamSession, "assistant", "error", readable, null);
                        streamSession.setLastMessageAt(new Date());
                        aiChatSessionRepository.save(streamSession);
                        sendModelErrorAsMessage(emitter, readable);
                        Map<String, Object> completeData = new HashMap<>();
                        completeData.put("status", "complete");
                        emitter.send(SseEmitter.event().name("complete").data(completeData));
                        emitter.complete();
                    } catch (Exception e) {
                        logger.error("Error sending error event: {}", e.getMessage());
                        emitter.completeWithError(e);
                    }
                }
            );
        } catch (Exception e) {
            logger.error("Failed to start streaming: {}", e.getMessage());
            try {
                sendModelErrorAsMessage(emitter, e.getMessage());
                Map<String, Object> completeData = new HashMap<>();
                completeData.put("status", "complete");
                emitter.send(SseEmitter.event().name("complete").data(completeData));
                emitter.complete();
            } catch (Exception ex) {
                emitter.completeWithError(e);
            }
        }

        return emitter;
    }

    @GetMapping(value = "/chat", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter chat(@RequestParam String message,
                           @RequestParam(required = false) String userId,
                           @RequestParam(required = false) String requestId,
                           @RequestParam(required = false) String conversationId,
                           @RequestParam(required = false) Long systemId,
                           @RequestParam(required = false) Long projectId) {
        SseEmitter emitter = new SseEmitter(Long.MAX_VALUE);

        // 以 projectId 为会话键，一个项目一个 session
        final String chatUserId = projectId != null && projectId > 0
                ? "project-" + projectId
                : (userId != null && !userId.isEmpty() ? userId : "chat-user");

        AiChatSession chatSession = resolveOrCreateChatSession(chatUserId, systemId, projectId, AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT);
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.CHAT_REQUEST, AiAuditLogEventType.STATUS_RUNNING)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .systemId(systemId)
                .sessionId(chatSession.getId() != null ? String.valueOf(chatSession.getId()) : null)
                .scene(AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT)
                .detail("messageChars", message != null ? message.length() : 0));
        // DB会话优先：以当前系统/项目的持久会话 conversationId 为准，前端传入仅作首次兜底
        String resolvedConversationId = chatSession.getConversationId();
        if ((resolvedConversationId == null || resolvedConversationId.isEmpty()) && conversationId != null && !conversationId.isEmpty()) {
            resolvedConversationId = conversationId;
        }
        final String finalConversationId = resolvedConversationId;
        final String chatRequestKey = buildChatRequestKey(chatUserId, scopeId(systemId), scopeId(projectId), requestId);
        if (isDuplicateChatRequest(chatRequestKey)) {
            completeDuplicateRequest(emitter, "请求已在处理中或刚完成，已忽略重复提交");
            return emitter;
        }
        markChatRequestStarted(chatRequestKey);
        final ScheduledFuture<?> heartbeatTask = startHeartbeat(emitter, "chat");
        emitter.onCompletion(() -> { stopHeartbeat(heartbeatTask); markChatRequestFinished(chatRequestKey); });
        emitter.onTimeout(() -> { stopHeartbeat(heartbeatTask); markChatRequestFinished(chatRequestKey); });
        emitter.onError((ex) -> { stopHeartbeat(heartbeatTask); markChatRequestFinished(chatRequestKey); });

        // 用户消息在发起Dify请求前即入库，防止客户端断连导致数据丢失
        persistChatMessage(chatSession, "user", "prompt", message, null);

        try {
            logger.info("========== 通用对话 ==========");
            logger.info("Message: {}", message);
            logger.info("UserId: {}", chatUserId);
            logger.info("ConversationId: {}", finalConversationId);
            logger.info("==========================================");

            // ① 立即推送"等待响应"提示，让前端感知请求已到达
            Map<String, Object> waitingData = new HashMap<>();
            waitingData.put("event", "thinking");
            waitingData.put("thinking", "正在等待 AI 响应...");
            waitingData.put("answer", "");
            waitingData.put("conversation_id", finalConversationId);
            emitter.send(SseEmitter.event().name("message").data(waitingData));

            // ② 发起流式请求（在独立线程中执行，不阻塞 SSE 连接）
            // 在后端聚合完整回答，解决前端因事件遗漏导致内容截断的问题
            final StringBuilder fullAnswerBuilder = new StringBuilder();
            final String[] lastEventFingerprint = {""};
            final String[] lastSentFullAnswer = {""};
            final StringBuilder pendingAnswerChunk = new StringBuilder();
            final long[] lastChunkEmitAt = {0L};
            final String[] workflowFailureMessage = {null};
            Map<String, Object> inputs = buildChatInputs(AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT);
            logDifyInputMeta("chat", inputs);

            projectDifyWorkflowService.resolveStreamClient(projectId).sendStreamingMessage(
                message,
                inputs,
                chatUserId,
                finalConversationId,
                event -> {
                    try {
                        Map<String, Object> eventData = new HashMap<>();
                        eventData.put("event", event.getEventType());
                        eventData.put("thinking", event.getThinking());
                        eventData.put("message", event.getMessage());

                        // 工作流失败：记录可读错误，不把失败文案拼进正常回答
                        boolean forceEmitFailedWorkflowEvent =
                                event.getEventType() != null
                                        && "workflow_finished".equalsIgnoreCase(event.getEventType())
                                        && DifyStreamClient.isWorkflowFailureMessage(event.getMessage());
                        if (forceEmitFailedWorkflowEvent) {
                            workflowFailureMessage[0] = event.getMessage();
                            logger.error("Dify工作流结束且失败: {}", event.getMessage());
                            Map<String, Object> failBody = ErrorResponses.toHttpBody(
                                    ErrorCode.AUDIT_WORKFLOW_FAILED, event.getMessage(), null);
                            eventData.putAll(failBody);
                            eventData.put("event", "error");
                            eventData.put("answer", event.getMessage());
                            eventData.put("fullAnswer", event.getMessage());
                            if (event.getConversationId() != null) {
                                eventData.put("conversation_id", event.getConversationId());
                            }
                            emitter.send(SseEmitter.event().name("message").data(eventData));
                            return;
                        }

                        // 累积完整回答，每次都把聚合后的全量文本一起发给前端
                        // 前端用 fullAnswer 直接替换内容，避免增量追加时遗漏 chunk
                        String chunk = event.getAnswer();
                        if (chunk != null && !chunk.isEmpty()
                                && !DifyStreamClient.isWorkflowControlEvent(chunk)) {
                            fullAnswerBuilder.append(chunk);
                            pendingAnswerChunk.append(chunk);
                        }
                        String fullAnswer = fullAnswerBuilder.toString();
                        String emitChunk = null;
                        long now = System.currentTimeMillis();
                        boolean isFinalEvent = "message_end".equalsIgnoreCase(event.getEventType())
                                || "workflow_finished".equalsIgnoreCase(event.getEventType());
                        boolean endsWithPunctuation = pendingAnswerChunk.length() > 0
                                && isPunctuationChar(pendingAnswerChunk.charAt(pendingAnswerChunk.length() - 1));
                        if (pendingAnswerChunk.length() > 0
                                && (now - lastChunkEmitAt[0] >= 45
                                || pendingAnswerChunk.length() >= 64
                                || endsWithPunctuation
                                || isFinalEvent)) {
                            emitChunk = pendingAnswerChunk.toString();
                            pendingAnswerChunk.setLength(0);
                            lastChunkEmitAt[0] = now;
                        }
                        eventData.put("answer", emitChunk); // 批量后的增量 chunk，避免逐字抖动
                        if (fullAnswer != null && !fullAnswer.isEmpty()) {
                            eventData.put("fullAnswer", fullAnswer); // 仅在有内容时下发，避免前端被空串覆盖
                        }

                        // 将 conversation_id 透传给前端，便于多轮对话
                        if (event.getConversationId() != null) {
                            eventData.put("conversation_id", event.getConversationId());
                        }

                        // 后端去重：仅当事件有可见内容增量时下发，忽略 node_started/node_finished 等空事件。
                        String fingerprint = String.join("||",
                                String.valueOf(event.getEventType()),
                                String.valueOf(event.getThinking()),
                                String.valueOf(emitChunk),
                                String.valueOf(event.getMessage()),
                                String.valueOf(event.getConversationId()),
                                fullAnswer
                        );
                        boolean hasDeltaText = (emitChunk != null && !emitChunk.isEmpty())
                                || (event.getThinking() != null && !event.getThinking().isEmpty())
                                || (event.getMessage() != null && !event.getMessage().isEmpty());
                        boolean fullAnswerChanged = !Objects.equals(lastSentFullAnswer[0], fullAnswer);
                        if (!hasDeltaText && !fullAnswerChanged) {
                            return;
                        }
                        lastEventFingerprint[0] = fingerprint;
                        lastSentFullAnswer[0] = fullAnswer;

                        emitter.send(SseEmitter.event()
                            .name("message")
                            .data(eventData));
                    } catch (Exception e) {
                        logger.error("SSE 推送事件失败: {}", e.getMessage());
                    }
                },
                finalConvId -> {
                    // ③ 流结束：持久化 conversation_id 并通知前端
                    // 统一使用 chatUserId 作为 key，与 getHitDefects/streamChat 共用同一会话
                    try {
                        if (pendingAnswerChunk.length() > 0 && workflowFailureMessage[0] == null) {
                            Map<String, Object> flushEvent = new HashMap<>();
                            flushEvent.put("event", "message");
                            flushEvent.put("thinking", "");
                            flushEvent.put("message", "");
                            flushEvent.put("answer", pendingAnswerChunk.toString());
                            flushEvent.put("fullAnswer", fullAnswerBuilder.toString());
                            emitter.send(SseEmitter.event().name("message").data(flushEvent));
                            pendingAnswerChunk.setLength(0);
                        }
                        if (finalConvId != null && !finalConvId.isEmpty()) {
                            runtimeCache.getConversationIds().put(AiAuditRuntimeCacheService.projectConvKey(scopeId(projectId), AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT), new AiAuditRuntimeCacheService.ConvEntry(finalConvId));
                            chatSession.setConversationId(finalConvId);
                            logger.info("保存 chat conversationId={} projectId={}", finalConvId, projectId);
                        }
                        // 工作流失败优先落库真实原因；错误已在事件回调中推送，此处不再重复 send
                        if (workflowFailureMessage[0] != null) {
                            persistAssistantOutcome(chatSession, null, workflowFailureMessage[0]);
                        } else {
                            persistAssistantOutcome(chatSession, fullAnswerBuilder.toString(), null);
                        }
                        chatSession.setLastMessageAt(new Date());
                        aiChatSessionRepository.save(chatSession);
                        Map<String, Object> completeData = new HashMap<>();
                        completeData.put("status", "complete");
                        if (finalConvId != null) {
                            completeData.put("conversation_id", finalConvId);
                        }
                        emitter.send(SseEmitter.event().name("complete").data(completeData));
                        emitter.complete();
                    } catch (Exception e) {
                        logger.error("SSE complete 推送失败: {}", e.getMessage());
                    } finally {
                        stopHeartbeat(heartbeatTask);
                        markChatRequestFinished(chatRequestKey);
                    }
                },
                error -> {
                    logger.error("Dify 流式错误: {}", error);
                    try {
                        String readable = DifyStreamClient.humanizeModelError(error);
                        // 用户消息已在发起请求前入库
                        persistChatMessage(chatSession, "assistant", "error", readable, null);
                        chatSession.setLastMessageAt(new Date());
                        aiChatSessionRepository.save(chatSession);
                        sendModelErrorAsMessage(emitter, readable);
                        Map<String, Object> completeData = new HashMap<>();
                        completeData.put("status", "complete");
                        if (finalConversationId != null) {
                            completeData.put("conversation_id", finalConversationId);
                        }
                        emitter.send(SseEmitter.event().name("complete").data(completeData));
                        emitter.complete();
                    } catch (Exception e) {
                        logger.error("SSE 错误事件推送失败: {}", e.getMessage());
                        emitter.completeWithError(e);
                    } finally {
                        stopHeartbeat(heartbeatTask);
                        markChatRequestFinished(chatRequestKey);
                    }
                }
            );
        } catch (Exception e) {
            logger.error("启动 chat 流式会话失败: {}", e.getMessage());
            try {
                String errMsg = e.getMessage() != null ? e.getMessage() : "启动 AI 会话失败";
                persistAssistantOutcome(chatSession, null, errMsg);
                chatSession.setLastMessageAt(new Date());
                aiChatSessionRepository.save(chatSession);
                sendModelErrorAsMessage(emitter, errMsg);
                Map<String, Object> completeData = new HashMap<>();
                completeData.put("status", "complete");
                if (finalConversationId != null) {
                    completeData.put("conversation_id", finalConversationId);
                }
                emitter.send(SseEmitter.event().name("complete").data(completeData));
                emitter.complete();
            } catch (Exception ex) {
                emitter.completeWithError(e);
            }
            stopHeartbeat(heartbeatTask);
            markChatRequestFinished(chatRequestKey);
        }

        return emitter;
    }

    private ScheduledFuture<?> startHeartbeat(SseEmitter emitter, String scope) {
        return heartbeatScheduler.scheduleAtFixedRate(() -> {
            try {
                Map<String, Object> hb = new HashMap<>();
                hb.put("event", "heartbeat");
                hb.put("scope", scope);
                hb.put("ts", System.currentTimeMillis());
                emitter.send(SseEmitter.event().name("heartbeat").data(hb));
            } catch (Exception ignored) {
            }
        }, 15, 15, java.util.concurrent.TimeUnit.SECONDS);
    }

    private void stopHeartbeat(ScheduledFuture<?> task) {
        if (task != null && !task.isCancelled()) {
            task.cancel(true);
        }
    }

    private String buildChatRequestKey(String userId, long systemId, long projectId, String requestId) {
        if (requestId == null || requestId.trim().isEmpty()) {
            return "";
        }
        return userId + "|" + systemId + "|" + projectId + "|" + requestId.trim();
    }

    private boolean isDuplicateChatRequest(String requestKey) {
        if (requestKey == null || requestKey.isEmpty()) return false;
        long now = System.currentTimeMillis();
        // 先检查 runtimeCache.getRecentChatRequests()（已完成），避免误写 inFlight
        Long doneAt = runtimeCache.getRecentChatRequests().get(requestKey);
        if (doneAt != null && now - doneAt < CHAT_REQUEST_DEDUP_TTL_MS) return true;
        // putIfAbsent 原子完成"检查+写入"，消除并发漏检
        Long existing = runtimeCache.getInFlightChatRequests().putIfAbsent(requestKey, now);
        if (existing != null && now - existing < CHAT_REQUEST_DEDUP_TTL_MS) return true;
        // putIfAbsent 成功写入即标记已启动，无需额外调 markChatRequestStarted
        cleanupExpiredChatRequestMarks(now);
        return false;
    }

    private void markChatRequestStarted(String requestKey) {
        // isDuplicateChatRequest 通过 putIfAbsent 已完成原子写入，此处仅做清理
        if (requestKey == null || requestKey.isEmpty()) return;
        cleanupExpiredChatRequestMarks(System.currentTimeMillis());
    }

    private void markChatRequestFinished(String requestKey) {
        if (requestKey == null || requestKey.isEmpty()) return;
        long now = System.currentTimeMillis();
        runtimeCache.getInFlightChatRequests().remove(requestKey);
        runtimeCache.getRecentChatRequests().put(requestKey, now);
        cleanupExpiredChatRequestMarks(now);
    }

    private void cleanupExpiredChatRequestMarks(long now) {
        final long expireBefore = now - CHAT_REQUEST_DEDUP_TTL_MS;
        runtimeCache.getInFlightChatRequests().entrySet().removeIf(e -> e.getValue() < expireBefore);
        runtimeCache.getRecentChatRequests().entrySet().removeIf(e -> e.getValue() < expireBefore);
    }

    private void completeDuplicateRequest(SseEmitter emitter, String message) {
        try {
            Map<String, Object> eventData = new HashMap<>();
            eventData.put("event", "message");
            eventData.put("answer", message);
            eventData.put("message", message);
            emitter.send(SseEmitter.event().name("message").data(eventData));
            Map<String, Object> completeData = new HashMap<>();
            completeData.put("status", "complete");
            emitter.send(SseEmitter.event().name("complete").data(completeData));
            emitter.complete();
        } catch (Exception e) {
            emitter.completeWithError(e);
        }
    }

    @GetMapping("/chat/history")
    public ResponseEntity<Map<String, Object>> getChatHistory(@RequestParam(required = false) String userId,
                                                              @RequestParam(required = false) Long systemId,
                                                              @RequestParam(required = false) Long projectId,
                                                              @RequestParam(required = false) String scene,
                                                              @RequestParam(required = false) Long pathId,
                                                              @RequestParam(required = false) String pathKeyHash) {
        String chatUserId = projectId != null && projectId > 0
                ? "project-" + projectId
                : (userId != null && !userId.isEmpty() ? userId : "chat-user");
        Map<String, Object> result = new HashMap<>();
        String resolvedScene = resolvePathHistoryScene(normalizeScene(scene), pathId, pathKeyHash);
        List<AiChatSession> sessions = resolveHistorySessions(chatUserId, systemId, projectId, resolvedScene);
        if (sessions.isEmpty()) {
            result.put("conversationId", null);
            result.put("messages", Collections.emptyList());
            result.put("scene", resolvedScene);
            return ResponseEntity.ok(result);
        }

        List<AiChatMessage> records = new ArrayList<>();
        String conversationId = null;
        String sceneValue = resolvedScene;
        if ("all".equals(resolvedScene)
                || AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(resolvedScene)
                || isDefectLevelScene(resolvedScene)) {
            for (AiChatSession s : sessions) {
                records.addAll(aiChatMessageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(s.getId()));
            }
            records.sort((a, b) -> {
                int cmp = a.getMessageTime().compareTo(b.getMessageTime());
                if (cmp != 0) return cmp;
                return a.getId().compareTo(b.getId());
            });
            if (!sessions.isEmpty()) {
                conversationId = sessions.get(0).getConversationId();
            }
        } else {
            AiChatSession session = sessions.get(0);
            records = aiChatMessageRepository.findBySessionIdOrderByMessageTimeAscIdAsc(session.getId());
            conversationId = session.getConversationId();
            sceneValue = session.getScene();
        }

        List<Map<String, Object>> messages = new ArrayList<>();
        for (AiChatMessage record : records) {
            Map<String, Object> row = new HashMap<>();
            row.put("id", record.getId());
            row.put("role", record.getRole());
            row.put("category", record.getCategory());
            row.put("content", record.getContent());
            row.put("thinking", record.getThinking());
            row.put("timestamp", record.getMessageTime());
            HitDefectAuditModelSnapshot modelSnapshot = readModelSnapshot(record.getModelSnapshotJson());
            if (modelSnapshot != null) {
                row.put("modelSnapshot", modelSnapshot);
            }
            messages.add(row);
        }
        result.put("conversationId", conversationId);
        result.put("scene", sceneValue);
        result.put("messages", messages);
        return ResponseEntity.ok(result);
    }

    @DeleteMapping("/chat/history")
    public ResponseEntity<Map<String, Object>> clearChatHistory(@RequestParam(required = false) String userId,
                                                                @RequestParam(required = false) Long systemId,
                                                                @RequestParam(required = false) Long projectId,
                                                                @RequestParam(required = false) String scene,
                                                                @RequestParam(required = false) Long pathId,
                                                                @RequestParam(required = false) String pathKeyHash) {
        String chatUserId = projectId != null && projectId > 0
                ? "project-" + projectId
                : ((userId != null && !userId.isEmpty()) ? userId : "chat-user");
        String resolvedScene = resolvePathHistoryScene(normalizeScene(scene), pathId, pathKeyHash);
        long pid = scopeId(projectId);
        List<AiChatSession> sessions = resolveHistorySessions(chatUserId, systemId, projectId, resolvedScene);
        int cleared = sessions.size();
        sessions.forEach(s -> aiChatSessionRepository.deleteById(s.getId()));
        if (pid > 0) {
            if ("all".equals(resolvedScene)) {
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT));
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, AiAuditRuntimeCacheService.SCENE_STREAM_CHAT));
                evictDefectAuditConversationCache(pid);
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, AiAuditRuntimeCacheService.SCENE_RAG_CHAT));
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, AiAuditRuntimeCacheService.SCENE_RAG_BUILD));
            } else if (AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(resolvedScene)) {
                evictDefectAuditConversationCache(pid);
            } else if (isDefectLevelScene(resolvedScene)) {
                // 缺陷级清除连带删除了链路级会话，内存会话缓存按该缺陷前缀一并失效
                evictDefectConversationCache(pid, resolvedScene);
            } else {
                runtimeCache.getConversationIds().remove(AiAuditRuntimeCacheService.projectConvKey(pid, resolvedScene));
            }
        }
        aiAuditLogService.record(AiAuditLogRecord.of(
                        AiAuditLogEventType.CHAT_HISTORY_CLEAR, AiAuditLogEventType.STATUS_SUCCESS)
                .operator(LogUtils.resolveUsername())
                .projectId(projectId)
                .systemId(systemId)
                .scene(resolvedScene)
                .detail("clearedSessions", cleared));
        Map<String, Object> result = new HashMap<>();
        result.put("status", "ok");
        result.put("scene", resolvedScene);
        return ResponseEntity.ok(result);
    }

    @GetMapping("/defects/{defectId}/paths")
    public ResponseEntity<Map<String, Object>> getDefectAuditPaths(@PathVariable Long defectId) {
        VulnerabilityDTO vulnerability = vulnerabilityService.getVulnerabilityById(defectId);
        List<VulnerabilityAuditPath> paths = vulnerabilityAuditPathService.materializePaths(vulnerability, false);
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("defectId", defectId);
        result.put("projectId", vulnerability.getProjectId());
        result.put("pathCount", paths.size());
        result.put("paths", vulnerabilityAuditPathService.toResponseRows(paths));
        return ResponseEntity.ok(result);
    }

    private void sendMessage(String Type, String Slink, String Stack, String code) {
        try {
            String prompt = buildPrompt(Type, Slink, Stack, code);
            Map<String, Object> inputs = buildChatInputs(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT);
            logDifyInputMeta("test-dify", inputs);
            Map<String, Object> response = difyClient.sendMessage(prompt, inputs);
            logger.info("Dify audit response: {}", response);
        } catch (Exception e) {
            logger.error("Failed to send message to Dify: {}", e.getMessage());
        }
    }

    private Map<String, Object> buildChatInputs(String scene) {
        Map<String, Object> inputs = new HashMap<>();
        String selectedModel = resolveLlmModelForScene(scene);
        if (selectedModel != null && !selectedModel.isEmpty()) {
            inputs.put(INPUT_KEY_LLM_MODEL, selectedModel);
        }
        return inputs;
    }

    private String resolveLlmModelForScene(String scene) {
        // 未来可在此扩展场景级显式覆盖，当前采用“场景配置 > Dify默认”策略。
        if (AiAuditRuntimeCacheService.SCENE_RAG_CHAT.equals(scene)
                || AiAuditRuntimeCacheService.SCENE_RAG_BUILD.equals(scene)) {
            return readEnabledEnv("DIFY_LLM_MODEL_RAG");
        }
        // 主聊天、流式聊天、缺陷审计（含 defect_audit:{id}）均走代码审计模型。
        return readEnabledEnv("DIFY_LLM_MODEL_AUDIT");
    }

    private String readEnabledEnv(String key) {
        EnvVariable var = envVariableRepository.findByVarName(key).orElse(null);
        if (var == null || !var.isEnabled() || var.getVarValue() == null) {
            return "";
        }
        return var.getVarValue().trim();
    }

    private void logDifyInputMeta(String scene, Map<String, Object> inputs) {
        String llmModel = inputs == null ? null : (String) inputs.get(INPUT_KEY_LLM_MODEL);
        logger.info("Dify请求参数 scene={} hasLlmModel={} llmModel={}",
                scene, llmModel != null && !llmModel.isEmpty(), llmModel == null ? "" : llmModel);
    }

    private void sendModelErrorAsMessage(SseEmitter emitter, String error) throws Exception {
        String safe = (error == null || error.trim().isEmpty()) ? "模型服务调用失败" : error.trim();
        safe = DifyStreamClient.humanizeModelError(safe);
        if (safe == null || safe.trim().isEmpty()) {
            safe = "模型服务调用失败";
        }
        logger.error("模型返回错误并回传前端: {}", safe);
        Map<String, Object> eventData = ErrorResponses.toHttpBody(
                ErrorCode.AUDIT_MODEL_REQUEST_FAILED, safe, null);
        eventData.put("event", "error");
        eventData.put("thinking", "");
        eventData.put("answer", safe);
        eventData.put("message", safe);
        eventData.put("fullAnswer", safe);
        emitter.send(SseEmitter.event().name("message").data(eventData));
    }

    /** 助手侧落库：有正文写 response，有错误写 error，均无则写占位 error，避免仅 user 消息悬空。 */
    private void persistAssistantOutcome(AiChatSession session, String answer, String error) {
        if (error != null && !error.trim().isEmpty()) {
            persistChatMessage(session, "assistant", "error",
                    DifyStreamClient.humanizeModelError(error.trim()), null);
        } else if (answer != null && !answer.trim().isEmpty()) {
            if (DifyStreamClient.isWorkflowFailureMessage(answer)) {
                persistChatMessage(session, "assistant", "error",
                        DifyStreamClient.humanizeModelError(answer.trim()), null);
            } else {
                persistChatMessage(session, "assistant", "response", answer.trim(), null);
            }
        } else {
            persistChatMessage(session, "assistant", "error",
                    "模型未返回有效内容。请确认 Dify 工作流已发布、所选模型供应商可用，并在 Dify 运行日志中查看详情。", null);
        }
    }

    private String buildPrompt(String Type, String Slink, String Stack, String code) {
        String template;
        try {
            EnvVariable ev = envVariableRepository.findByVarName("Audit_prompt").orElse(null);
            if (ev != null && ev.isEnabled() && StringUtils.hasText(ev.getVarValue())) {
                template = ev.getVarValue();
            } else {
                logger.warn("Audit_prompt 未配置、未启用或值为空，使用内置默认模板");
                template = AuditPromptDefaults.DEFAULT_TEMPLATE;
            }
        } catch (Exception e) {
            logger.error("读取 Audit_prompt 失败: {}", e.getMessage());
            template = AuditPromptDefaults.DEFAULT_TEMPLATE;
        }
        // 使用 String.replace() 而非 replaceAll()，避免 $ \ 在替换串中被当作正则元字符
        template = template.replace("{Type}", Type != null ? Type : "");
        template = template.replace("{Slink}", Slink != null ? Slink : "");
        template = template.replace("{Stack}", Stack != null ? Stack : "");
        template = template.replace("{Code}", code != null ? code : "");
        return template;
    }

    private AiChatSession resolveOrCreateChatSession(String userId, Long systemId, Long projectId, String scene) {
        long sid = scopeId(systemId);
        long pid = scopeId(projectId);
        // 一个项目一个 session：以 "project-{pid}" 为稳定 userId key，不依赖前端传参
        String scopedUserId = pid > 0 ? "project-" + pid : (userId != null ? userId : "anonymous");

        List<AiChatSession> existing = pid > 0
                ? aiChatSessionRepository.findActiveByProjectAndScene(pid, scene)
                : aiChatSessionRepository.findActiveByScope(scopedUserId, sid, pid, scene);

        if (!existing.isEmpty()) {
            // 多条 active session 时：保留 conversationId 最新的，其余 archived
            AiChatSession primary = existing.stream()
                    .filter(s -> s.getConversationId() != null && !s.getConversationId().isEmpty())
                    .findFirst()
                    .orElse(existing.get(0));
            if (existing.size() > 1) {
                existing.stream()
                        .filter(s -> !s.getId().equals(primary.getId()))
                        .forEach(s -> { s.setStatus("archived"); aiChatSessionRepository.save(s); });
            }
            // 迁移存量数据：统一 userId 格式
            if (!scopedUserId.equals(primary.getUserId())) {
                primary.setUserId(scopedUserId);
                aiChatSessionRepository.save(primary);
            }
            // 预热内存 map：DB conversationId → 内存，避免重启后第一次请求丢失
            String memKey = AiAuditRuntimeCacheService.projectConvKey(pid, scene);
            if (primary.getConversationId() != null && !primary.getConversationId().isEmpty()
                    && !runtimeCache.getConversationIds().containsKey(memKey)) {
                runtimeCache.getConversationIds().put(memKey, new AiAuditRuntimeCacheService.ConvEntry(primary.getConversationId()));
            }
            return primary;
        }
        AiChatSession session = new AiChatSession();
        session.setUserId(scopedUserId);
        session.setSystemId(sid);
        session.setProjectId(pid);
        session.setScene(scene);
        session.setProvider("dify");
        session.setStatus("active");
        session.setLastMessageAt(new Date());
        return aiChatSessionRepository.save(session);
    }

    private Long resolveSystemIdByProject(Long projectId) {
        if (projectId == null || projectId <= 0) {
            return 0L;
        }
        try {
            return projectRepository.findById(projectId)
                    .map(p -> p.getSystemId() == null ? 0L : p.getSystemId())
                    .orElse(0L);
        } catch (Exception e) {
            logger.warn("按项目解析 systemId 失败 projectId={}: {}", projectId, e.getMessage());
            return 0L;
        }
    }

    private List<AiChatSession> resolveHistorySessions(String chatUserId, Long systemId, Long projectId, String resolvedScene) {
        long pid = scopeId(projectId);
        if (pid > 0) {
            if ("all".equals(resolvedScene)) {
                return aiChatSessionRepository.findActiveByProject(pid);
            }
            if (AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(resolvedScene)) {
                return aiChatSessionRepository.findActiveDefectAuditSessionsByProject(pid);
            }
            if (isDefectLevelScene(resolvedScene)) {
                // 缺陷级聚合视图：审计 prompt/response 落在链路级会话，需连同 defect_audit:{id}:p:* 一并取出
                return aiChatSessionRepository.findActiveByProjectAndSceneInclusive(pid, resolvedScene);
            }
            return aiChatSessionRepository.findActiveByProjectAndScene(pid, resolvedScene);
        }
        if ("all".equals(resolvedScene)) {
            return aiChatSessionRepository.findActiveByScopeAllScenes(
                    chatUserId, scopeId(systemId), 0L);
        }
        return aiChatSessionRepository.findActiveByScope(
                chatUserId, scopeId(systemId), 0L, resolvedScene);
    }

    private String resolvePathHistoryScene(String resolvedScene, Long pathId, String pathKeyHash) {
        if (pathId != null && pathId > 0) {
            VulnerabilityAuditPath path = vulnerabilityAuditPathService.findPath(pathId);
            if (path != null) {
                return AiAuditRuntimeCacheService.defectAuditPathScene(
                        path.getVulnerabilityId(), path.getPathKeyHash());
            }
        }
        if (StringUtils.hasText(pathKeyHash)
                && resolvedScene != null
                && resolvedScene.startsWith(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX)) {
            Long defectId = parseDefectIdFromScene(resolvedScene);
            if (defectId != null) {
                return AiAuditRuntimeCacheService.defectAuditPathScene(defectId, pathKeyHash);
            }
        }
        return resolvedScene;
    }

    /** 缺陷级 scene：defect_audit:{id}（不含 ":p:{hash}" 链路段；链路级 scene 仍走精确匹配）。 */
    static boolean isDefectLevelScene(String scene) {
        return scene != null
                && scene.startsWith(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX)
                && !scene.contains(":p:");
    }

    private Long parseDefectIdFromScene(String scene) {
        if (!StringUtils.hasText(scene)
                || !scene.startsWith(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX)) {
            return null;
        }
        String raw = scene.substring(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX.length());
        int pathSep = raw.indexOf(":p:");
        if (pathSep >= 0) {
            raw = raw.substring(0, pathSep);
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private void evictDefectAuditConversationCache(long projectId) {
        evictDefectConversationCache(projectId, AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT);
    }

    /** 失效 {projectId}+{scene} 及其子 scene（scene + ":..."）的内存 Dify 会话缓存。 */
    private void evictDefectConversationCache(long projectId, String scene) {
        String prefix = AiAuditRuntimeCacheService.projectConvKey(projectId, scene);
        runtimeCache.getConversationIds().entrySet().removeIf(e ->
                e.getKey() != null && (e.getKey().equals(prefix) || e.getKey().startsWith(prefix + ":")));
    }

    private String normalizeScene(String scene) {
        if (scene == null || scene.trim().isEmpty()) return AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
        String normalized = scene.trim().toLowerCase(Locale.ROOT);
        if ("all".equals(normalized)) return "all";
        if (AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
        if (AiAuditRuntimeCacheService.SCENE_STREAM_CHAT.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_STREAM_CHAT;
        if (AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT;
        // 单漏洞会话：defect_audit:{vulnerabilityId}
        if (normalized.startsWith(AiAuditRuntimeCacheService.SCENE_DEFECT_AUDIT_PREFIX)) {
            return normalized;
        }
        if (AiAuditRuntimeCacheService.SCENE_RAG_CHAT.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_RAG_CHAT;
        if (AiAuditRuntimeCacheService.SCENE_RAG_BUILD.equals(normalized)) return AiAuditRuntimeCacheService.SCENE_RAG_BUILD;
        return AiAuditRuntimeCacheService.SCENE_AUDIT_CHAT;
    }

    private void persistChatMessage(AiChatSession session, String role, String category, String content, String thinking) {
        if (content == null || content.trim().isEmpty()) {
            return;
        }
        AiChatMessage row = new AiChatMessage();
        row.setSessionId(session.getId());
        row.setRole(role);
        row.setCategory(category);
        row.setContent(content);
        row.setThinking(thinking);
        row.setMessageTime(new Date());
        aiChatMessageRepository.save(row);
    }

    private HitDefectAuditModelSnapshot readModelSnapshot(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        try {
            return objectMapper.readValue(raw, HitDefectAuditModelSnapshot.class);
        } catch (Exception e) {
            logger.warn("解析消息模型快照失败: {}", e.getMessage());
            return null;
        }
    }

    private List<String> parseParameterTypesFromSignature(String signature) {
        List<String> paramTypes = new ArrayList<>();
        int start = signature.indexOf('(');
        int end = signature.indexOf(')');

        if (start != -1 && end != -1 && start < end) {
            String paramsPart = signature.substring(start + 1, end).trim();
            if (!paramsPart.isEmpty()) {
                String[] params = paramsPart.split(",");
                for (String param : params) {
                    param = param.trim();
                    int spaceIndex = param.indexOf(' ');
                    if (spaceIndex != -1) {
                        String paramType = param.substring(0, spaceIndex).trim();
                        paramTypes.add(paramType);
                    }
                }
            }
        }
        return paramTypes;
    }

    private String extractClassNameFromFilePath(String filePath) {
        String pathWithoutExt = filePath.replace(".java", "");
        if (pathWithoutExt.contains("src/main/java")) {
            pathWithoutExt = pathWithoutExt.substring(pathWithoutExt.indexOf("src/main/java") + "src/main/java".length());
        }
        String className = pathWithoutExt.replace('/', '.').replace('\\', '.');
        if (className.startsWith(".")) {
            className = className.substring(1);
        }
        return className;
    }

    private String generateJNISignature(String className, String methodName, List<String> paramTypes, String returnType) {
        String jniClassName = className;
        String jniReturnType = convertTypeToJNI(returnType);
        StringBuilder jniParams = new StringBuilder();
        for (String paramType : paramTypes) {
            jniParams.append(convertTypeToJNI(paramType));
        }
        return jniClassName + "." + methodName + "(" + jniParams.toString() + ")" ;
    }

    private String convertTypeToJNI(String type) {
        switch (type) {
            case "void": return "V";
            case "boolean": return "Z";
            case "byte": return "B";
            case "char": return "C";
            case "short": return "S";
            case "int": return "I";
            case "long": return "J";
            case "float": return "F";
            case "double": return "D";
            default:
                if (type.contains(".")) {
                    return "L" + type.replace('.', '/') + ";";
                } else {
                    return "L" + type + ";";
                }
        }
    }

    private String parseReturnTypeFromSignature(String signature) {
        int end = signature.indexOf('(');
        if (end != -1) {
            String returnPart = signature.substring(0, end).trim();
            int spaceIndex = returnPart.lastIndexOf(' ');
            if (spaceIndex != -1) {
                return returnPart.substring(0, spaceIndex).trim();
            }
        }
        return "void";
    }

    private boolean isPunctuationChar(char c) {
        return c == '。' || c == '，' || c == '！' || c == '？'
                || c == '；' || c == '：' || c == ',' || c == '.'
                || c == ';' || c == ':' || c == '!' || c == '?'
                || c == '\n';
    }

    @PreDestroy
    public void shutdownExecutors() {
        defectAuditExecutor.shutdown();
        heartbeatScheduler.shutdown();
    }

}
