package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.common.error.ErrorCode;

import com.codeaudit.code_audit_backend.audit.ai.engine.client.AnthropicLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.client.DashScopeLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.client.OpenAiCompatibleLlmClient;
import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.utils.StreamThinkAnswerSplitter;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentMetrics;
import com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryLedger;
import lombok.Data;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * SKILL 模式调用器：组装（历史回放 + 本轮 prompt）→ 直连 Provider 流式调用 →
 * thinking/answer 增量实时外抛 → 聚合为编排层可用的结果。
 * <p>
 * 与 DIFY 链路对齐：内联 {@code <think>} 标签经 StreamThinkAnswerSplitter 切分；
 * 限流/瞬时错误按同款退避重试；总超时断流保留部分内容。
 */
@Service
@Slf4j
public class SkillEngineInvoker {

    private final SkillEngineConfigService configService;
    private final AuditChatHistoryReplayer historyReplayer;
    private final SharedModelConfigResolver modelConfigResolver;

    @Autowired(required = false)
    private NativeAgentMetrics metrics;

    @Value("${ai.audit.llm-timeout-seconds:${ai.audit.dify-timeout-seconds:180}}")
    private int timeoutSeconds;

    /**
     * Agent 单轮墙钟帽（轮次级护栏）：turnRunner 侧对单次 completeTurn 施加的整轮
     * 墙钟上限——客户端自身的 timeoutSeconds 是「流收尾闩锁」，Provider 心跳保活
     * 挤流时可无限拖延单轮；本帽在轮运行器层强制截断。≤0=禁用（直通调用零开销）。
     */
    @Value("${ai.audit.agent-turn-timeout-seconds:300}")
    private int agentTurnTimeoutSeconds;

    @Value("${ai.audit.rate-limit-max-retries:3}")
    private int rateLimitMaxRetries;

    @Value("${ai.audit.rate-limit-retry-base-delay-seconds:20}")
    private int rateLimitRetryBaseDelaySeconds;

    /** 交互 chat 重试档位：用户在等——短退避快失败（批量沿用上面两项，长退避等吞吐）。 */
    @Value("${ai.audit.chat.retry-max:2}")
    private int chatRetryMax;

    @Value("${ai.audit.chat.retry-base-delay-seconds:3}")
    private int chatRetryBaseDelaySeconds;

    @Value("${ai.audit.chat.retry-max-delay-seconds:30}")
    private int chatRetryMaxDelaySeconds;

    /** 抖动（±50%）：防多路 chat 同步重试形成共振。 */
    @Value("${ai.audit.chat.retry-jitter:true}")
    private boolean chatRetryJitter;

    /** 限流信号监听（可选）：退避重试触发即通知——重试成功也说明已达 Provider 饱和点，供自适应并发降档。 */
    @Autowired(required = false)
    private RateLimitSignalListener rateLimitSignalListener;

    /** 交互 chat 调用闸门（可选）：chatModelScope=true 的调用经此限并发+排队超时，批量路径不受影响。 */
    @Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.ChatModelCallGate chatModelCallGate;

    /** 档位缓存（@Value 启动后不变；懒建避免构造期依赖注入顺序问题）。 */
    private volatile RetryProfile batchRetryProfile;
    private volatile RetryProfile chatRetryProfile;
    private final java.util.Random retryJitterRandom = new java.util.Random();

    /**
     * 重试档位选择：chatModelScope=true（CHAT 场景）用交互档——用户在等，短退避快失败；
     * 其余（审计/报告/批量）用批量档——吞吐优先，行为与历史版本完全一致。
     */
    RetryProfile retryProfileFor(boolean chatModelScope) {
        if (!chatModelScope) {
            if (batchRetryProfile == null) {
                batchRetryProfile = new RetryProfile(
                        rateLimitMaxRetries, rateLimitRetryBaseDelaySeconds, 120L, false);
            }
            return batchRetryProfile;
        }
        if (chatRetryProfile == null) {
            chatRetryProfile = new RetryProfile(
                    chatRetryMax, chatRetryBaseDelaySeconds, chatRetryMaxDelaySeconds, chatRetryJitter);
        }
        return chatRetryProfile;
    }

    public SkillEngineInvoker(SkillEngineConfigService configService,
                              AuditChatHistoryReplayer historyReplayer,
                              SharedModelConfigResolver modelConfigResolver) {
        this.configService = configService;
        this.historyReplayer = historyReplayer;
        this.modelConfigResolver = modelConfigResolver;
    }

    /**
     * 当前请求侧输出预留上限（skillMaxTokens；0/未配置/读取失败返回 null）。
     * 请求实际携带的 maxTokens 即输出预算——上下文治理须把它计入压缩阈值
     * （窗口 − max(预留, 输出上限)），否则压到窗口内了回答仍可能被截断。
     */
    public Integer currentCompletionCapTokens() {
        try {
            SkillEngineConfig config = configService.get();
            Integer maxTokens = config != null ? config.getSkillMaxTokens() : null;
            return maxTokens != null && maxTokens.intValue() > 0 ? maxTokens : null;
        } catch (Exception e) {
            return null; // 配置读取失败按未配置处理，不阻断治理
        }
    }

    public FrozenAuditModel freezeAuditModel(String model, String provider, String binding) {
        SkillEngineConfig configured = configService.get();
        SharedModelConfig resolved = modelConfigResolver != null
                ? modelConfigResolver.resolve(model, provider, binding) : legacyDedicatedResolve(configured);
        if (resolved == null || !resolved.isOk() || resolved.getProtocol() == null
                || configured.getSkillMaxTokens() == null || configured.getSkillMaxTokens() <= 0) {
            throw new IllegalStateException("FROZEN_MODEL_REQUIRES_VALID_CONFIG_AND_OUTPUT_CAP");
        }
        SharedModelConfig frozen = new SharedModelConfig();
        frozen.setOk(true);
        frozen.setProtocol(resolved.getProtocol());
        frozen.setProviderId(resolved.getProviderId());
        frozen.setProviderBinding(resolved.getProviderBinding());
        frozen.setModel(resolved.getModel());
        frozen.setEndpoint(resolved.getEndpoint());
        frozen.setApiKey(resolved.getApiKey());
        SkillEngineConfig parameters = new SkillEngineConfig();
        parameters.setSkillTemperature(configured.getSkillTemperature());
        parameters.setSkillMaxTokens(configured.getSkillMaxTokens());
        return new FrozenAuditModel(frozen, parameters);
    }

    public AuditLlmResult completeFrozenTurn(FrozenAuditModel frozen, List<AuditLlmMessage> messages,
            JSONArray tools, StreamDeltaListener listener) {
        if (frozen == null) {
            throw new IllegalArgumentException("FROZEN_MODEL_REQUIRED");
        }
        return completeTurnWithRetry(clientFor(frozen.resolved.getProtocol()), messages, tools,
                frozen.resolved, frozen.parameters, false, listener, new RetryProfile(0, 0, 0, false));
    }

    public static final class FrozenAuditModel {
        private final SharedModelConfig resolved;
        private final SkillEngineConfig parameters;

        private FrozenAuditModel(SharedModelConfig resolved, SkillEngineConfig parameters) {
            this.resolved = resolved;
            this.parameters = parameters;
        }

        public java.util.Map<String, Object> descriptor() {
            java.util.Map<String, Object> descriptor = new java.util.TreeMap<String, Object>();
            descriptor.put("provider", resolved.getProviderId());
            descriptor.put("protocol", resolved.getProtocol().name());
            descriptor.put("binding", resolved.getProviderBinding());
            descriptor.put("model", resolved.getModel());
            descriptor.put("endpointDigest", com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext.digest(resolved.getEndpoint()));
            descriptor.put("temperature", parameters.getSkillTemperature());
            descriptor.put("maxOutputTokens", parameters.getSkillMaxTokens());
            descriptor.put("modelRevision", "unknown");
            descriptor.put("hiddenRetries", 0);
            return java.util.Collections.unmodifiableMap(descriptor);
        }

        public String fingerprint() {
            return com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext.digest(descriptor());
        }

        public int maxOutputTokens() {
            return parameters.getSkillMaxTokens();
        }
    }

    /** 与编排层 LlmStreamOutcome 字段语义对齐的结果（conversationId 恒为 null：无服务端会话）。 */
    @Data
    public static class EngineStreamOutcome {
        private String fullAnswer;
        private String fullThinking;
        private String error;
        private String errorCode;
        /** Provider terminal status copied without collapsing timeout/error into partial success. */
        private String finishReason;
        private boolean timedOut;
        private List<AuditLlmToolCall> toolCalls = new ArrayList<AuditLlmToolCall>();
        private String model;
        /** 模型来源：SHARED / DEDICATED（审计日志追溯用） */
        private String modelSource;
        /** 模型名解析来源：SNAPSHOT/LLM_AUDIT_MODEL/DIFY_CUSTOM_MODEL_NAME/DEDICATED_CONFIG */
        private String modelNameSource;
        private String providerId;
        private String protocol;
        private String providerCheck;
        /** provider 返回的用量（未返回为 null） */
        private Long promptTokens;
        private Long completionTokens;
        private com.codeaudit.code_audit_backend.audit.ai.evidence.EvidenceDeliveryReport evidenceDelivery;

        public boolean hasPartial() {
            return fullAnswer != null && !fullAnswer.trim().isEmpty();
        }
    }

    /**
     * SKILL 模式流式调用（无请求级模型覆盖）。
     */
    public EngineStreamOutcome stream(Long sessionId, String prompt, StreamDeltaListener listener) {
        return stream(sessionId, prompt, null, null, null, listener, true);
    }

    /**
     * SKILL 模式流式调用。模型经 SharedModelConfigResolver 解析：
     * SHARED 来源下 snapshotModel（审计页本次选择）优先于共享默认模型；DEDICATED 完全用独立档案。
     */
    public EngineStreamOutcome stream(Long sessionId, String prompt, String snapshotModel,
                                      String snapshotProvider, String snapshotBinding,
                                      StreamDeltaListener listener) {
        return stream(sessionId, prompt, snapshotModel, snapshotProvider, snapshotBinding, listener, true);
    }

    /**
     * @param requireIntactContextChain 审计多轮补码需校验上下文链；聊天/报告为 false。
     */
    public EngineStreamOutcome stream(Long sessionId, String prompt, String snapshotModel,
                                      String snapshotProvider, String snapshotBinding,
                                      StreamDeltaListener listener,
                                      boolean requireIntactContextChain) {
        return stream(sessionId, prompt, snapshotModel, snapshotProvider, snapshotBinding,
                listener, requireIntactContextChain, false);
    }

    /**
     * @param chatModelScope true=聊天场景：SHARED 底座改用 RAG_LLM 绑定的完整配置
     *                       （端点+密钥+模型一起切换，支持跨 Provider）；
     *                       false=审计/报告：AUDIT_LLM 共享配置 + snapshotModel 覆盖模型名
     *                       （快照模型属于其他条目时自动切换到该条目端点，见
     *                       {@link SharedModelConfigResolver} 快照跨供应商保护）。
     */
    public EngineStreamOutcome stream(Long sessionId, String prompt, String snapshotModel,
                                      String snapshotProvider, String snapshotBinding,
                                      StreamDeltaListener listener,
                                      boolean requireIntactContextChain,
                                      boolean chatModelScope) {
        return streamWithEvidence(sessionId, prompt, snapshotModel, snapshotProvider, snapshotBinding,
                listener, requireIntactContextChain, chatModelScope, null);
    }

    public EngineStreamOutcome streamWithEvidence(Long sessionId, String prompt, String snapshotModel,
                                      String snapshotProvider, String snapshotBinding,
                                      StreamDeltaListener listener, boolean requireIntactContextChain,
                                      boolean chatModelScope, EvidenceDeliveryLedger evidenceLedger) {
        if (evidenceLedger != null) evidenceLedger.beforeSend(java.util.Collections.<AuditLlmMessage>emptyList());
        SkillEngineConfig config = configService.get();
        SharedModelConfig resolved = modelConfigResolver != null
                ? (chatModelScope
                        ? modelConfigResolver.resolveForChat(snapshotModel, snapshotProvider, snapshotBinding)
                        : modelConfigResolver.resolve(snapshotModel, snapshotProvider, snapshotBinding))
                : legacyDedicatedResolve(config);
        if (!resolved.isOk()) {
            EngineStreamOutcome failed = new EngineStreamOutcome();
            failed.setError(resolved.getMessage());
            failed.setErrorCode(resolved.getErrorCode() != null ? resolved.getErrorCode()
                    : ErrorCode.ENGINE_NOT_CONFIGURED.getCode());
            failed.setModelSource(resolved.getSource());
            if (evidenceLedger != null) failed.setEvidenceDelivery(evidenceLedger.report());
            return failed;
        }
        // §4.2：多轮续跑前校验上下文链完整性；破链（版本回退/调用链载体被裁剪）快速失败，
        // 不允许带残缺调用链继续增量补码（重新审计将以 FULL_ONCE 重建）
        if (requireIntactContextChain && sessionId != null && historyReplayer != null) {
            AuditChatHistoryReplayer.ContextChainReport chain =
                    historyReplayer.inspectContextChain(sessionId);
            if (!chain.isIntact()) {
                EngineStreamOutcome failed = new EngineStreamOutcome();
                failed.setError("会话上下文链不完整（" + chain.getReason()
                        + "），已终止本轮以防基于残缺调用链推理；请重新发起审计以 FULL_ONCE 重建完整上下文");
                failed.setErrorCode(ErrorCode.AUDIT_CONTEXT_INCOMPLETE.getCode());
                failed.setModelSource(resolved.getSource());
                if (evidenceLedger != null) failed.setEvidenceDelivery(evidenceLedger.report());
                log.warn("SKILL 上下文链不完整，快速失败 sessionId={} reason={}", sessionId, chain.getReason());
                return failed;
            }
        }
        LlmProtocol protocol = resolved.getProtocol();
        AuditLlmClient client = clientFor(protocol);
        List<AuditLlmMessage> messages = historyReplayer.buildMessages(sessionId, prompt);
        // chat 调用闸门：限并发 + 排队超时快失败（GateTimeoutException 沿调用链上传，
        // 由 controller 异常收口落库为友好错误）；批量/报告（chatModelScope=false）不经过闸门
        com.codeaudit.code_audit_backend.audit.ai.ChatModelCallGate.Lease chatGateLease =
                chatModelScope && chatModelCallGate != null
                        ? chatModelCallGate.acquire("chat-single-shot") : null;
        try {
            return sendWithRetry(client, messages, resolved, config, chatModelScope, listener, evidenceLedger);
        } finally {
            if (chatGateLease != null) {
                chatGateLease.close();
            }
        }
    }

    /** stream() 的发送+重试主体（chat 场景在闸门租约内执行）。 */
    private EngineStreamOutcome sendWithRetry(AuditLlmClient client, List<AuditLlmMessage> messages,
                                              SharedModelConfig resolved, SkillEngineConfig config,
                                              boolean chatModelScope, StreamDeltaListener listener,
                                              EvidenceDeliveryLedger evidenceLedger) {
        AuditLlmRequest request = AuditLlmRequest.builder()
                .messages(messages)
                .model(resolved.getModel())
                .temperature(config.getSkillTemperature())
                .maxTokens(config.getSkillMaxTokens() != null && config.getSkillMaxTokens() > 0
                        ? config.getSkillMaxTokens() : null)
                .timeoutSeconds(timeoutSeconds)
                .endpoint(resolved.getEndpoint())
                .apiKey(resolved.getApiKey())
                .userId("skill-engine")
                .build();

        RetryProfile retryProfile = retryProfileFor(chatModelScope);
        int attemptLimit = retryProfile.getMaxRetries();
        for (int attempt = 0; ; attempt++) {
            // 每次尝试前刷新解析结果（配置可能并发变更；预览与真实调用同源）
            StreamThinkAnswerSplitter splitter = new StreamThinkAnswerSplitter();
            AuditLlmStreamCallback streamCallback = new AuditLlmStreamCallback() {
                @Override
                public void onThinkingDelta(String delta) {
                    if (listener != null) {
                        listener.onThinkingDelta(delta);
                    }
                }

                @Override
                public void onAnswerDelta(String delta) {
                    StreamThinkAnswerSplitter.Delta split = splitter.appendAnswerChunk(delta);
                    if (listener == null || split.isEmpty()) {
                        return;
                    }
                    if (split.getThinkingDelta() != null && !split.getThinkingDelta().isEmpty()) {
                        listener.onThinkingDelta(split.getThinkingDelta());
                    }
                    if (split.getAnswerDelta() != null && !split.getAnswerDelta().isEmpty()) {
                        listener.onAnswerDelta(split.getAnswerDelta());
                    }
                }
            };
            if (evidenceLedger != null) evidenceLedger.beforeSend(request.getMessages());
            AuditLlmResult result = client.sendBlocking(request, streamCallback);
            EngineStreamOutcome outcome = toOutcome(result);
            if (evidenceLedger != null) outcome.setEvidenceDelivery(evidenceLedger.report());
            boolean rateLimited = result.getError() != null
                    && LlmErrorClassifier.isRateLimit(String.valueOf(result.getError()));
            boolean transientError = result.getError() != null
                    && LlmErrorClassifier.isTransientStream(String.valueOf(result.getError()));
            boolean retriable = !result.isTimedOut() && !result.hasAnswer()
                    && (rateLimited || transientError) && attempt < attemptLimit;
            if (retriable && metrics != null) {
                metrics.retry(rateLimited ? "rate_limit" : "transient");
            }
            if (retriable && rateLimited && rateLimitSignalListener != null) {
                try {
                    rateLimitSignalListener.onRateLimitRetry(String.valueOf(result.getError()));
                } catch (Exception ignored) {
                    // 信号通知失败不影响重试主流程
                }
            }
            if (!retriable) {
                outcome.setModelSource(resolved.getSource());
                outcome.setModelNameSource(resolved.getModelNameSource());
                outcome.setProviderId(resolved.getProviderId());
                outcome.setProtocol(resolved.getProtocol() != null ? resolved.getProtocol().name() : null);
                outcome.setProviderCheck(resolved.getProviderCheck());
                return outcome;
            }
            long backoffMs = retryProfile.backoffDelayMs(attempt, retryJitterRandom);
            log.warn("技能引擎调用可重试错误，退避重试 attempt={}/{} backoffMs={} profile={} error={}",
                    attempt + 1, attemptLimit, backoffMs, retryProfile, result.getError());
            if (listener != null) {
                listener.onRetryNotice(String.format("【限流退避】技能引擎调用被限流/瞬时错误，%.1f 秒后第 %d 次重试…",
                        backoffMs / 1000.0, attempt + 1));
            }
            try {
                Thread.sleep(backoffMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return outcome;
            }
        }
    }

    /**
     * Pi Agent 一轮：传入完整 messages + tools，不走会话历史回放。
     * 返回原始 {@link AuditLlmResult}（含 toolCalls）。
     */
    public AuditLlmResult completeTurn(List<AuditLlmMessage> messages, JSONArray tools,
                                       StreamDeltaListener listener) {
        return completeTurn(messages, tools, listener, false, null, null, null);
    }

    /**
     * Pi Agent 一轮（模型域偏好版）：chat Agent 循环用 chatModelScope=true 走
     * {@code resolveForChat}（RAG_LLM 绑定，端点+密钥+模型整体切换，支持跨 Provider），
     * 并接受审计页快照三元组覆盖；audit 路径沿用 AUDIT_LLM 共享解析（行为不变）。
     */
    public AuditLlmResult completeTurn(List<AuditLlmMessage> messages, JSONArray tools,
                                       StreamDeltaListener listener, boolean chatModelScope,
                                       String snapshotModel, String snapshotProvider, String snapshotBinding) {
        return completeTurnWithEvidence(messages, tools, listener, chatModelScope,
                snapshotModel, snapshotProvider, snapshotBinding, null);
    }

    public AuditLlmResult completeTurnWithEvidence(List<AuditLlmMessage> messages, JSONArray tools,
                                       StreamDeltaListener listener, EvidenceDeliveryLedger.Continuation continuation) {
        return completeTurnWithEvidence(messages, tools, listener, false, null, null, null, continuation);
    }

    private AuditLlmResult completeTurnWithEvidence(List<AuditLlmMessage> messages, JSONArray tools,
                                       StreamDeltaListener listener, boolean chatModelScope,
                                       String snapshotModel, String snapshotProvider, String snapshotBinding,
                                       EvidenceDeliveryLedger.Continuation continuation) {
        if (continuation != null) continuation.beforeSend(java.util.Collections.<AuditLlmMessage>emptyList());
        SkillEngineConfig config = configService.get();
        SharedModelConfig resolved = modelConfigResolver != null
                ? (chatModelScope
                        ? modelConfigResolver.resolveForChat(snapshotModel, snapshotProvider, snapshotBinding)
                        : modelConfigResolver.resolve(snapshotModel, snapshotProvider, snapshotBinding))
                : legacyDedicatedResolve(config);
        AuditLlmResult failed = new AuditLlmResult();
        if (!resolved.isOk()) {
            failed.setError(resolved.getMessage());
            failed.setErrorCode(resolved.getErrorCode() != null ? resolved.getErrorCode()
                    : ErrorCode.ENGINE_NOT_CONFIGURED.getCode());
            if (continuation != null) failed.setEvidenceDelivery(continuation.report());
            return failed;
        }
        AuditLlmClient client = clientFor(resolved.getProtocol());
        // chat 调用闸门（chat Agent 循环逐轮经过）：限并发 + 排队超时快失败；
        // 批量/审计路径（chatModelScope=false）不经过闸门
        com.codeaudit.code_audit_backend.audit.ai.ChatModelCallGate.Lease chatGateLease =
                chatModelScope && chatModelCallGate != null
                        ? chatModelCallGate.acquire("chat-agent-turn") : null;
        try {
            return completeTurnWithRetry(client, messages, tools, resolved, config, chatModelScope, listener,
                    retryProfileFor(chatModelScope), continuation);
        } finally {
            if (chatGateLease != null) {
                chatGateLease.close();
            }
        }
    }

    /** completeTurn() 的发送+重试主体（chat 场景在闸门租约内执行）。 */
    private AuditLlmResult completeTurnWithRetry(AuditLlmClient client, List<AuditLlmMessage> messages,
                                                 JSONArray tools, SharedModelConfig resolved,
                                                 SkillEngineConfig config, boolean chatModelScope,
                                                 StreamDeltaListener listener) {
        return completeTurnWithRetry(client, messages, tools, resolved, config, chatModelScope, listener,
                retryProfileFor(chatModelScope));
    }

    private AuditLlmResult completeTurnWithRetry(AuditLlmClient client, List<AuditLlmMessage> messages,
            JSONArray tools, SharedModelConfig resolved, SkillEngineConfig config, boolean chatModelScope,
            StreamDeltaListener listener, RetryProfile retryProfile) {
        return completeTurnWithRetry(client, messages, tools, resolved, config, chatModelScope, listener, retryProfile, null);
    }

    private AuditLlmResult completeTurnWithRetry(AuditLlmClient client, List<AuditLlmMessage> messages,
            JSONArray tools, SharedModelConfig resolved, SkillEngineConfig config, boolean chatModelScope,
            StreamDeltaListener listener, RetryProfile retryProfile, EvidenceDeliveryLedger.Continuation continuation) {
        AuditLlmRequest request = AuditLlmRequest.builder()
                .messages(messages)
                .tools(tools)
                .model(resolved.getModel())
                .temperature(config.getSkillTemperature())
                .maxTokens(config.getSkillMaxTokens() != null && config.getSkillMaxTokens() > 0
                        ? config.getSkillMaxTokens() : null)
                .timeoutSeconds(timeoutSeconds)
                .endpoint(resolved.getEndpoint())
                .apiKey(resolved.getApiKey())
                .userId("pi-agent")
                .build();
        int attemptLimit = retryProfile.getMaxRetries();
        for (int attempt = 0; ; attempt++) {
            StreamThinkAnswerSplitter splitter = new StreamThinkAnswerSplitter();
            AuditLlmStreamCallback streamCallback = new AuditLlmStreamCallback() {
                @Override
                public void onThinkingDelta(String delta) {
                    if (listener != null) {
                        listener.onThinkingDelta(delta);
                    }
                }

                @Override
                public void onAnswerDelta(String delta) {
                    StreamThinkAnswerSplitter.Delta split = splitter.appendAnswerChunk(delta);
                    if (listener == null || split.isEmpty()) {
                        return;
                    }
                    if (split.getThinkingDelta() != null && !split.getThinkingDelta().isEmpty()) {
                        listener.onThinkingDelta(split.getThinkingDelta());
                    }
                    if (split.getAnswerDelta() != null && !split.getAnswerDelta().isEmpty()) {
                        listener.onAnswerDelta(split.getAnswerDelta());
                    }
                }
            };
            if (continuation != null) continuation.beforeSend(request.getMessages());
            AuditLlmResult result = client.sendBlocking(request, streamCallback);
            if (continuation != null && result != null) result.setEvidenceDelivery(continuation.report());
            boolean rateLimited = result.getError() != null
                    && LlmErrorClassifier.isRateLimit(String.valueOf(result.getError()));
            boolean transientError = result.getError() != null
                    && LlmErrorClassifier.isTransientStream(String.valueOf(result.getError()));
            boolean retriable = !result.isTimedOut() && !result.hasAnswer() && !result.hasToolCalls()
                    && (rateLimited || transientError) && attempt < attemptLimit;
            if (!retriable) {
                return result;
            }
            if (rateLimited && rateLimitSignalListener != null) {
                try {
                    rateLimitSignalListener.onRateLimitRetry(String.valueOf(result.getError()));
                } catch (Exception ignored) {
                    // 信号通知失败不影响重试主流程
                }
            }
            long backoffMs = retryProfile.backoffDelayMs(attempt, retryJitterRandom);
            log.warn("Pi Agent 调用可重试错误，退避重试 attempt={}/{} backoffMs={} profile={} error={}",
                    attempt + 1, attemptLimit, backoffMs, retryProfile, result.getError());
            try {
                Thread.sleep(backoffMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return result;
            }
        }
    }

    /** 连通性测试：仅发送简短提示，使用供应商默认采样参数，避免推理预算不足导致假失败。 */
    public EngineStreamOutcome testConnection(SharedModelConfig resolved) {
        if (resolved == null || !resolved.isOk()) {
            EngineStreamOutcome failed = new EngineStreamOutcome();
            failed.setError(resolved != null ? resolved.getMessage() : "解析结果为空");
            failed.setErrorCode(ErrorCode.ENGINE_NOT_CONFIGURED.getCode());
            failed.setModelSource(resolved != null ? resolved.getSource() : null);
            return failed;
        }
        AuditLlmClient client = clientFor(resolved.getProtocol());
        List<AuditLlmMessage> messages = new ArrayList<>();
        messages.add(AuditLlmMessage.user("请仅回答 OK。"));
        AuditLlmRequest request = AuditLlmRequest.builder()
                .messages(messages)
                .model(resolved.getModel())
                .timeoutSeconds(30)
                .endpoint(resolved.getEndpoint())
                .apiKey(resolved.getApiKey())
                .userId("skill-engine-test")
                .build();
        AuditLlmResult result = client.sendBlocking(request, null);
        EngineStreamOutcome outcome = toOutcome(result);
        outcome.setModelSource(resolved.getSource());
        return outcome;
    }

    /** Agent 单轮墙钟帽秒数（≤0=禁用）——SkillEngineStreamingTurnRunner 消费。 */
    public int getAgentTurnTimeoutSeconds() {
        return agentTurnTimeoutSeconds;
    }

    /** 当前共享 Provider 绑定指纹（供 snapshot 一次性写入；解析器未装配或共享未就绪返回 null）。 */
    public String sharedProviderBinding() {
        if (modelConfigResolver == null) {
            return null;
        }
        try {
            SharedModelConfig shared = modelConfigResolver.resolve(null);
            return shared.isOk() ? shared.getProviderBinding() : null;
        } catch (Exception e) {
            return null;
        }
    }

    /** 解析生效模型名（快照写回用；不可解析返回 null，调用方保留原快照）。 */
    public String resolveEffectiveModelName(String snapshotModel, String snapshotProvider, String snapshotBinding) {
        if (modelConfigResolver == null) {
            return snapshotModel;
        }
        SharedModelConfig resolved = modelConfigResolver.resolve(snapshotModel, snapshotProvider, snapshotBinding);
        return resolved.isOk() ? resolved.getModel() : null;
    }

    /** 解析器未装配时的独立档案兜底（测试/降级路径）。 */
    private SharedModelConfig legacyDedicatedResolve(SkillEngineConfig config) {
        SharedModelConfig view = new SharedModelConfig();
        view.setSource(SharedModelConfig.SOURCE_DEDICATED);
        view.setProtocol(LlmProtocol.parse(config.getSkillProtocol(), LlmProtocol.OPENAI_COMPATIBLE));
        view.setEndpoint(config.getSkillEndpoint());
        view.setApiKey(configService.decryptApiKey(config));
        view.setApiKeyConfigured(StringUtils.hasText(view.getApiKey()));
        view.setModel(config.getSkillModel());
        view.setOk(configService.isSkillEngineReady(config));
        if (!view.isOk()) {
            view.setMessage("技能引擎未配置完整（SKILL 模式需 endpoint + model），请到设置页「技能检测引擎」完成配置");
        }
        return view;
    }

    private static EngineStreamOutcome toOutcome(AuditLlmResult result) {
        EngineStreamOutcome outcome = new EngineStreamOutcome();
        outcome.setFullAnswer(result.getFullAnswer() != null ? result.getFullAnswer() : "");
        outcome.setFullThinking(result.getFullThinking() != null ? result.getFullThinking() : "");
        outcome.setError(result.getError());
        outcome.setErrorCode(result.getErrorCode() != null ? result.getErrorCode()
                : (result.isTimedOut() ? "TIMEOUT" : null));
        outcome.setModel(result.getModel());
        outcome.setFinishReason(result.getFinishReason());
        outcome.setTimedOut(result.isTimedOut());
        outcome.setToolCalls(result.getToolCalls() == null
                ? new ArrayList<AuditLlmToolCall>() : new ArrayList<AuditLlmToolCall>(result.getToolCalls()));
        outcome.setPromptTokens(result.getPromptTokens());
        outcome.setCompletionTokens(result.getCompletionTokens());
        return outcome;
    }

    /** 按协议取客户端（无状态轻量对象，直接构造）。 */
    public static AuditLlmClient clientFor(LlmProtocol protocol) {
        switch (protocol) {
            case DASHSCOPE:
                return new DashScopeLlmClient();
            case ANTHROPIC:
                return new AnthropicLlmClient();
            case OPENAI_COMPATIBLE:
            default:
                return new OpenAiCompatibleLlmClient();
        }
    }

    /** 流式增量监听（编排层转发给进度上报）。 */
    public interface StreamDeltaListener {

        void onThinkingDelta(String delta);

        void onAnswerDelta(String delta);

        default void onRetryNotice(String message) {
        }
    }

    /** 限流信号监听：SkillEngineInvoker 触发限流退避重试时回调（含最终重试成功场景）。 */
    public interface RateLimitSignalListener {

        void onRateLimitRetry(String error);
    }

    /**
     * 限流/瞬时错误重试档位：批量与交互 chat 共用 Provider 配额但容忍度不同——
     * 批量吞吐优先（长退避等待，值与历史版本一致），chat 时延优先（短退避快失败）。
     * 退避 = base × 2^attempt 封顶 max；jitter 开启时在 [capped/2, capped] 内均匀抖动。
     */
    public static final class RetryProfile {

        private final int maxRetries;
        private final long baseDelaySeconds;
        private final long maxDelaySeconds;
        private final boolean jitter;

        public RetryProfile(int maxRetries, long baseDelaySeconds, long maxDelaySeconds, boolean jitter) {
            this.maxRetries = Math.max(0, maxRetries);
            this.baseDelaySeconds = Math.max(1L, baseDelaySeconds);
            this.maxDelaySeconds = Math.max(this.baseDelaySeconds, maxDelaySeconds);
            this.jitter = jitter;
        }

        public int getMaxRetries() {
            return maxRetries;
        }

        public boolean isJitter() {
            return jitter;
        }

        /** 指定轮次的重试等待（毫秒）。 */
        public long backoffDelayMs(int attempt, java.util.Random random) {
            long cappedSeconds = Math.min(maxDelaySeconds,
                    baseDelaySeconds * (1L << Math.min(Math.max(attempt, 0), 20)));
            if (!jitter) {
                return cappedSeconds * 1000L;
            }
            // 毫秒级抖动，避免秒级整除把下界截短（如 3s 的半程 1.5s）
            long cappedMs = cappedSeconds * 1000L;
            long lowMs = Math.max(500L, cappedMs / 2);
            long spanMs = cappedMs - lowMs + 1;
            long pickedMs = lowMs + (long) ((random == null ? 0.5d : random.nextDouble()) * spanMs);
            return Math.max(1L, Math.min(cappedMs, pickedMs));
        }

        @Override
        public String toString() {
            return "RetryProfile{retries=" + maxRetries + ", base=" + baseDelaySeconds
                    + "s, max=" + maxDelaySeconds + "s, jitter=" + jitter + "}";
        }
    }
}
