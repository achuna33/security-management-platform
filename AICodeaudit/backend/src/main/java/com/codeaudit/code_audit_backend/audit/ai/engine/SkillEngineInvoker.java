package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.common.error.ErrorCode;

import com.codeaudit.code_audit_backend.audit.ai.engine.client.AnthropicLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.client.DashScopeLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.client.OpenAiCompatibleLlmClient;
import com.alibaba.fastjson2.JSONArray;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.utils.StreamThinkAnswerSplitter;
import com.codeaudit.code_audit_backend.audit.ai.nativeagent.NativeAgentMetrics;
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

    @Value("${ai.audit.rate-limit-max-retries:3}")
    private int rateLimitMaxRetries;

    @Value("${ai.audit.rate-limit-retry-base-delay-seconds:20}")
    private int rateLimitRetryBaseDelaySeconds;

    /** 限流信号监听（可选）：退避重试触发即通知——重试成功也说明已达 Provider 饱和点，供自适应并发降档。 */
    @Autowired(required = false)
    private RateLimitSignalListener rateLimitSignalListener;

    public SkillEngineInvoker(SkillEngineConfigService configService,
                              AuditChatHistoryReplayer historyReplayer,
                              SharedModelConfigResolver modelConfigResolver) {
        this.configService = configService;
        this.historyReplayer = historyReplayer;
        this.modelConfigResolver = modelConfigResolver;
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
     *                       false=审计/报告：沿用 AUDIT_LLM 共享配置 + snapshotModel 仅覆盖模型名。
     */
    public EngineStreamOutcome stream(Long sessionId, String prompt, String snapshotModel,
                                      String snapshotProvider, String snapshotBinding,
                                      StreamDeltaListener listener,
                                      boolean requireIntactContextChain,
                                      boolean chatModelScope) {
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
                log.warn("SKILL 上下文链不完整，快速失败 sessionId={} reason={}", sessionId, chain.getReason());
                return failed;
            }
        }
        LlmProtocol protocol = resolved.getProtocol();
        AuditLlmClient client = clientFor(protocol);
        List<AuditLlmMessage> messages = historyReplayer.buildMessages(sessionId, prompt);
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

        int attemptLimit = Math.max(0, rateLimitMaxRetries);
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
            AuditLlmResult result = client.sendBlocking(request, streamCallback);
            EngineStreamOutcome outcome = toOutcome(result);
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
            long backoffSeconds = Math.min(120L,
                    (long) rateLimitRetryBaseDelaySeconds * (1L << attempt));
            log.warn("技能引擎调用可重试错误，退避重试 attempt={}/{} backoff={}s error={}",
                    attempt + 1, attemptLimit, backoffSeconds, result.getError());
            if (listener != null) {
                listener.onRetryNotice(String.format("【限流退避】技能引擎调用被限流/瞬时错误，%d 秒后第 %d 次重试…",
                        backoffSeconds, attempt + 1));
            }
            try {
                Thread.sleep(backoffSeconds * 1000L);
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
            return failed;
        }
        AuditLlmClient client = clientFor(resolved.getProtocol());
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
        int attemptLimit = Math.max(0, rateLimitMaxRetries);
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
            AuditLlmResult result = client.sendBlocking(request, streamCallback);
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
            long backoffSeconds = Math.min(120L,
                    (long) rateLimitRetryBaseDelaySeconds * (1L << attempt));
            log.warn("Pi Agent 调用可重试错误，退避重试 attempt={}/{} backoff={}s error={}",
                    attempt + 1, attemptLimit, backoffSeconds, result.getError());
            try {
                Thread.sleep(backoffSeconds * 1000L);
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
}
