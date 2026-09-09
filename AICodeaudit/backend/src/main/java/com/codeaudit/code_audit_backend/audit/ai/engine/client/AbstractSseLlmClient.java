package com.codeaudit.code_audit_backend.audit.ai.engine.client;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.LlmSseCodec;
import com.codeaudit.code_audit_backend.utils.DifyStreamClient;
import com.codeaudit.common.error.ErrorCode;
import lombok.extern.slf4j.Slf4j;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.CountDownLatch;

/**
 * SSE 流式传输骨架（独立于 DifyStreamClient）：POST + Accept: text/event-stream，
 * 逐事件交给协议编解码，支持总超时断流与取消；错误统一走 DifyStreamClient 的
 * Provider 级分类/人性化方法（isRateLimitMessage 等）。
 * <p>
 * SSE 解析遵循规范：event:/data: 行，多行 data 以 \n 合并，空行触发事件分发。
 */
@Slf4j
public abstract class AbstractSseLlmClient implements AuditLlmClient {

    private static final ExecutorService STREAM_EXECUTOR = Executors.newCachedThreadPool(runnable -> {
        Thread thread = new Thread(runnable, "skill-engine-llm-stream");
        thread.setDaemon(true);
        return thread;
    });

    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int READ_TIMEOUT_MS = 120_000;

    /** 协议编解码器（无状态，可复用）。 */
    protected abstract LlmSseCodec codec();

    /** 请求完整 URL（协议拼接规则由子类决定）。 */
    protected abstract String endpointUrl(AuditLlmRequest request);

    /** 请求体 JSON（协议报文格式由子类决定）。 */
    protected abstract String requestBody(AuditLlmRequest request);

    /** 追加协议鉴权头（如 Authorization: Bearer / x-api-key）。 */
    protected abstract void applyAuthHeaders(AuditLlmRequest request, HttpURLConnection connection);

    @Override
    public AuditLlmResult sendBlocking(AuditLlmRequest request, AuditLlmStreamCallback callback) {
        AuditLlmResult result = new AuditLlmResult();
        result.setModel(request.getModel());
        if (request == null || request.getMessages() == null || request.getMessages().isEmpty()) {
            result.setError("请求消息为空");
            return result;
        }
        int timeoutSeconds = Math.max(1, request.getTimeoutSeconds());
        StringBuilder answer = new StringBuilder();
        StringBuilder thinking = new StringBuilder();
        CountDownLatch latch = new CountDownLatch(1);
        AtomicBoolean cancelled = new AtomicBoolean(false);
        LlmSseCodec sseCodec = codec();

        StreamHandleImpl handle = new StreamHandleImpl(cancelled);
        final String url = endpointUrl(request);
        final String body = requestBody(request);
        final AuditLlmStreamCallback collecting = wrapCollecting(callback, answer, thinking);

        STREAM_EXECUTOR.submit(() -> {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new java.net.URL(url).openConnection();
                connection.setRequestMethod("POST");
                connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
                connection.setReadTimeout(READ_TIMEOUT_MS);
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                connection.setRequestProperty("Accept", "text/event-stream");
                applyAuthHeaders(request, connection);
                byte[] payload = body.getBytes(StandardCharsets.UTF_8);
                connection.setFixedLengthStreamingMode(payload.length);
                try (OutputStream out = connection.getOutputStream()) {
                    out.write(payload);
                }
                int status = connection.getResponseCode();
                if (status < 200 || status >= 300) {
                    String errorBody = readStream(connection.getErrorStream());
                    String extracted = sseCodec.extractError(errorBody);
                    String human = DifyStreamClient.humanizeModelError(extracted);
                    result.setError(human != null && !human.trim().isEmpty() ? human : extracted);
                    if (DifyStreamClient.isQuotaExhaustedMessage(extracted)
                            || DifyStreamClient.isQuotaExhaustedMessage(human)) {
                        result.setErrorCode(ErrorCode.LLM_QUOTA_EXHAUSTED.getCode());
                    } else {
                        result.setErrorCode(ErrorCode.wireForHttpStatus(status));
                    }
                    log.warn("技能引擎 HTTP {} errorCode={} error={}",
                            status, result.getErrorCode(), result.getError());
                    return;
                }
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {
                    String pendingEvent = null;
                    StringBuilder dataBuffer = new StringBuilder();
                    String line;
                    while (!cancelled.get() && (line = reader.readLine()) != null) {
                        if (line.isEmpty()) {
                            if (dataBuffer.length() > 0) {
                                dispatch(sseCodec, pendingEvent, dataBuffer.toString(), collecting);
                            }
                            pendingEvent = null;
                            dataBuffer.setLength(0);
                            if (sseCodec.isDone()) {
                                break;
                            }
                            continue;
                        }
                        if (line.startsWith("event:")) {
                            pendingEvent = line.substring("event:".length()).trim();
                        } else if (line.startsWith("data:")) {
                            String chunk = line.substring("data:".length());
                            if (chunk.startsWith(" ")) {
                                chunk = chunk.substring(1);
                            }
                            if (dataBuffer.length() > 0) {
                                dataBuffer.append('\n');
                            }
                            dataBuffer.append(chunk);
                        }
                        // 注释行（:keepalive）与其它字段忽略
                    }
                }
                result.setFinishReason(sseCodec.finishReason());
            } catch (IOException e) {
                if (!cancelled.get()) {
                    String message = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                    result.setError(DifyStreamClient.humanizeModelError(message));
                    result.setErrorCode(DifyStreamClient.isTransientStreamError(message)
                            ? ErrorCode.LLM_TRANSIENT.getCode()
                            : ErrorCode.LLM_STREAM_ERROR.getCode());
                }
            } catch (Exception e) {
                result.setError("技能引擎调用异常: " + e.getMessage());
                result.setErrorCode(ErrorCode.LLM_ENGINE_ERROR.getCode());
            } finally {
                synchronized (answer) {
                    result.setFullAnswer(answer.toString());
                    result.setFullThinking(thinking.toString());
                    result.setToolCalls(sseCodec.snapshotToolCalls());
                    result.setPromptTokens(sseCodec.usagePromptTokens());
                    result.setCompletionTokens(sseCodec.usageCompletionTokens());
                }
                if (connection != null) {
                    connection.disconnect();
                }
                latch.countDown();
            }
        });

        boolean finished;
        try {
            finished = latch.await(timeoutSeconds, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            handle.cancel();
            finished = true;
        }
        if (!finished) {
            handle.cancel();
            try {
                latch.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            synchronized (answer) {
                result.setFullAnswer(answer.toString());
                result.setFullThinking(thinking.toString());
                result.setToolCalls(sseCodec.snapshotToolCalls());
                result.setPromptTokens(sseCodec.usagePromptTokens());
                result.setCompletionTokens(sseCodec.usageCompletionTokens());
            }
            result.setTimedOut(true);
            result.setFinishReason("TIMEOUT");
            if (result.getError() == null) {
                result.setError("技能引擎调用超时（" + timeoutSeconds + "s），已保留部分内容");
                result.setErrorCode(ErrorCode.LLM_TIMEOUT.getCode());
            }
        }
        return result;
    }

    /** 包装回调：增量先累积到本地缓冲（线程安全），再转发给上层。 */
    private static AuditLlmStreamCallback wrapCollecting(AuditLlmStreamCallback delegate,
                                                         StringBuilder answer, StringBuilder thinking) {
        return new AuditLlmStreamCallback() {
            @Override
            public void onThinkingDelta(String delta) {
                if (delta != null && !delta.isEmpty()) {
                    synchronized (answer) {
                        thinking.append(delta);
                    }
                    if (delegate != null) {
                        delegate.onThinkingDelta(delta);
                    }
                }
            }

            @Override
            public void onAnswerDelta(String delta) {
                if (delta != null && !delta.isEmpty()) {
                    synchronized (answer) {
                        answer.append(delta);
                    }
                    if (delegate != null) {
                        delegate.onAnswerDelta(delta);
                    }
                }
            }
        };
    }

    private void dispatch(LlmSseCodec codec, String eventName, String data, AuditLlmStreamCallback callback) {
        try {
            codec.feed(eventName, data, callback);
        } catch (Exception e) {
            log.debug("技能引擎 SSE 事件解析忽略失败: {}", e.getMessage());
        }
    }

    private static String readStream(java.io.InputStream in) throws IOException {
        if (in == null) {
            return "";
        }
        StringBuilder text = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                text.append(line).append('\n');
            }
        }
        return text.toString();
    }

    private static final class StreamHandleImpl implements com.codeaudit.code_audit_backend.audit.ai.engine.LlmStreamHandle {

        private final AtomicBoolean cancelled;

        StreamHandleImpl(AtomicBoolean cancelled) {
            this.cancelled = cancelled;
        }

        @Override
        public void cancel() {
            cancelled.set(true);
        }
    }

    /** 供子类构建 JSON 报文复用。 */
    protected static String toJsonString(Object object) {
        return JSON.toJSONString(object);
    }
}
