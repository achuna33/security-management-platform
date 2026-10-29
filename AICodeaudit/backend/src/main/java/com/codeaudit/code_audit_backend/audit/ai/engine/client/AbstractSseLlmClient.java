package com.codeaudit.code_audit_backend.audit.ai.engine.client;

import com.alibaba.fastjson2.JSON;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.codeaudit.code_audit_backend.audit.ai.engine.codec.LlmSseCodec;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier;
import com.codeaudit.common.error.ErrorCode;
import lombok.extern.slf4j.Slf4j;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.CountDownLatch;

/**
 * SSE 流式传输骨架：POST + Accept: text/event-stream，
 * 逐事件交给协议编解码，支持总超时断流与取消；错误统一走 {@link LlmErrorClassifier}。
 * <p>
 * SSE 解析遵循规范：event:/data: 行，多行 data 以 \n 合并，空行触发事件分发。
 */
@Slf4j
public abstract class AbstractSseLlmClient implements AuditLlmClient {

    /**
     * W4/TODO-169：有界流池——此前为无界 cachedThreadPool，Provider 挂起/慢流风暴时
     * 线程可无限增殖。现改为固定上限 + 有界队列；饱和时以 CallerRuns 在调用线程
     * 内联执行（sendBlocking 本即阻塞语义，且 socket 连接/读超时仍兜底单次调用时长）。
     */
    private static final ExecutorService STREAM_EXECUTOR = new java.util.concurrent.ThreadPoolExecutor(
            streamPoolCoreThreads(),
            streamPoolMaxThreads(),
            60L, TimeUnit.SECONDS,
            new java.util.concurrent.LinkedBlockingQueue<Runnable>(streamPoolQueueCapacity()),
            runnable -> {
                Thread thread = new Thread(runnable, "skill-engine-llm-stream");
                thread.setDaemon(true);
                return thread;
            },
            new java.util.concurrent.ThreadPoolExecutor.CallerRunsPolicy());

    public static int streamPoolCoreThreads() {
        return 4;
    }

    public static int streamPoolMaxThreads() {
        return Math.max(8, 2 * Runtime.getRuntime().availableProcessors());
    }

    public static int streamPoolQueueCapacity() {
        return 256;
    }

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
        if (request == null || request.getMessages() == null || request.getMessages().isEmpty()) {
            result.setError("请求消息为空");
            result.setErrorCode(ErrorCode.LLM_ENGINE_ERROR.getCode());
            return result;
        }
        result.setModel(request.getModel());
        int timeoutSeconds = Math.max(1, request.getTimeoutSeconds());
        StringBuilder answer = new StringBuilder();
        StringBuilder thinking = new StringBuilder();
        CountDownLatch latch = new CountDownLatch(1);
        AtomicBoolean cancelled = new AtomicBoolean(false);
        LlmSseCodec sseCodec = codec();

        StreamHandleImpl handle = new StreamHandleImpl(cancelled);
        final String url;
        final String body;
        try {
            url = endpointUrl(request);
            body = requestBody(request);
        } catch (IllegalArgumentException ex) {
            result.setError(ex.getMessage());
            result.setErrorCode(ErrorCode.LLM_ENGINE_ERROR.getCode());
            return result;
        }
        final AuditLlmStreamCallback collecting = wrapCollecting(callback, answer, thinking);

        STREAM_EXECUTOR.submit(() -> {
            HttpURLConnection connection = null;
            try {
                connection = (HttpURLConnection) new java.net.URL(url).openConnection();
                connection.setRequestMethod("POST");
                connection.setInstanceFollowRedirects(false);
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
                    if (extracted == null || extracted.trim().isEmpty()) {
                        extracted = "模型接口返回 HTTP " + status;
                    }
                    String human = LlmErrorClassifier.humanize(extracted);
                    result.setError(human != null && !human.trim().isEmpty() ? human : extracted);
                    if (LlmErrorClassifier.isQuotaExhausted(extracted)
                            || LlmErrorClassifier.isQuotaExhausted(human)) {
                        result.setErrorCode(ErrorCode.LLM_QUOTA_EXHAUSTED.getCode());
                    } else if (LlmErrorClassifier.isContextTooLong(extracted)
                            || LlmErrorClassifier.isContextTooLong(human)) {
                        // Provider 权威判定上下文超长：给明确语义（Agent 循环据此压缩重试），不再落模糊 HTTP_400
                        result.setErrorCode(ErrorCode.LLM_CONTEXT_TOO_LONG.getCode());
                    } else {
                        result.setErrorCode(ErrorCode.wireForHttpStatus(status));
                    }
                    log.warn("技能引擎 HTTP {} errorCode={} error={}",
                            status, result.getErrorCode(), result.getError());
                    return;
                }
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {
                    readResponse(reader, connection.getContentType(), sseCodec, collecting, cancelled);
                }
                result.setFinishReason(sseCodec.finishReason());
                if (sseCodec.error() != null) {
                    result.setError(LlmErrorClassifier.humanize(sseCodec.error()));
                    if (LlmErrorClassifier.isQuotaExhausted(sseCodec.error())) {
                        result.setErrorCode(ErrorCode.LLM_QUOTA_EXHAUSTED.getCode());
                    } else if (LlmErrorClassifier.isContextTooLong(sseCodec.error())) {
                        result.setErrorCode(ErrorCode.LLM_CONTEXT_TOO_LONG.getCode());
                    } else {
                        result.setErrorCode(ErrorCode.LLM_ENGINE_ERROR.getCode());
                    }
                } else if (!cancelled.get() && answer.toString().trim().isEmpty()
                        && sseCodec.snapshotToolCalls().isEmpty()) {
                    result.setError("模型接口未返回可用内容，请检查协议、接口地址或模型名称");
                    result.setErrorCode(ErrorCode.LLM_STREAM_ERROR.getCode());
                }
            } catch (IOException e) {
                if (!cancelled.get()) {
                    String message = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                    result.setError(LlmErrorClassifier.humanize(message));
                    result.setErrorCode(LlmErrorClassifier.isTransientStream(message)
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

    private void readResponse(BufferedReader reader, String contentType, LlmSseCodec codec,
                              AuditLlmStreamCallback callback, AtomicBoolean cancelled) throws IOException {
        String line = reader.readLine();
        if (line != null && line.startsWith("\uFEFF")) {
            line = line.substring(1);
        }
        while (line != null && line.trim().isEmpty() && !cancelled.get()) {
            line = reader.readLine();
        }
        if (line == null || cancelled.get()) {
            return;
        }
        // Some compatible relays ignore stream=true or omit their JSON content type.
        if (line.trim().startsWith("{")
                || (contentType != null && contentType.toLowerCase(Locale.ROOT).contains("json"))) {
            StringBuilder json = new StringBuilder(line);
            while (!cancelled.get() && (line = reader.readLine()) != null) {
                json.append('\n').append(line);
            }
            if (!cancelled.get()) {
                dispatch(codec, null, json.toString(), callback);
            }
            return;
        }
        String pendingEvent = null;
        StringBuilder dataBuffer = new StringBuilder();
        do {
            if (line.isEmpty()) {
                if (dataBuffer.length() > 0) {
                    dispatch(codec, pendingEvent, dataBuffer.toString(), callback);
                }
                pendingEvent = null;
                dataBuffer.setLength(0);
                if (codec.isDone()) {
                    return;
                }
            } else if (line.startsWith("event:")) {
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
            // Ignore SSE comments and optional id/retry fields.
        } while (!cancelled.get() && (line = reader.readLine()) != null);
        // Relays sometimes close immediately after the last data line without an empty separator.
        if (!cancelled.get() && dataBuffer.length() > 0 && !codec.isDone()) {
            dispatch(codec, pendingEvent, dataBuffer.toString(), callback);
        }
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
