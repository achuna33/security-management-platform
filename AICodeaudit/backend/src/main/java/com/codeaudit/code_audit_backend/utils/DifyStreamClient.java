package com.codeaudit.code_audit_backend.utils;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONArray;
import com.alibaba.fastjson2.JSONObject;
import lombok.extern.slf4j.Slf4j;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.SocketTimeoutException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Supplier;

@Slf4j
public class DifyStreamClient {
    /** 工作流控制类 SSE 事件：无用户可见文本，不得进入 answer 累积 */
    private static final Set<String> WORKFLOW_CONTROL_EVENTS = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "workflow_started",
            "workflow_finished",
            "node_started",
            "node_finished",
            "iteration_started",
            "iteration_completed",
            "parallel_branch_started",
            "parallel_branch_finished",
            "message_end",
            "message_replace",
            "ping"
    )));

    private static final int CONNECT_TIMEOUT_MS = 10000;
    /** 单次 read 空闲超时；有持续 token 时不会触发，需配合上层总超时 abort */
    private static final int READ_TIMEOUT_MS = 120000;
    private static final int MAX_RETRY_ATTEMPTS = 2;
    private static final long RETRY_BACKOFF_MS = 1200L;
    private static final ExecutorService STREAM_EXECUTOR = new ThreadPoolExecutor(
            4,
            16,
            60L,
            TimeUnit.SECONDS,
            new LinkedBlockingQueue<Runnable>(256),
            new ThreadPoolExecutor.CallerRunsPolicy()
    );

    private final String apiKey;
    private final String apiUrl;
    private final Supplier<String> apiKeySupplier;
    private final Supplier<String> apiUrlSupplier;

    public DifyStreamClient(String apiKey, String apiUrl) {
        this.apiKey = apiKey;
        this.apiUrl = apiUrl;
        this.apiKeySupplier = null;
        this.apiUrlSupplier = null;
    }

    public DifyStreamClient(Supplier<String> apiKeySupplier, Supplier<String> apiUrlSupplier) {
        this.apiKey = null;
        this.apiUrl = null;
        this.apiKeySupplier = apiKeySupplier;
        this.apiUrlSupplier = apiUrlSupplier;
    }

    /** 可取消的流式调用句柄：超时后 disconnect，停止继续读 SSE。 */
    public static final class StreamHandle {
        private final AtomicBoolean cancelled = new AtomicBoolean(false);
        private volatile HttpURLConnection connection;

        public void cancel() {
            cancelled.set(true);
            HttpURLConnection conn = connection;
            if (conn != null) {
                try {
                    conn.disconnect();
                } catch (Exception ignored) {
                }
            }
        }

        public boolean isCancelled() {
            return cancelled.get();
        }

        void bind(HttpURLConnection connection) {
            this.connection = connection;
            if (cancelled.get() && connection != null) {
                try {
                    connection.disconnect();
                } catch (Exception ignored) {
                }
            }
        }
    }

    /**
     * 发送流式消息（不带 conversationId，向后兼容版本）
     * onComplete 为 Runnable，不返回 conversationId
     */
    public StreamHandle sendStreamingMessage(String query, Map<String, Object> inputs, String userId,
                                     Consumer<StreamEvent> onEvent, Runnable onComplete, Consumer<String> onError) {
        return sendStreamingMessage(query, inputs, userId, null, onEvent, convId -> onComplete.run(), onError);
    }

    /**
     * 发送流式消息（带 conversationId，支持多轮对话）
     *
     * @param conversationId 已有的会话 ID（首次为 null）
     * @param onEvent        每条流式事件回调
     * @param onComplete     流结束回调，参数为最终 conversation_id
     * @param onError        出错回调，参数为错误信息
     * @return 可 cancel 的句柄（超时/取消时调用）
     */
    public StreamHandle sendStreamingMessage(String query, Map<String, Object> inputs, String userId,
                                     String conversationId,
                                     Consumer<StreamEvent> onEvent,
                                     Consumer<String> onComplete,
                                     Consumer<String> onError) {
        final StreamHandle handle = new StreamHandle();
        final AtomicBoolean callbackDone = new AtomicBoolean(false);
        try {
            CompletableFuture.runAsync(() -> {
                final String[] lastConversationId = {conversationId};
                String lastErrorMessage = "";

                for (int attempt = 1; attempt <= MAX_RETRY_ATTEMPTS; attempt++) {
                    if (handle.isCancelled()) {
                        safeOnError(onError, callbackDone, "模型调用已取消");
                        return;
                    }
                    HttpURLConnection connection = null;
                    boolean hasStreamEvent = false;
                    try {
                        String currentApiKey = apiKeySupplier != null ? apiKeySupplier.get() : apiKey;
                        String currentApiUrl = apiUrlSupplier != null ? apiUrlSupplier.get() : apiUrl;
                        URL url = new URL(currentApiUrl);
                        connection = (HttpURLConnection) url.openConnection();
                        connection.setRequestMethod("POST");
                        connection.setRequestProperty("Content-Type", "application/json");
                        connection.setRequestProperty("Authorization", "Bearer " + currentApiKey);
                        connection.setRequestProperty("Accept", "text/event-stream");
                        connection.setDoOutput(true);
                        connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
                        connection.setReadTimeout(READ_TIMEOUT_MS);
                        handle.bind(connection);

                        Map<String, Object> requestBody = new HashMap<>();
                        requestBody.put("query", query);
                        requestBody.put("user", userId);
                        requestBody.put("inputs", inputs);
                        requestBody.put("response_mode", "streaming");
                        // 使用 lastConversationId[0]，允许重试时清空
                        if (lastConversationId[0] != null && !lastConversationId[0].isEmpty()) {
                            requestBody.put("conversation_id", lastConversationId[0]);
                        }

                        log.debug("Dify stream request url={} user={} conversationId={} attempt={}",
                                url, userId, lastConversationId[0], attempt);

                        try (OutputStream os = connection.getOutputStream()) {
                            byte[] input = JSON.toJSONString(requestBody).getBytes(StandardCharsets.UTF_8);
                            os.write(input, 0, input.length);
                        }

                        int responseCode = connection.getResponseCode();
                        if (responseCode != 200) {
                            String errorBody = readErrorBody(connection);
                            // 会话不存在：清空 conversationId 重试，开启新会话（透明处理）
                            if (responseCode == 404 && lastConversationId[0] != null
                                    && errorBody != null
                                    && errorBody.toLowerCase().contains("conversation_not_exists")) {
                                log.warn("Dify conversation_not_exists，清空 conversationId 重试 attempt={}", attempt);
                                lastConversationId[0] = null;
                                safeSleep(200L);
                                continue;
                            }
                            String readableError = buildReadableError(responseCode, errorBody);
                            lastErrorMessage = readableError;
                            if (isRetryableStatus(responseCode) && attempt < MAX_RETRY_ATTEMPTS) {
                                log.warn("Dify流式请求返回可重试状态 code={} attempt={} err={}",
                                        responseCode, attempt, readableError);
                                safeSleep(RETRY_BACKOFF_MS * attempt);
                                continue;
                            }
                            log.error("Dify模型调用失败: {} | rawBody={}", readableError, errorBody);
                            safeOnError(onError, callbackDone, readableError);
                            return;
                        }

                        try (BufferedReader reader = new BufferedReader(
                                new InputStreamReader(connection.getInputStream(), StandardCharsets.UTF_8))) {

                            String line;
                            String currentSseEvent = null;
                            StringBuilder dataBuilder = new StringBuilder();

                            while ((line = reader.readLine()) != null) {
                                if (handle.isCancelled()) {
                                    log.info("Dify 流式读取已取消 conversationId={}", lastConversationId[0]);
                                    break;
                                }
                                if (line.startsWith("event:")) {
                                    if (dataBuilder.length() > 0) {
                                        hasStreamEvent = true;
                                        String convId = processEventData(currentSseEvent, dataBuilder.toString(), onEvent);
                                        if (convId != null) lastConversationId[0] = convId;
                                        dataBuilder.setLength(0);
                                    }
                                    currentSseEvent = line.substring(6).trim();

                                } else if (line.startsWith("data:")) {
                                    String data = line.substring(5).trim();
                                    if (!"[DONE]".equals(data)) {
                                        dataBuilder.append(data);
                                    }

                                } else if (line.isEmpty()) {
                                    if (dataBuilder.length() > 0) {
                                        hasStreamEvent = true;
                                        String convId = processEventData(currentSseEvent, dataBuilder.toString(), onEvent);
                                        if (convId != null) lastConversationId[0] = convId;
                                        dataBuilder.setLength(0);
                                        currentSseEvent = null;
                                    }
                                }
                            }

                            if (!handle.isCancelled() && dataBuilder.length() > 0) {
                                hasStreamEvent = true;
                                String convId = processEventData(currentSseEvent, dataBuilder.toString(), onEvent);
                                if (convId != null) lastConversationId[0] = convId;
                            }
                        }

                        if (handle.isCancelled()) {
                            safeOnError(onError, callbackDone, "模型响应超时或已取消");
                            return;
                        }
                        safeOnComplete(onComplete, callbackDone, lastConversationId[0]);
                        return;
                    } catch (SocketTimeoutException e) {
                        if (handle.isCancelled()) {
                            safeOnError(onError, callbackDone, "模型响应超时或已取消");
                            return;
                        }
                        lastErrorMessage = "模型流式响应超时，请稍后重试";
                        if (!hasStreamEvent && attempt < MAX_RETRY_ATTEMPTS) {
                            log.warn("Dify流式请求超时，准备重试 attempt={} err={}", attempt, e.getMessage());
                            safeSleep(RETRY_BACKOFF_MS * attempt);
                            continue;
                        }
                        log.error("流式请求 Dify 超时: {}", e.getMessage(), e);
                        safeOnError(onError, callbackDone, lastErrorMessage);
                        return;
                    } catch (IOException e) {
                        if (handle.isCancelled()) {
                            safeOnError(onError, callbackDone, "模型响应超时或已取消");
                            return;
                        }
                        lastErrorMessage = "模型网络调用失败，请检查网络后重试";
                        if (!hasStreamEvent && attempt < MAX_RETRY_ATTEMPTS) {
                            log.warn("Dify流式请求网络异常，准备重试 attempt={} err={}", attempt, e.getMessage());
                            safeSleep(RETRY_BACKOFF_MS * attempt);
                            continue;
                        }
                        log.error("流式请求 Dify 网络异常: {}", e.getMessage(), e);
                        safeOnError(onError, callbackDone, lastErrorMessage);
                        return;
                    } catch (Exception e) {
                        lastErrorMessage = e.getMessage() == null ? "模型流式调用失败" : e.getMessage();
                        log.error("流式请求 Dify 失败: {}", e.getMessage(), e);
                        safeOnError(onError, callbackDone, lastErrorMessage);
                        return;
                    } finally {
                        if (connection != null) {
                            connection.disconnect();
                        }
                    }
                }

                String fallbackError = (lastErrorMessage == null || lastErrorMessage.trim().isEmpty())
                        ? "模型服务暂不可用，请稍后重试"
                        : lastErrorMessage;
                safeOnError(onError, callbackDone, fallbackError);
            }, STREAM_EXECUTOR);
        } catch (RejectedExecutionException ex) {
            log.error("Dify流式任务被拒绝执行: {}", ex.getMessage());
            safeOnError(onError, callbackDone, "系统繁忙，模型请求队列已满，请稍后重试");
        }
        return handle;
    }

    private void safeOnComplete(Consumer<String> onComplete, AtomicBoolean callbackDone, String conversationId) {
        if (callbackDone.compareAndSet(false, true)) {
            onComplete.accept(conversationId);
        }
    }

    private void safeOnError(Consumer<String> onError, AtomicBoolean callbackDone, String error) {
        if (callbackDone.compareAndSet(false, true)) {
            onError.accept(error == null ? "模型服务调用失败" : error);
        }
    }

    private boolean isRetryableStatus(int code) {
        return code == 408 || code == 425 || code == 429 || code >= 500;
    }

    private void safeSleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private String readErrorBody(HttpURLConnection connection) {
        if (connection == null) return "";
        try (InputStream errStream = connection.getErrorStream()) {
            if (errStream == null) return "";
            try (BufferedReader br = new BufferedReader(new InputStreamReader(errStream, StandardCharsets.UTF_8))) {
                StringBuilder sb = new StringBuilder();
                String l;
                while ((l = br.readLine()) != null) { sb.append(l); sb.append('\n'); }
                return sb.toString().trim();
            }
        } catch (Exception ignored) {
            return "";
        }
    }

    /**
     * 解析单条 SSE data 并触发回调。
     * Dify 的事件类型在 JSON 的 "event" 字段中，SSE event: 行通常不存在。
     *
     * @return 本条数据中的 conversation_id（可能为 null）
     */
    private String processEventData(String sseEventType, String data, Consumer<StreamEvent> onEvent) {
        if (data == null || data.isEmpty()) return null;

        try {
            JSONObject json = JSON.parseObject(data);
            StreamEvent event = new StreamEvent();

            // 优先使用 JSON 中的 "event" 字段（Dify 标准格式）
            String jsonEventType = json.getString("event");
            String resolvedEventType = jsonEventType != null && !jsonEventType.trim().isEmpty()
                    ? jsonEventType.trim()
                    : (sseEventType != null && !sseEventType.trim().isEmpty() ? sseEventType.trim() : "message");
            event.setEventType(resolvedEventType);

            event.setTaskId(json.getString("task_id"));
            event.setMessageId(json.getString("message_id"));
            event.setAnswer(extractStreamAnswerText(json, resolvedEventType));
            event.setThinking(extractStreamThinkingText(json, resolvedEventType));
            String progress = extractWorkflowProgressText(json, resolvedEventType);
            if (progress != null && !progress.isEmpty()) {
                String merged = event.getThinking();
                event.setThinking(merged == null || merged.isEmpty() ? progress : merged + progress);
            }
            String convId = json.getString("conversation_id");
            event.setConversationId(convId);
            event.setMessage(humanizeModelError(extractReadableMessage(json)));

            onEvent.accept(event);
            return convId;
        } catch (Exception e) {
            log.warn("解析 SSE 事件数据失败 data=[{}] err={}", data, e.getMessage());
            return null;
        }
    }

    /**
     * Dify 回复模板里引用了未执行分支的变量时，流式 answer 会出现
     * 「节点ID.变量名」占位符残片（如 1788001000007.json_text1776752651592.text）。
     * 该残片会被拼接进正文并落库污染 aiAuditResult，必须整段丢弃。
     */
    static final java.util.regex.Pattern UNRESOLVED_SELECTOR_RESIDUE = java.util.regex.Pattern.compile(
            "^(?:\\d{9,16}\\.[A-Za-z_][A-Za-z0-9_]*)+$");

    /** 整段内容均为未解析变量占位符残片时返回 true。 */
    static boolean isUnresolvedSelectorResidue(String text) {
        return text != null && !text.trim().isEmpty()
                && UNRESOLVED_SELECTOR_RESIDUE.matcher(text.trim()).matches();
    }

    /**
     * 从流式 JSON 提取应展示给用户的 answer 增量；过滤工作流控制事件名误写入 answer、
     * 以及未解析变量占位符残片的情况。
     */
    private String extractStreamAnswerText(JSONObject json, String eventType) {
        if (json == null) return null;
        String normalizedType = normalizeEventType(eventType);
        if ("text_chunk".equals(normalizedType)) {
            String text = getNestedString(json, "data", "text");
            return text.isEmpty() || isUnresolvedSelectorResidue(text) ? null : text;
        }
        if ("workflow_finished".equals(normalizedType)) {
            String outputs = extractWorkflowOutputsText(json);
            return outputs == null || isUnresolvedSelectorResidue(outputs) ? null : outputs;
        }
        if (isWorkflowControlEvent(normalizedType)) {
            return null;
        }
        String answer = firstNonBlank(
                json.getString("answer"),
                getNestedString(json, "data", "answer"),
                getNestedString(json, "data", "text"),
                getNestedString(json, "data", "outputs", "text"),
                getNestedString(json, "data", "outputs", "answer"),
                getNestedString(json, "data", "output", "text")
        );
        if (answer == null || answer.isEmpty()) {
            return null;
        }
        if (isWorkflowControlEvent(normalizeEventType(answer))) {
            return null;
        }
        if (isUnresolvedSelectorResidue(answer)) {
            log.warn("已丢弃 Dify 未解析变量占位符残片 answer=[{}]", answer);
            return null;
        }
        return answer;
    }

    /** 从 workflow_finished / node_finished 等事件的 data.outputs 提取用户可见文本 */
    private String extractWorkflowOutputsText(JSONObject json) {
        if (json == null) return null;
        JSONObject data = json.getJSONObject("data");
        if (data == null) return null;
        String fromOutputs = firstNonBlank(
                getNestedString(data, "outputs", "text"),
                getNestedString(data, "outputs", "answer"),
                getNestedString(data, "outputs", "result"),
                getNestedString(data, "outputs", "message"),
                getNestedString(data, "output", "text"),
                getNestedString(data, "output", "answer")
        );
        return fromOutputs.isEmpty() ? null : fromOutputs;
    }

    private String extractStreamThinkingText(JSONObject json, String eventType) {
        if (json == null || isWorkflowControlEvent(normalizeEventType(eventType))) {
            return null;
        }
        String normalized = normalizeEventType(eventType);
        if ("agent_thought".equals(normalized)) {
            String thought = json.getString("thought");
            if (thought != null && !thought.trim().isEmpty()) {
                return thought;
            }
        }
        String thinking = firstNonBlank(
                json.getString("thinking"),
                getNestedString(json, "data", "thought"),
                getNestedString(json, "data", "thinking")
        );
        return thinking == null || thinking.isEmpty() ? null : thinking;
    }

    /**
     * 将 Dify 工作流节点进度转为可流式展示的状态行（非 LLM 正文）。
     */
    static String extractWorkflowProgressText(JSONObject json, String eventType) {
        if (json == null) {
            return null;
        }
        String normalized = normalizeEventType(eventType);
        if ("workflow_started".equals(normalized)) {
            return "▸ 工作流已开始\n";
        }
        if (!"node_started".equals(normalized) && !"node_finished".equals(normalized)) {
            return null;
        }
        JSONObject data = json.getJSONObject("data");
        if (data == null) {
            return null;
        }
        String title = data.getString("title");
        if (title == null || title.trim().isEmpty()) {
            title = data.getString("node_type");
        }
        if (title == null || title.trim().isEmpty()) {
            title = data.getString("node_id");
        }
        if (title == null || title.trim().isEmpty()) {
            title = "节点";
        } else {
            title = title.trim();
        }
        if ("node_started".equals(normalized)) {
            return "▸ " + title + " …\n";
        }
        return "✓ " + title + "\n";
    }

    private static String normalizeEventType(String eventType) {
        return eventType == null ? "" : eventType.trim().toLowerCase(Locale.ROOT);
    }

    public static boolean isWorkflowControlEvent(String eventType) {
        if (eventType == null || eventType.isEmpty()) {
            return false;
        }
        return WORKFLOW_CONTROL_EVENTS.contains(eventType);
    }

    private String extractReadableMessage(JSONObject json) {
        if (json == null) return "";
        String eventName = normalizeEventType(json.getString("event"));
        if ("workflow_finished".equals(eventName) || "node_finished".equals(eventName) || "error".equals(eventName)) {
            return extractTerminalEventMessage(json, eventName);
        }
        if (isWorkflowControlEvent(eventName)) {
            return "";
        }
        String direct = firstNonBlank(
                json.getString("message"),
                json.getString("error"),
                json.getString("status_message"),
                json.getString("msg")
        );
        if (direct != null && !direct.isEmpty()) {
            if (isWorkflowControlEvent(normalizeEventType(direct))) {
                return "";
            }
            return direct;
        }

        JSONObject workflowRun = json.getJSONObject("workflow_run");
        if (workflowRun != null) {
            String status = workflowRun.getString("status");
            String error = firstNonBlank(
                    workflowRun.getString("error"),
                    workflowRun.getString("message"),
                    workflowRun.getString("detail"),
                    getNestedString(workflowRun, "outputs", "text"),
                    getNestedString(workflowRun, "outputs", "message")
            );
            if (status != null && status.equalsIgnoreCase("failed")) {
                return "工作流执行失败" + (error == null || error.isEmpty() ? "" : "：" + error);
            }
            if (error != null && !error.isEmpty()) return error;
        }

        JSONObject data = json.getJSONObject("data");
        if (data != null) {
            String msg = firstNonBlank(
                    data.getString("message"),
                    data.getString("error"),
                    data.getString("text"),
                    data.getString("answer"),
                    getNestedString(data, "error", "message"),
                    getNestedString(data, "error", "args", "description"),
                    getNestedString(data, "outputs", "text"),
                    getNestedString(data, "outputs", "message"),
                    getNestedString(data, "outputs", "answer"),
                    getNestedString(data, "output", "text"),
                    getNestedString(data, "output", "message")
            );
            if (msg != null && !msg.isEmpty()) return msg;
        }

        // 某些节点在事件体顶层给出 args.description / details.message
        String nestedTop = firstNonBlank(
                getNestedString(json, "args", "description"),
                getNestedString(json, "details", "message"),
                getNestedString(json, "error", "message")
        );
        if (nestedTop != null && !nestedTop.isEmpty()) return nestedTop;

        // 最后兜底：递归扫描常见错误键，捕获 PluginInvokeError 等深层结构。
        String deep = deepFindReadableMessage(json);
        if (deep != null && !deep.isEmpty()) return deep;
        return "";
    }

    private String extractTerminalEventMessage(JSONObject json, String eventName) {
        JSONObject data = json.getJSONObject("data");
        if (data != null) {
            String status = data.getString("status");
            String error = firstNonBlank(
                    data.getString("error"),
                    data.getString("message"),
                    getNestedString(data, "error", "message"),
                    getNestedString(data, "error", "args", "description")
            );
            if (status != null && status.equalsIgnoreCase("failed")) {
                return "工作流执行失败" + (error.isEmpty() ? "" : "：" + error);
            }
            if ("error".equals(eventName) && !error.isEmpty()) {
                return error;
            }
            String outputs = extractWorkflowOutputsText(json);
            if (outputs != null && !outputs.isEmpty()) {
                return outputs;
            }
            if (!error.isEmpty()) {
                return error;
            }
        }
        String topLevel = firstNonBlank(json.getString("message"), json.getString("error"));
        return topLevel.isEmpty() ? "" : topLevel;
    }

    private String firstNonBlank(String... values) {
        if (values == null) return "";
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) return v.trim();
        }
        return "";
    }

    private String getNestedString(JSONObject root, String... path) {
        if (root == null || path == null || path.length == 0) return "";
        Object current = root;
        for (String key : path) {
            if (!(current instanceof JSONObject) || key == null) return "";
            current = ((JSONObject) current).get(key);
            if (current == null) return "";
        }
        return String.valueOf(current);
    }

    private String deepFindReadableMessage(Object node) {
        if (node == null) return "";
        if (node instanceof JSONObject) {
            JSONObject obj = (JSONObject) node;
            String direct = firstNonBlank(
                    obj.getString("message"),
                    obj.getString("error"),
                    obj.getString("description"),
                    obj.getString("detail"),
                    obj.getString("status_message"),
                    obj.getString("msg")
            );
            if (direct != null && !direct.isEmpty()) {
                return normalizePossibleJsonString(direct);
            }
            for (Map.Entry<String, Object> entry : obj.entrySet()) {
                String found = deepFindReadableMessage(entry.getValue());
                if (found != null && !found.isEmpty()) return found;
            }
            return "";
        }
        if (node instanceof JSONArray) {
            JSONArray arr = (JSONArray) node;
            for (int i = 0; i < arr.size(); i++) {
                String found = deepFindReadableMessage(arr.get(i));
                if (found != null && !found.isEmpty()) return found;
            }
            return "";
        }
        if (node instanceof String) {
            return normalizePossibleJsonString((String) node);
        }
        return "";
    }

    private String normalizePossibleJsonString(String raw) {
        if (raw == null) return "";
        String text = raw.trim();
        if (text.isEmpty()) return "";
        // 如果是内嵌 JSON 字符串（如 PluginInvokeError 的 error text），继续提取内部 message。
        if ((text.startsWith("{") && text.endsWith("}")) || (text.startsWith("[") && text.endsWith("]"))) {
            try {
                JSONObject obj = JSON.parseObject(text);
                if (obj != null) {
                    String nested = firstNonBlank(
                            obj.getString("message"),
                            obj.getString("error"),
                            getNestedString(obj, "error", "message"),
                            getNestedString(obj, "args", "description")
                    );
                    if (nested != null && !nested.isEmpty()) return nested;
                }
            } catch (Exception ignored) {}
        }
        return text;
    }

    private String buildReadableError(int responseCode, String errorBody) {
        String message = "";
        String code = "";
        try {
            JSONObject obj = JSON.parseObject(errorBody);
            if (obj != null) {
                code = obj.getString("code");
                message = obj.getString("message");
                if (message == null || message.isEmpty()) {
                    message = obj.getString("error");
                }
            }
        } catch (Exception ignored) {}
        if (message == null || message.trim().isEmpty()) {
            message = errorBody == null ? "" : errorBody;
        }
        message = message == null ? "" : message.trim();
        if (message.isEmpty()) {
            message = "模型服务调用失败";
        }
        String humanized = humanizeModelError(message);
        if (humanized != null && !humanized.equals(message)) {
            return humanized;
        }
        if (code != null && !code.trim().isEmpty()) {
            return "模型报错（HTTP " + responseCode + ", code=" + code.trim() + "）: " + message;
        }
        return "模型报错（HTTP " + responseCode + "）: " + message;
    }

    /**
     * 将 Dify / 模型供应商原始错误转为用户可读说明。
     * 对无法识别的原文原样返回（空串保持为空）。
     */
    public static String humanizeModelError(String raw) {
        if (raw == null) {
            return null;
        }
        String text = raw.trim();
        if (text.isEmpty()) {
            return "";
        }
        String lower = text.toLowerCase(Locale.ROOT);

        java.util.regex.Matcher noProvider = java.util.regex.Pattern
                .compile("(?i)Model\\s*id\\s*:\\s*([^,\\n\\r'\"]+)\\s*,?\\s*has no provider supported")
                .matcher(text);
        if (noProvider.find()) {
            String modelId = noProvider.group(1).trim();
            return "当前选用的模型「" + modelId + "」在 Dify 中没有可用的模型供应商。"
                    + "请到「模型配置」更换已接入的模型，或在 Dify 控制台为该模型启用对应供应商并核对 API Key。";
        }
        if (lower.contains("has no provider supported")) {
            return "当前选用的模型在 Dify 中没有可用的模型供应商。"
                    + "请到「模型配置」更换已接入的模型，或在 Dify 控制台检查供应商与 API Key。";
        }
        if (lower.contains("invalid_api_key") || lower.contains("incorrect api key")
                || (lower.contains("authentication") && lower.contains("api"))) {
            return "模型供应商 API Key 无效或未配置，请在 Dify 控制台检查对应供应商凭证。";
        }
        if (lower.contains("insufficient_quota") || lower.contains("exceeded your current quota")
                || lower.contains("billing")
                // 智谱 GLM 429+1113：余额不足/无可用资源包，状态码是 429 但并非瞬时限流
                || lower.contains("余额不足") || lower.contains("无可用资源包")
                || lower.contains("\"code\":\"1113\"") || lower.contains("code: 1113")) {
            return "模型供应商余额不足或无可用资源包（GLM 错误码 1113），请充值或更换模型后重试。";
        }
        if (lower.contains("model_not_found")
                || (lower.contains("the model") && lower.contains("does not exist"))
                || (lower.contains("does not exist") && lower.contains("model"))) {
            return "指定的模型不存在或未开通，请在「模型配置」中更换可用模型。";
        }
        if (isRateLimitMessage(text)) {
            return "模型调用触发限流，请稍后重试或降低并发。";
        }
        if (text.startsWith("工作流执行失败")) {
            String detail = text.substring("工作流执行失败".length()).replaceFirst("^[：:\\s]+", "").trim();
            if (!detail.isEmpty()) {
                String nested = humanizeModelError(detail);
                if (nested != null && !nested.isEmpty() && !nested.equals(detail)) {
                    return nested;
                }
                return "Dify 工作流执行失败：" + detail;
            }
            return "Dify 工作流执行失败，请到 Dify 应用运行日志查看详情。";
        }
        return text;
    }

    /** 是否为余额不足/配额用尽类错误（充值才能解决，退避重试无效）。 */
    public static boolean isQuotaExhaustedMessage(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        return lower.contains("insufficient_quota")
                || lower.contains("exceeded your current quota")
                || lower.contains("billing")
                || raw.contains("余额不足")
                || raw.contains("无可用资源包")
                || lower.contains("\"code\":\"1113\"")
                || lower.contains("code: 1113")
                || raw.contains("模型供应商余额不足");
    }

    /**
     * 是否为瞬态网络/流中断类错误（上游断流、连接重置、不完整读取）。
     * 重发一轮通常可恢复，与限流一样走退避重试。
     */
    public static boolean isTransientStreamError(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        return lower.contains("chunkedencodingerror")
                || lower.contains("connection broken")
                || lower.contains("incompleteread")
                || lower.contains("connection reset")
                || lower.contains("connection aborted")
                || lower.contains("remotedisconnected")
                || lower.contains("connection broken: incompletedread");
    }

    /**
     * 是否为模型供应商限流类错误（429 / rate limit / RPM 超限）。
     * 原始错误与人读文案都可识别，供审计流程做退避重试。
     */
    public static boolean isRateLimitMessage(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return false;
        }
        // 余额不足/配额用尽不是瞬时限流：GLM 以 429 状态码返回 1113，重试无意义
        if (isQuotaExhaustedMessage(raw)) {
            return false;
        }
        String lower = raw.trim().toLowerCase(Locale.ROOT);
        return lower.contains("rate limit")
                || lower.contains("too many requests")
                || lower.contains("429")
                || lower.contains("requests per minute")
                || lower.contains("requests per second")
                || lower.contains("model rate limit exceeded")
                || raw.contains("模型调用触发限流");
    }

    /** 判断是否为工作流/模型侧失败类可读消息（用于落库与前端展示，避免当成正常回答）。 */
    public static boolean isWorkflowFailureMessage(String message) {
        if (message == null || message.trim().isEmpty()) {
            return false;
        }
        String m = message.trim();
        return m.contains("工作流执行失败")
                || m.contains("没有可用的模型供应商")
                || m.contains("模型供应商 API Key")
                || m.contains("模型供应商额度不足")
                || m.contains("模型供应商余额不足")
                || m.contains("指定的模型不存在")
                || m.contains("模型调用触发限流")
                || m.contains("Dify 工作流执行失败")
                || m.toLowerCase(Locale.ROOT).contains("has no provider supported")
                || m.toLowerCase(Locale.ROOT).contains("plugininvokeerror");
    }

    // ── 事件数据类 ──────────────────────────────────────────────────────────────

    public static class StreamEvent {
        private String eventType;
        private String taskId;
        private String messageId;
        private String conversationId;
        private String answer;
        private String thinking;
        private String message;

        public String getEventType() { return eventType; }
        public void setEventType(String eventType) { this.eventType = eventType; }

        public String getTaskId() { return taskId; }
        public void setTaskId(String taskId) { this.taskId = taskId; }

        public String getMessageId() { return messageId; }
        public void setMessageId(String messageId) { this.messageId = messageId; }

        public String getConversationId() { return conversationId; }
        public void setConversationId(String conversationId) { this.conversationId = conversationId; }

        public String getAnswer() { return answer; }
        public void setAnswer(String answer) { this.answer = answer; }

        public String getThinking() { return thinking; }
        public void setThinking(String thinking) { this.thinking = thinking; }

        public String getMessage() { return message; }
        public void setMessage(String message) { this.message = message; }
    }
}
