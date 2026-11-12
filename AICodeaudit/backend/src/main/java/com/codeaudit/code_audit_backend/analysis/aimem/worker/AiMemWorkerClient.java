package com.codeaudit.code_audit_backend.analysis.aimem.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.aimem.AiMemEngineProperties;
import com.codeaudit.code_audit_backend.analysis.aimem.AiMemRunAbortedException;
import com.codeaudit.code_audit_backend.analysis.aimem.AiMemRunContext;
import com.codeaudit.common.error.ErrorCode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * ai-audit-worker 客户端（方案 S4-4a）：CLI 执行下发 + 轮询 + 取结果 + 取消。
 * CLI 配置（command/args/timeout）与 JVM 路径共用 AiMemEngineProperties；playbook 内联下发。
 * 等待期间响应 run 级中止（取消/预算），中止时 best-effort 通知 worker 取消。
 */
@Component
@Slf4j
public class AiMemWorkerClient {

    private final AiMemEngineProperties properties;

    @Value("${analysis.ai-mem.worker.enabled:false}")
    private boolean enabled;

    @Value("${analysis.ai-mem.worker.endpoint:http://127.0.0.1:18086}")
    private String endpoint;

    @Value("${analysis.ai-mem.worker.token:}")
    private String token;

    @Value("${analysis.ai-mem.worker.auth-header-name:X-Worker-Token}")
    private String authHeaderName;

    @Value("${analysis.ai-mem.worker.connect-timeout-ms:3000}")
    private int connectTimeoutMs;

    @Value("${analysis.ai-mem.worker.read-timeout-ms:60000}")
    private int readTimeoutMs;

    @Value("${analysis.ai-mem.worker.poll-interval-ms:1500}")
    private int pollIntervalMs;

    @Value("${analysis.ai-mem.worker.fallback-to-injvm:true}")
    private boolean fallbackToInjvm;

    /** 派发 endpoint 解析出口（引擎注册表动态路由，@Primary 注册表实现生效）。 */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    private com.codeaudit.code_audit_backend.analysis.worker.WorkerEndpointResolver endpointResolver;

    private volatile RestTemplate restTemplate;

    private final com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore workerLogStore;

    public AiMemWorkerClient(AiMemEngineProperties properties,
                             com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore workerLogStore) {
        this.properties = properties;
        this.workerLogStore = workerLogStore;
    }

    /** 启用即必填（对齐 verifier 侧 S3-4）：token 缺失直接启动失败，禁止无鉴权互通。 */
    @javax.annotation.PostConstruct
    void validateConfig() {
        if (enabled && StringUtils.hasText(endpoint) && !StringUtils.hasText(token)) {
            throw new IllegalStateException("analysis.ai-mem.worker.enabled=true 时 token 必填"
                    + "（analysis.ai-mem.worker.token / AI_MEM_WORKER_TOKEN），禁止无鉴权启用");
        }
    }

    public boolean remoteAvailable() {
        return enabled && StringUtils.hasText(endpoint);
    }

    public boolean isFallbackToInjvm() {
        return fallbackToInjvm;
    }

    /** 远程执行 CLI 并阻塞至终态；返回 CLI 原始产物（findings JSON）。 */
    public String executeCliRemotely(AnalysisRequest request, Path artifactPath,
                                     String playbookContent, AiMemRunContext runContext) throws IOException {
        checkAbort(runContext);
        String runId = request.getAnalysisRunId();
        AiAuditRunRequest body = AiAuditRunRequest.builder()
                .analysisRunId(runId)
                .projectId(request.getProjectId())
                .artifactPath(artifactPath.toAbsolutePath().toString())
                .cliCommand(properties.getCliCommand())
                .cliArgs(cliArgTemplates())
                .playbookContent(playbookContent)
                .timeoutSeconds(properties.getCliTimeoutSeconds())
                .build();
        AiAuditRunHandle handle = exchange(endpointUrl() + "/worker/v1/ai-audit/runs",
                HttpMethod.POST, new HttpEntity<AiAuditRunRequest>(body, headers()), AiAuditRunHandle.class);
        if (handle == null || !runId.equals(handle.getAnalysisRunId())) {
            throw new IOException("ai-audit worker 返回的 analysisRunId 与请求不一致: " + runId);
        }
        try {
            return awaitResult(runId, runContext, request);
        } catch (AiMemRunAbortedException aborted) {
            pullAndSaveWorkerLogs(request, runId);
            cancelQuietly(runId);
            throw aborted;
        } catch (IOException failure) {
            // A failed poll may otherwise fall back to local execution while the
            // accepted remote run is still consuming resources.
            cancelQuietly(runId);
            checkAbort(runContext);
            throw failure;
        }
    }

    private String awaitResult(String runId, AiMemRunContext runContext,
                                 AnalysisRequest request) throws IOException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(properties.getRunTimeoutSeconds());
        long interval = Math.max(200, pollIntervalMs);
        while (true) {
            checkAwaitAbort(runContext, deadline, runId);
            AiAuditRunStatus status = exchange(endpointUrl() + "/worker/v1/ai-audit/runs/" + runId,
                    HttpMethod.GET, new HttpEntity<Void>(headers()), AiAuditRunStatus.class);
            checkAwaitAbort(runContext, deadline, runId);
            String state = status != null ? status.getState() : null;
            if ("COMPLETED".equalsIgnoreCase(state)) {
                pullAndSaveWorkerLogs(request, runId);
                AiAuditRunResult result = exchange(endpointUrl() + "/worker/v1/ai-audit/runs/" + runId + "/result",
                        HttpMethod.GET, new HttpEntity<Void>(headers()), AiAuditRunResult.class);
                checkAwaitAbort(runContext, deadline, runId);
                if (result == null || result.getPayload() == null) {
                    throw new IOException("ai-audit worker 未返回 CLI 产物: " + runId);
                }
                return result.getPayload();
            }
            if ("FAILED".equalsIgnoreCase(state) || "TIMEOUT".equalsIgnoreCase(state)
                    || "CANCELLED".equalsIgnoreCase(state)) {
                pullAndSaveWorkerLogs(request, runId);
                String message = status != null && StringUtils.hasText(status.getMessage())
                        ? status.getMessage() : state;
                throw new IOException("ai-audit worker run 终态=" + state + ": " + trim(message));
            }
            try {
                TimeUnit.NANOSECONDS.sleep(Math.min(TimeUnit.MILLISECONDS.toNanos(interval),
                        Math.max(0L, deadline - System.nanoTime())));
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                checkAbort(runContext);
            }
        }
    }

    /**
     * HTTP 通道日志拉取（ADR-5）：终态/中止/超时尽力拉一次 worker 日志尾部，经
     * WorkerLogStore 落盘（脱敏单点）。拉取失败不影响任务结果。
     */
    private void pullAndSaveWorkerLogs(AnalysisRequest request, String runId) {
        try {
            String text = exchange(
                    endpointUrl() + "/worker/v1/ai-audit/runs/" + runId + "/logs?tail=5000",
                    HttpMethod.GET, new HttpEntity<Void>(headers()), String.class);
            if (text != null && !text.trim().isEmpty()) {
                workerLogStore.saveHttpPull(com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore.OWNER_TASK,
                        com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore.taskLogId(request),
                        "AI_MEM", "http", text, false);
            }
        } catch (Exception error) {
            log.debug("拉取 ai-audit worker 日志失败 runId={} reason={}", runId, error.getMessage());
        }
    }

    private static void checkAbort(AiMemRunContext runContext) {
        runContext.checkAbort();
        if (Thread.currentThread().isInterrupted()) {
            throw new AiMemRunAbortedException(ErrorCode.AI_MEM_CANCELLED,
                    "ai-audit worker 等待被中断");
        }
    }

    private static void checkAwaitAbort(AiMemRunContext runContext, long deadline, String runId) {
        checkAbort(runContext);
        if (System.nanoTime() >= deadline) {
            throw new AiMemRunAbortedException(ErrorCode.AI_MEM_RUN_TIMEOUT,
                    "ai-audit worker 等待终态超时: " + runId);
        }
    }

    private void cancelQuietly(String runId) {
        // HTTP implementations may reject I/O on an interrupted thread. Restore
        // the caller's cancellation signal after the best-effort cleanup request.
        boolean interrupted = Thread.interrupted();
        try {
            exchange(endpointUrl() + "/worker/v1/ai-audit/runs/" + runId + "/cancel",
                    HttpMethod.POST, new HttpEntity<Void>(headers()), String.class);
        } catch (Exception error) {
            log.debug("取消 ai-audit worker run 失败 runId={} reason={}", runId, error.getMessage());
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /** CLI 参数模板：优先 cli.args JSON 数组；未配置回落旧模板空白 split（与 JVM 路径同源）。 */
    List<String> cliArgTemplates() {
        String json = properties.getCliArgs();
        if (StringUtils.hasText(json)) {
            try {
                com.alibaba.fastjson2.JSONArray array = com.alibaba.fastjson2.JSONArray.parseArray(json);
                List<String> values = new ArrayList<String>();
                for (int i = 0; i < array.size(); i++) {
                    String value = array.getString(i);
                    if (StringUtils.hasText(value)) {
                        values.add(value.trim());
                    }
                }
                if (!values.isEmpty()) {
                    return values;
                }
            } catch (Exception ignored) {
                // 回落旧模板
            }
        }
        String template = properties.getCliArgTemplate();
        if (!StringUtils.hasText(template)) {
            return Collections.emptyList();
        }
        List<String> values = new ArrayList<String>();
        for (String part : template.trim().split("\\s+")) {
            if (StringUtils.hasText(part)) {
                values.add(part);
            }
        }
        return values;
    }

    private <T> T exchange(String url, HttpMethod method, HttpEntity<?> entity, Class<T> type) throws IOException {
        try {
            ResponseEntity<T> response = restTemplate().exchange(url, method, entity, type);
            return response.getBody();
        } catch (HttpClientErrorException.Unauthorized unauthorized) {
            throw new IOException("ai-audit worker 鉴权失败（401）：检查 analysis.ai-mem.worker.token 配置",
                    unauthorized);
        } catch (RestClientException error) {
            throw new IOException("ai-audit worker 调用失败: " + trim(error.getMessage()), error);
        }
    }

    private HttpHeaders headers() {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setAccept(Collections.singletonList(MediaType.APPLICATION_JSON));
        if (StringUtils.hasText(token)) {
            headers.set(StringUtils.hasText(authHeaderName) ? authHeaderName : "X-Worker-Token", token.trim());
        }
        return headers;
    }

    private String endpointUrl() {
        String base = endpoint.trim().replaceAll("/+$", "");
        com.codeaudit.code_audit_backend.analysis.worker.WorkerEndpointResolver resolver = endpointResolver;
        return resolver == null ? base : resolver.resolve("AI_MEM", base);
    }

    RestTemplate restTemplate() {
        RestTemplate current = restTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (restTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(Math.max(100, connectTimeoutMs));
                factory.setReadTimeout(Math.max(1000, readTimeoutMs));
                restTemplate = new RestTemplate(factory);
            }
            return restTemplate;
        }
    }

    private static String trim(String value) {
        if (value == null) {
            return "";
        }
        return value.length() > 240 ? value.substring(0, 240) : value;
    }
}
