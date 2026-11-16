package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisHandle;
import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.AnalysisState;
import com.codeaudit.code_audit_backend.analysis.AnalysisStatus;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestTemplate;
import org.springframework.http.client.SimpleClientHttpRequestFactory;

import java.util.Collections;

@Slf4j
@Component
@RequiredArgsConstructor
public class GoDeepWorkerClient {

    private static final String RUNS_PATH = "/worker/v1/analysis-runs";
    private static final String AST_DUMP_PATH = "/worker/v1/ast-dump";
    private static final String SYMBOL_AT_PATH = "/worker/v1/symbol-at";
    private static final String CAPABILITIES_PATH = "/worker/v1/capabilities";
    private final GoDeepWorkerProperties properties;
    private final WorkerLogStore workerLogStore;
    private volatile RestTemplate restTemplate;
    /** ast-dump 专用 client：同步轻量调用，超时与 analysis-runs 的长轮询配置解耦。 */
    private volatile RestTemplate astDumpRestTemplate;
    /** capabilities 探测：短超时，失败视为 worker 不可达。 */
    private volatile RestTemplate capabilitiesRestTemplate;

    public boolean remoteAvailable() {
        return properties.remoteAvailable();
    }

    public AnalysisHandle submit(AnalysisRequest request) {
        assertRemoteConfigured();
        AnalysisHandle body;
        try {
            ResponseEntity<AnalysisHandle> response = restTemplate().exchange(
                    properties.normalizedEndpoint() + RUNS_PATH,
                    HttpMethod.POST,
                    new HttpEntity<AnalysisRequest>(request, headers()),
                    AnalysisHandle.class);
            body = response.getBody();
        } catch (RuntimeException submitError) {
            // 提交失败无 runId 可拉日志，但失败本身必须落盘（含 endpoint，便于定位连不通/401）
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "GO_DEEP", WorkerLogStore.SOURCE_SUBMIT_FAILED,
                    "HTTP worker 提交失败 endpoint=" + properties.normalizedEndpoint() + RUNS_PATH
                            + "\n" + submitError);
            throw submitError;
        }
        if (body == null || !StringUtils.hasText(body.getAnalysisRunId())) {
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "GO_DEEP", WorkerLogStore.SOURCE_SUBMIT_FAILED,
                    "HTTP worker 提交响应缺少 analysisRunId endpoint="
                            + properties.normalizedEndpoint() + RUNS_PATH);
            throw new IllegalStateException("GO_DEEP Worker 未返回 analysisRunId");
        }
        return body;
    }

    public AnalysisStatus query(String analysisRunId) {
        assertRemoteConfigured();
        ResponseEntity<AnalysisStatus> response = restTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + analysisRunId,
                HttpMethod.GET,
                new HttpEntity<Void>(null, headers()),
                AnalysisStatus.class);
        return response.getBody();
    }

    public AnalysisResult collectBlocking(String analysisRunId) {
        return collectBlocking(analysisRunId, null);
    }

    /** 带任务上下文的重载：终态/超时尽力拉取 worker 日志（ADR-5）。 */
    public AnalysisResult collectBlocking(String analysisRunId, AnalysisRequest request) {
        return collectBlocking(analysisRunId, request, null);
    }

    /**
     * 带轮询回调的重载（进度细化 2026-11-16）：每轮 poll 拿到非终态 worker state 后回调
     * （引擎层桥接 WorkerPhaseProgressBridge 用）；回调异常不阻断轮询。
     */
    public AnalysisResult collectBlocking(String analysisRunId, AnalysisRequest request,
                                          java.util.function.Consumer<String> onPollState) {
        long deadline = System.currentTimeMillis()
                + Math.max(1, properties.getPollTimeoutSeconds()) * 1000L;
        while (System.currentTimeMillis() <= deadline) {
            AnalysisStatus status;
            try {
                status = query(analysisRunId);
            } catch (RuntimeException pollError) {
                // 轮询失败必须落盘：worker 崩溃重启（conn refused）或重启后 run 状态
                // 丢失（404 NOT_FOUND）曾完全不留痕，任务日志抽屉呈"无日志"空态。
                workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                        "GO_DEEP", WorkerLogStore.SOURCE_POLL_FAILED,
                        "HTTP worker 轮询失败 runId=" + analysisRunId
                                + " endpoint=" + properties.normalizedEndpoint() + RUNS_PATH + "/" + analysisRunId
                                + "\n" + pollError);
                throw pollError;
            }
            AnalysisState state = status != null ? status.getState() : null;
            if (state == AnalysisState.COMPLETED) {
                pullAndSaveWorkerLogs(request, analysisRunId);
                return collect(analysisRunId);
            }
            if (state == AnalysisState.FAILED
                    || state == AnalysisState.CANCELLED
                    || state == AnalysisState.TIMEOUT) {
                pullAndSaveWorkerLogs(request, analysisRunId);
                String message = status != null && StringUtils.hasText(status.getMessage())
                        ? status.getMessage() : "GO_DEEP Worker 分析失败: " + state;
                throw new IllegalStateException(message);
            }
            if (onPollState != null) {
                try {
                    onPollState.accept(state != null ? state.name() : "UNKNOWN");
                } catch (Exception ignored) {
                    // 回调仅用于进度观测，失败不阻断轮询
                }
            }
            sleepQuietly(Math.max(100, properties.getPollIntervalMillis()));
        }
        pullAndSaveWorkerLogs(request, analysisRunId);
        throw new IllegalStateException("GO_DEEP Worker 等待超时: " + analysisRunId);
    }

    /**
     * HTTP 通道日志拉取：终态/超时尽力拉一次 worker 环形缓冲尾部，经 WorkerLogStore
     * 落盘（脱敏单点）。拉取失败/拉到空日志均留痕（区分"拉到了但 worker 无输出"
     * 与"拉取本身失败"），不影响任务结果。
     */
    private void pullAndSaveWorkerLogs(AnalysisRequest request, String runId) {
        try {
            ResponseEntity<String> logsResp = restTemplate().exchange(
                    properties.normalizedEndpoint() + RUNS_PATH + "/" + runId + "/logs?tail=5000",
                    HttpMethod.GET,
                    new HttpEntity<Void>(null, headers()),
                    String.class);
            String text = logsResp.getBody();
            if (text != null && !text.trim().isEmpty()) {
                workerLogStore.saveHttpPull(WorkerLogStore.OWNER_TASK,
                        WorkerLogStore.taskLogId(request), "GO_DEEP", "http", text, false);
            } else {
                workerLogStore.saveHttpPull(WorkerLogStore.OWNER_TASK,
                        WorkerLogStore.taskLogId(request), "GO_DEEP", "http",
                        "# worker 日志为空 runId=" + runId, false);
            }
        } catch (Exception ex) {
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "GO_DEEP", WorkerLogStore.SOURCE_LOG_PULL_FAILED,
                    "worker 日志拉取失败 runId=" + runId + " reason=" + ex.getMessage());
            log.debug("[GO_DEEP] 拉取 worker 日志失败 runId={}: {}", runId, ex.getMessage());
        }
    }

    /** 测试注入点（MockRestServiceServer 绑定；仅 analysis-runs 主链路模板）。 */
    void setRestTemplateForTesting(RestTemplate restTemplate) {
        this.restTemplate = restTemplate;
    }

    public AnalysisResult collect(String analysisRunId) {
        assertRemoteConfigured();
        ResponseEntity<AnalysisResult> response = restTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + analysisRunId + "/result",
                HttpMethod.GET,
                new HttpEntity<Void>(null, headers()),
                AnalysisResult.class);
        AnalysisResult result = response.getBody();
        if (result == null) {
            throw new IllegalStateException("GO_DEEP Worker 未返回分析结果");
        }
        return result;
    }

    /**
     * 规则试跑：请求携带内联样例工件（inlineTextArtifacts），复用标准
     * analysis-runs 流程提交并阻塞等待完成。
     */
    public AnalysisResult preview(AnalysisRequest request) {
        AnalysisHandle handle = submit(request);
        return collectBlocking(handle.getAnalysisRunId(), request);
    }

    /**
     * 同步导出单文件 go/ast 文本（worker-v1 ast-dump）。
     * 源码语法错误以 200 + parseError 带内返回，本方法不视为失败。
     */
    public GoAstDumpResponse astDump(String entryName, String sourceText) {
        assertRemoteConfigured();
        java.util.Map<String, Object> body = new java.util.HashMap<String, Object>();
        body.put("entryName", entryName);
        body.put("sourceText", sourceText);
        ResponseEntity<GoAstDumpResponse> response = astDumpRestTemplate().exchange(
                properties.normalizedEndpoint() + AST_DUMP_PATH,
                HttpMethod.POST,
                new HttpEntity<java.util.Map<String, Object>>(body, headers()),
                GoAstDumpResponse.class);
        GoAstDumpResponse result = response.getBody();
        if (result == null || !StringUtils.hasText(result.getAstText())) {
            throw new IllegalStateException("GO_DEEP Worker 未返回 astText");
        }
        return result;
    }

    /**
     * 探测 Worker 交互/分析能力位（worker-v1 capabilities）。
     * 未启用或网络失败时返回 {@code null}（由聚合层标记 workerReachable=false）。
     */
    public WorkerCapabilitiesResponse capabilities() {
        if (!remoteAvailable()) {
            return null;
        }
        try {
            ResponseEntity<WorkerCapabilitiesResponse> response = capabilitiesRestTemplate().exchange(
                    properties.normalizedEndpoint() + CAPABILITIES_PATH,
                    HttpMethod.GET,
                    new HttpEntity<Void>(null, headers()),
                    WorkerCapabilitiesResponse.class);
            return response.getBody();
        } catch (Exception ex) {
            return null;
        }
    }

    /**
     * 同步解析单文件内偏移处的标识符（worker-v1 symbol-at）。
     * 复用 ast-dump 的短超时 client；语法错误 / 未命中以 200 带内返回，不视为异常。
     */
    public GoSymbolAtResponse symbolAt(String entryName, String sourceText, int offset) {
        assertRemoteConfigured();
        java.util.Map<String, Object> body = new java.util.HashMap<String, Object>();
        body.put("entryName", entryName);
        body.put("sourceText", sourceText);
        body.put("offset", offset);
        ResponseEntity<GoSymbolAtResponse> response = astDumpRestTemplate().exchange(
                properties.normalizedEndpoint() + SYMBOL_AT_PATH,
                HttpMethod.POST,
                new HttpEntity<java.util.Map<String, Object>>(body, headers()),
                GoSymbolAtResponse.class);
        GoSymbolAtResponse result = response.getBody();
        if (result == null) {
            throw new IllegalStateException("GO_DEEP Worker 未返回 symbol-at 结果");
        }
        return result;
    }

    public void cancel(String analysisRunId) {
        if (!remoteAvailable()) {
            return;
        }
        restTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + analysisRunId + "/cancel",
                HttpMethod.POST,
                new HttpEntity<Void>(null, headers()),
                Void.class);
    }

    private HttpHeaders headers() {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setAccept(Collections.singletonList(MediaType.APPLICATION_JSON));
        if (StringUtils.hasText(properties.getApiKey())) {
            headers.set(properties.getAuthHeaderName(), properties.getApiKey());
        }
        return headers;
    }

    private RestTemplate restTemplate() {
        RestTemplate current = restTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (restTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(Math.max(100, properties.getConnectTimeoutMillis()));
                factory.setReadTimeout(Math.max(1000, properties.getReadTimeoutMillis()));
                restTemplate = new RestTemplate(factory);
            }
            return restTemplate;
        }
    }

    private RestTemplate astDumpRestTemplate() {
        RestTemplate current = astDumpRestTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (astDumpRestTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(Math.max(100, properties.getAstDumpConnectTimeoutMillis()));
                factory.setReadTimeout(Math.max(100, properties.getAstDumpReadTimeoutMillis()));
                astDumpRestTemplate = new RestTemplate(factory);
            }
            return astDumpRestTemplate;
        }
    }

    private RestTemplate capabilitiesRestTemplate() {
        RestTemplate current = capabilitiesRestTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (capabilitiesRestTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                // 能力探测：比 ast-dump 更短，失败即视为不可达
                factory.setConnectTimeout(Math.max(100, Math.min(3000, properties.getAstDumpConnectTimeoutMillis())));
                factory.setReadTimeout(Math.max(100, Math.min(3000, properties.getAstDumpReadTimeoutMillis())));
                capabilitiesRestTemplate = new RestTemplate(factory);
            }
            return capabilitiesRestTemplate;
        }
    }

    private void assertRemoteConfigured() {
        if (!remoteAvailable()) {
            throw new IllegalStateException("GO_DEEP Worker 未启用或 endpoint 为空");
        }
    }

    private void sleepQuietly(int millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("GO_DEEP Worker 等待被中断", e);
        }
    }
}
