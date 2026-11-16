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

@Slf4j
@Component
@RequiredArgsConstructor
public class JavaDeepWorkerClient {

    private static final String RUNS_PATH = "/worker/v1/analysis-runs";
    private static final String PREVIEW_PATH = "/worker/v1/rule-preview";
    private static final String CAPABILITIES_PATH = "/worker/v1/capabilities";
    private static final String INSPECT_AST_PATH = "/worker/v1/inspect/ast";
    private static final String INSPECT_SYNTAX_TREE_PATH = "/worker/v1/inspect/syntax-tree";
    private static final String INSPECT_CPG_PATH = "/worker/v1/inspect/cpg";

    private final JavaDeepWorkerProperties properties;
    private final WorkerLogStore workerLogStore;

    private volatile RestTemplate restTemplate;
    private volatile RestTemplate capabilitiesRestTemplate;

    public boolean remoteAvailable() {
        return properties.remoteAvailable();
    }

    public boolean inspectAvailable() {
        return properties.inspectAvailable();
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
                    "JAVA_DEEP", WorkerLogStore.SOURCE_SUBMIT_FAILED,
                    "HTTP worker 提交失败 endpoint=" + properties.normalizedEndpoint() + RUNS_PATH
                            + "\n" + submitError);
            throw submitError;
        }
        if (body == null || !StringUtils.hasText(body.getAnalysisRunId())) {
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "JAVA_DEEP", WorkerLogStore.SOURCE_SUBMIT_FAILED,
                    "HTTP worker 提交响应缺少 analysisRunId endpoint="
                            + properties.normalizedEndpoint() + RUNS_PATH);
            throw new IllegalStateException("JAVA_DEEP Worker 未返回 analysisRunId");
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
        long deadline = System.currentTimeMillis() + Math.max(1, properties.getPollTimeoutSeconds()) * 1000L;
        while (System.currentTimeMillis() <= deadline) {
            AnalysisStatus status = query(analysisRunId);
            AnalysisState state = status != null ? status.getState() : null;
            if (state == AnalysisState.COMPLETED) {
                pullAndSaveWorkerLogs(request, analysisRunId);
                return collect(analysisRunId);
            }
            if (state == AnalysisState.FAILED || state == AnalysisState.CANCELLED || state == AnalysisState.TIMEOUT) {
                pullAndSaveWorkerLogs(request, analysisRunId);
                String message = status != null && StringUtils.hasText(status.getMessage())
                        ? status.getMessage()
                        : "JAVA_DEEP Worker 分析失败: " + state;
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
        throw new IllegalStateException("JAVA_DEEP Worker 等待超时: " + analysisRunId);
    }

    /**
     * HTTP 通道日志拉取：终态/超时尽力拉一次 worker 日志尾部，经 WorkerLogStore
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
                        WorkerLogStore.taskLogId(request), "JAVA_DEEP", "http", text, false);
            } else {
                workerLogStore.saveHttpPull(WorkerLogStore.OWNER_TASK,
                        WorkerLogStore.taskLogId(request), "JAVA_DEEP", "http",
                        "# worker 日志为空 runId=" + runId, false);
            }
        } catch (Exception ex) {
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "JAVA_DEEP", WorkerLogStore.SOURCE_LOG_PULL_FAILED,
                    "worker 日志拉取失败 runId=" + runId + " reason=" + ex.getMessage());
            log.debug("[JAVA_DEEP] 拉取 worker 日志失败 runId={}: {}", runId, ex.getMessage());
        }
    }

    /** 测试注入点（MockRestServiceServer 绑定）。 */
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
            throw new IllegalStateException("JAVA_DEEP Worker 未返回分析结果");
        }
        return result;
    }

    public AnalysisResult preview(AnalysisRequest request) {
        assertRemoteConfigured();
        ResponseEntity<AnalysisResult> response = restTemplate().exchange(
                properties.normalizedEndpoint() + PREVIEW_PATH,
                HttpMethod.POST,
                new HttpEntity<AnalysisRequest>(request, headers()),
                AnalysisResult.class);
        AnalysisResult result = response.getBody();
        if (result == null) {
            throw new IllegalStateException("JAVA_DEEP Worker 未返回规则试跑结果");
        }
        return result;
    }

    /**
     * 探测 Worker capabilities（含可选 auditDialect）；失败返回 null，不抛。
     * 独立短超时，避免复用分析 RestTemplate 的长 readTimeout。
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
        } catch (Exception e) {
            return null;
        }
    }

    /** E-04：单文件 .java 结构树。worker 不可达由调用方降级到 JVM 门面。 */
    public WorkerInspectResponses.AstResponse inspectAst(String entryName, String sourceText) {
        return inspectAst(entryName, sourceText, null);
    }

    public WorkerInspectResponses.AstResponse inspectAst(String entryName, String sourceText, String classBytesBase64) {
        return postInspect(INSPECT_AST_PATH, entryName, sourceText, classBytesBase64);
    }

    /** E-04 第二刀：单文件 .java 具体语法树。 */
    public WorkerInspectResponses.AstResponse inspectSyntaxTree(String entryName, String sourceText) {
        return postInspect(INSPECT_SYNTAX_TREE_PATH, entryName, sourceText);
    }

    public WorkerInspectResponses.CpgResponse inspectCpg(String entryName, String sourceText) {
        return inspectCpg(entryName, sourceText, null);
    }

    public WorkerInspectResponses.CpgResponse inspectCpg(String entryName, String sourceText, String classBytesBase64) {
        assertRemoteConfigured();
        java.util.Map<String, Object> body = new java.util.LinkedHashMap<String, Object>();
        body.put("entryName", entryName);
        body.put("sourceText", sourceText);
        if (classBytesBase64 != null) {
            body.put("classBytesBase64", classBytesBase64);
        }
        ResponseEntity<WorkerInspectResponses.CpgResponse> response = restTemplate().exchange(
                properties.normalizedEndpoint() + INSPECT_CPG_PATH,
                HttpMethod.POST,
                new HttpEntity<java.util.Map<String, Object>>(body, headers()),
                WorkerInspectResponses.CpgResponse.class);
        WorkerInspectResponses.CpgResponse cpg = response.getBody();
        if (cpg == null) {
            throw new IllegalStateException("JAVA_DEEP Worker 未返回 inspect CPG");
        }
        return cpg;
    }

    private WorkerInspectResponses.AstResponse postInspect(String path, String entryName, String sourceText) {
        return postInspect(path, entryName, sourceText, null);
    }

    private WorkerInspectResponses.AstResponse postInspect(String path, String entryName, String sourceText,
                                                           String classBytesBase64) {
        assertRemoteConfigured();
        java.util.Map<String, Object> body = new java.util.LinkedHashMap<String, Object>();
        body.put("entryName", entryName);
        body.put("sourceText", sourceText);
        if (classBytesBase64 != null) {
            body.put("classBytesBase64", classBytesBase64);
        }
        ResponseEntity<WorkerInspectResponses.AstResponse> response = restTemplate().exchange(
                properties.normalizedEndpoint() + path,
                HttpMethod.POST,
                new HttpEntity<java.util.Map<String, Object>>(body, headers()),
                WorkerInspectResponses.AstResponse.class);
        WorkerInspectResponses.AstResponse ast = response.getBody();
        if (ast == null) {
            throw new IllegalStateException("JAVA_DEEP Worker 未返回 inspect " + path);
        }
        return ast;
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
        headers.setAccept(java.util.Collections.singletonList(MediaType.APPLICATION_JSON));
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

    private RestTemplate capabilitiesRestTemplate() {
        RestTemplate current = capabilitiesRestTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (capabilitiesRestTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(1000);
                factory.setReadTimeout(3000);
                capabilitiesRestTemplate = new RestTemplate(factory);
            }
            return capabilitiesRestTemplate;
        }
    }

    private void assertRemoteConfigured() {
        if (!remoteAvailable()) {
            throw new IllegalStateException("JAVA_DEEP Worker 未启用或 endpoint 为空");
        }
    }

    private void sleepQuietly(int millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("JAVA_DEEP Worker 等待被中断", e);
        }
    }
}
