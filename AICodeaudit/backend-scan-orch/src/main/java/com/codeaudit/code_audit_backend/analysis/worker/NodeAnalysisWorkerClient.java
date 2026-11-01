package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestTemplate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Component
@RequiredArgsConstructor
@Slf4j
public class NodeAnalysisWorkerClient {

    private static final String RUNS_PATH = "/worker/v1/analysis-runs";
    private static final String CAPABILITIES_PATH = "/worker/v1/capabilities";

    private final NodeWorkerProperties properties;
    private final ObjectMapper objectMapper;
    private final WorkerLogStore workerLogStore;
    private volatile RestTemplate remoteRestTemplate;

    public boolean localAvailable() {
        return properties.localAvailable();
    }

    public boolean remoteAvailable() {
        return properties.remoteAvailable();
    }

    public Map<String, Object> analyze(Path projectDirectory) throws IOException {
        return analyze(projectDirectory, null);
    }

    public Map<String, Object> analyze(Path projectDirectory, AnalysisRequest request) throws IOException {
        if (!localAvailable()) {
            throw new IllegalStateException("NODE Worker is not enabled or scriptPath is empty");
        }
        Path output = Files.createTempFile("node-facts-", ".json");
        List<String> command = new ArrayList<String>();
        command.add(properties.getCommand());
        command.add(properties.getScriptPath());
        command.add("--project");
        command.add(projectDirectory.toAbsolutePath().toString());
        command.add("--output");
        command.add(output.toAbsolutePath().toString());
        if (request != null && request.getRuleCodes() != null && !request.getRuleCodes().isEmpty()) {
            command.add("--enabled-rules");
            command.add(String.join(",", request.getRuleCodes()));
        }
        if (request != null && request.getChangedFiles() != null && !request.getChangedFiles().isEmpty()) {
            command.add("--changed-files");
            command.add(String.join(",", request.getChangedFiles()));
        }
        if (request != null && request.getMaxCallDepth() != null) {
            command.add("--max-call-depth");
            command.add(String.valueOf(request.getMaxCallDepth()));
        }
        if (request != null && request.getCandidateSinkMethods() != null
                && !request.getCandidateSinkMethods().isEmpty()) {
            command.add("--candidate-sinks");
            command.add(String.join(",", request.getCandidateSinkMethods()));
        }
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        Process process;
        com.codeaudit.common.log.BoundedProcessLogCapture capture;
        try {
            process = pb.start();
            // 输出捕获与等待并发（排水防伪超时），有界落盘到 logs/worker/task-<taskId>.log
            capture = workerLogStore
                    .newCapture(process.getInputStream(), WorkerLogStore.OWNER_TASK,
                            WorkerLogStore.taskLogId(request))
                    .start();
        } catch (IOException spawnError) {
            // spawn 失败也要留痕：否则日志抽屉只剩误导性"未接入日志通道"空态
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "NODE_SAST", WorkerLogStore.SOURCE_SPAWN_FAILED,
                    "CLI worker 进程启动失败 command=" + command.get(0) + "\n" + spawnError);
            throw spawnError;
        }
        boolean completed;
        try {
            completed = process.waitFor(Math.max(1, properties.getTimeoutSeconds()), TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            capture.awaitDrain(2000);
            throw new IOException("NODE worker interrupted", e);
        }
        if (!completed) {
            process.destroyForcibly();
        }
        capture.awaitDrain(2000);
        if (capture.isFileDegraded()) {
            log.warn("[NODE_WORKER] 日志文件降级 taskId={}：仅保留异常消息尾部", WorkerLogStore.taskLogId(request));
        }
        String tail = capture.tail();
        if (!completed) {
            throw new IOException("NODE worker timed out after " + properties.getTimeoutSeconds()
                    + "s; worker tail:\n" + tail + capture.truncationNote());
        }
        int code = process.exitValue();
        if (code != 0) {
            throw new IOException("NODE worker exit " + code + ": " + tail + capture.truncationNote());
        }
        byte[] json = Files.readAllBytes(output);
        Files.deleteIfExists(output);
        return objectMapper.readValue(json, new TypeReference<Map<String, Object>>() { });
    }

    public Map<String, Object> analyzeRemote(AnalysisRequest request, Path artifactPath) throws IOException {
        assertRemoteConfigured();
        HttpHeaders headers = headers();
        java.util.LinkedHashMap<String, Object> body = new java.util.LinkedHashMap<String, Object>();
        body.put("engine", "NODE_SAST");
        body.put("analysisRunId", sanitizeRunId(request.getAnalysisRunId()));
        body.put("artifactPath", artifactPath.toAbsolutePath().toString());
        if (request.getRuleCodes() != null && !request.getRuleCodes().isEmpty()) {
            java.util.LinkedHashMap<String, Object> pack = new java.util.LinkedHashMap<String, Object>();
            pack.put("enabledRules", request.getRuleCodes());
            body.put("rulePack", pack);
            body.put("ruleCodes", request.getRuleCodes());
        }
        if (request.getChangedFiles() != null) {
            body.put("changedFiles", request.getChangedFiles());
        }
        if (request.getMaxCallDepth() != null) {
            body.put("maxCallDepth", request.getMaxCallDepth());
        }
        if (request.getCandidateSinkMethods() != null && !request.getCandidateSinkMethods().isEmpty()) {
            body.put("candidateSinkMethods", request.getCandidateSinkMethods());
        }
        ResponseEntity<Map<String, Object>> submitted;
        try {
            submitted = remoteRestTemplate().exchange(
                    properties.normalizedEndpoint() + RUNS_PATH,
                    HttpMethod.POST,
                    new HttpEntity<Map<String, Object>>(body, headers()),
                    new ParameterizedTypeReference<Map<String, Object>>() { });
        } catch (RuntimeException submitError) {
            // 提交失败无 runId 可拉日志，但失败本身必须落盘（含 endpoint，便于定位连不通/401）
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "NODE_SAST", WorkerLogStore.SOURCE_SUBMIT_FAILED,
                    "HTTP worker 提交失败 endpoint=" + properties.normalizedEndpoint() + RUNS_PATH
                            + "\n" + submitError);
            throw submitError;
        }
        Map<String, Object> handle = submitted.getBody();
        if (handle == null || handle.get("analysisRunId") == null) {
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "NODE_SAST", WorkerLogStore.SOURCE_SUBMIT_FAILED,
                    "HTTP worker 提交响应缺少 analysisRunId endpoint="
                            + properties.normalizedEndpoint() + RUNS_PATH);
            throw new IOException("NODE worker did not return analysisRunId");
        }
        String runId = String.valueOf(handle.get("analysisRunId"));
        long deadline = System.currentTimeMillis() + Math.max(1, properties.getHttpPollTimeoutSeconds()) * 1000L;
        while (System.currentTimeMillis() <= deadline) {
            ResponseEntity<Map<String, Object>> statusResp;
            try {
                statusResp = remoteRestTemplate().exchange(
                        properties.normalizedEndpoint() + RUNS_PATH + "/" + runId,
                        HttpMethod.GET,
                        new HttpEntity<Void>(null, headers),
                        new ParameterizedTypeReference<Map<String, Object>>() { });
            } catch (RuntimeException pollError) {
                // 轮询失败必须落盘：worker 崩溃/重启造成的 GET 失败不留痕时，
                // 任务日志抽屉只剩误导性空态
                workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                        "NODE_SAST", WorkerLogStore.SOURCE_POLL_FAILED,
                        "HTTP worker 轮询失败 runId=" + runId
                                + " endpoint=" + properties.normalizedEndpoint() + RUNS_PATH + "/" + runId
                                + "\n" + pollError);
                throw pollError;
            }
            Map<String, Object> status = statusResp.getBody();
            String state = status == null ? null : String.valueOf(status.get("state"));
            if ("COMPLETED".equals(state)) {
                pullAndSaveWorkerLogs(request, runId);
                ResponseEntity<Map<String, Object>> resultResp = remoteRestTemplate().exchange(
                        properties.normalizedEndpoint() + RUNS_PATH + "/" + runId + "/result",
                        HttpMethod.GET,
                        new HttpEntity<Void>(null, headers),
                        new ParameterizedTypeReference<Map<String, Object>>() { });
                return resultResp.getBody();
            }
            if ("FAILED".equals(state) || "CANCELLED".equals(state) || "TIMEOUT".equals(state)) {
                pullAndSaveWorkerLogs(request, runId);
                throw new IOException("NODE worker " + state + failureDetail(runId));
            }
            try {
                Thread.sleep(Math.max(100, properties.getHttpPollIntervalMillis()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("poll interrupted", e);
            }
        }
        pullAndSaveWorkerLogs(request, runId);
        throw new IOException("NODE worker poll timeout");
    }

    /**
     * FAILED 终态取 result.warnings 首条消息并入异常文本——worker 侧真实失败原因
     * （"分析失败：…"）直达调度日志与 error_message，不再只剩 "NODE worker FAILED"。
     * 取不到 detail 时返回空串，不影响原失败语义。
     */
    private String failureDetail(String runId) {
        try {
            ResponseEntity<Map<String, Object>> resultResp = remoteRestTemplate().exchange(
                    properties.normalizedEndpoint() + RUNS_PATH + "/" + runId + "/result",
                    HttpMethod.GET,
                    new HttpEntity<Void>(null, headers()),
                    new ParameterizedTypeReference<Map<String, Object>>() { });
            Map<String, Object> result = resultResp.getBody();
            Object warnings = result == null ? null : result.get("warnings");
            if (warnings instanceof List && !((List<?>) warnings).isEmpty()) {
                Object first = ((List<?>) warnings).get(0);
                if (first instanceof Map) {
                    Object message = ((Map<?, ?>) first).get("message");
                    if (message != null && !String.valueOf(message).trim().isEmpty()) {
                        return ": " + message;
                    }
                }
            }
        } catch (Exception ignored) {
            // 详情尽力而为：失败本身已由状态轮询确定
        }
        return "";
    }

    /**
     * HTTP 通道日志拉取（ADR-5）：终态/超时尽力拉一次 worker 环形缓冲尾部，
     * 经 WorkerLogStore 落盘（脱敏单点）。拉取失败/拉到空日志均留痕（区分
     * "拉到了但 worker 无输出"与"拉取本身失败"），不影响任务结果。
     */
    private void pullAndSaveWorkerLogs(AnalysisRequest request, String runId) {
        try {
            ResponseEntity<String> logsResp = remoteRestTemplate().exchange(
                    properties.normalizedEndpoint() + RUNS_PATH + "/" + runId + "/logs?tail=5000",
                    HttpMethod.GET,
                    new HttpEntity<Void>(null, headers()),
                    String.class);
            String text = logsResp.getBody();
            if (text != null && !text.trim().isEmpty()) {
                workerLogStore.saveHttpPull(WorkerLogStore.OWNER_TASK,
                        WorkerLogStore.taskLogId(request), "NODE_SAST", "http", text, false);
            } else {
                workerLogStore.saveHttpPull(WorkerLogStore.OWNER_TASK,
                        WorkerLogStore.taskLogId(request), "NODE_SAST", "http",
                        "# worker 日志为空 runId=" + runId, false);
            }
        } catch (Exception ex) {
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "NODE_SAST", WorkerLogStore.SOURCE_LOG_PULL_FAILED,
                    "worker 日志拉取失败 runId=" + runId + " reason=" + ex.getMessage());
            log.debug("[NODE_WORKER] 拉取 worker 日志失败 runId={}: {}", runId, ex.getMessage());
        }
    }

    /** 测试注入点（MockRestServiceServer 绑定）。 */
    void setRemoteRestTemplateForTesting(RestTemplate restTemplate) {
        this.remoteRestTemplate = restTemplate;
    }

    static String sanitizeRunId(String raw) {
        return raw == null ? null : raw.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private void assertRemoteConfigured() {
        if (!remoteAvailable()) {
            throw new IllegalStateException("NODE HTTP worker is not configured");
        }
    }

    private HttpHeaders headers() {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        if (StringUtils.hasText(properties.getHttpToken())) {
            headers.set(properties.getHttpAuthHeaderName(), properties.getHttpToken());
        }
        return headers;
    }

    private RestTemplate remoteRestTemplate() {
        if (remoteRestTemplate == null) {
            SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
            factory.setConnectTimeout(properties.getHttpConnectTimeoutMillis());
            factory.setReadTimeout(properties.getHttpReadTimeoutMillis());
            remoteRestTemplate = new RestTemplate(factory);
        }
        return remoteRestTemplate;
    }
}
