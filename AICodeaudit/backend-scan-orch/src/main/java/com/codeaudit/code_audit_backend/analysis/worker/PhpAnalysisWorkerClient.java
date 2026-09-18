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
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.http.converter.StringHttpMessageConverter;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.DefaultResponseErrorHandler;
import org.springframework.web.client.RestTemplate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * PHP worker 客户端双形态：
 * <ul>
 *   <li>CLI 本地进程（{@link #analyze}，facts 文件解耦）；</li>
 *   <li>worker-v2 HTTP（capabilities / analysis-runs 提交与轮询 / 统一错误契约，
 *       对齐 {@link GoDeepWorkerClient} 的交互形态；结果取回 facts envelope）。</li>
 * </ul>
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class PhpAnalysisWorkerClient {

    private static final String RUNS_PATH = "/worker/v2/analysis-runs";
    private static final String CAPABILITIES_PATH = "/worker/v2/capabilities";
    private static final int MAX_ERROR_BODY_BYTES = 64 * 1024;

    private static final long CAPABILITIES_CACHE_TTL_MS = 60_000L;

    private final PhpWorkerProperties properties;
    private final ObjectMapper objectMapper;
    private volatile RestTemplate remoteRestTemplate;
    private final Object capabilitiesCacheLock = new Object();
    private volatile WorkerCapabilitiesResponse cachedCapabilities;
    private volatile long cachedCapabilitiesAtMs;

    public boolean localAvailable() {
        return properties.localAvailable();
    }

    public boolean remoteAvailable() {
        return properties.remoteAvailable();
    }

    /** 目录，或现存的 .zip/.phar 文件。 */
    static boolean isAcceptableCliArtifact(Path projectDirectory) {
        if (projectDirectory == null) {
            return false;
        }
        if (Files.isDirectory(projectDirectory)) {
            return true;
        }
        if (!Files.isRegularFile(projectDirectory) || projectDirectory.getFileName() == null) {
            return false;
        }
        String name = projectDirectory.getFileName().toString().toLowerCase(Locale.ROOT);
        return name.endsWith(".zip") || name.endsWith(".phar");
    }

    /** CLI 本地形态：进程方式执行 worker 并读取 facts 文件。 */
    public Map<String, Object> analyze(Path projectDirectory, String framework) throws IOException {
        return analyze(projectDirectory, framework, null, null);
    }

    /**
     * CLI 本地形态（带增量与图候选契约）。
     * 旧重载保留，便于独立调用方和历史测试继续使用。
     */
    public Map<String, Object> analyze(Path projectDirectory, String framework,
                                       List<String> changedFiles,
                                       List<String> candidateSinkMethods) throws IOException {
        return analyze(projectDirectory, framework, changedFiles, candidateSinkMethods, null);
    }

    /**
     * CLI 本地形态（含 M-R3 {@code maxCallDepth}）。
     */
    public Map<String, Object> analyze(Path projectDirectory, String framework,
                                       List<String> changedFiles,
                                       List<String> candidateSinkMethods,
                                       Integer maxCallDepth) throws IOException {
        if (!localAvailable()) {
            throw new IllegalStateException("PHP Worker is not enabled or scriptPath is empty");
        }
        // worker 已支持 zip/phar 制品安全解压（AnalysisPipeline/ZipArtifactExtractor），
        // 此处沿用目录或 .zip/.phar 文件均放行；Java 侧不解包。
        if (!isAcceptableCliArtifact(projectDirectory)) {
            throw new IllegalArgumentException(
                    "PHP Worker requires an unpacked project directory or a .zip/.phar artifact");
        }

        Path output = Files.createTempFile("php-facts-", ".json");
        List<String> command = new ArrayList<String>();
        command.add(properties.getCommand());
        command.add(properties.getScriptPath());
        command.add("--project");
        command.add(projectDirectory.toString());
        command.add("--output");
        command.add(output.toString());
        command.add("--framework");
        command.add(StringUtils.hasText(framework) ? framework : properties.getFramework());
        if (changedFiles != null && !changedFiles.isEmpty()) {
            command.add("--changed");
            command.add(String.join(",", changedFiles));
        }
        if (candidateSinkMethods != null && !candidateSinkMethods.isEmpty()) {
            command.add("--candidate-sinks");
            command.add(String.join(",", candidateSinkMethods));
        }
        if (maxCallDepth != null && maxCallDepth.intValue() > 0) {
            command.add("--max-call-depth");
            command.add(String.valueOf(maxCallDepth.intValue()));
        }

        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        // §14.8：输出与等待并发——先 waitFor 再读会在输出超过管道缓冲时把子进程写阻塞成伪超时；
        // 排水线程按上限截断并持续丢弃剩余字节，保证子进程可正常退出
        ProcessOutputCapture capture = new ProcessOutputCapture(process.getInputStream(), MAX_ERROR_BODY_BYTES);
        Thread drainThread = new Thread(capture, "php-worker-output-drain");
        drainThread.setDaemon(true);
        drainThread.start();
        boolean completed;
        try {
            completed = process.waitFor(Math.max(1, properties.getTimeoutSeconds()), TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            throw new IOException("PHP Worker interrupted", e);
        }
        joinQuietly(drainThread, 2000L);
        String logs = capture.body();
        if (!completed) {
            process.destroyForcibly();
            throw new IOException("PHP Worker timed out after " + properties.getTimeoutSeconds() + "s"
                    + capture.truncationNote());
        }
        if (process.exitValue() != 0) {
            throw new IOException("PHP Worker failed with exitCode=" + process.exitValue() + ": " + logs
                    + capture.truncationNote());
        }
        if (capture.isTruncated()) {
            // §14.8：超限截断必须落盘诊断，保留完整现场
            Path diagnostic = capture.dumpDiagnostic();
            if (diagnostic != null) {
                log.warn("[PHP_WORKER] 输出超过 {} 字节被截断（总量 {} 字节），已落盘: {}",
                        MAX_ERROR_BODY_BYTES, capture.totalBytes(), diagnostic);
            }
        }
        if (!Files.exists(output)) {
            throw new IOException("PHP Worker did not create facts output: " + output);
        }
        try {
            return objectMapper.readValue(
                    Files.readAllBytes(output),
                    new TypeReference<Map<String, Object>>() {
                    });
        } finally {
            Files.deleteIfExists(output);
        }
    }

    // ---------------------------------------------------------------- worker-v2 HTTP 形态

    /** 能力协商；未启用或不可达返回 null（对齐 GoDeepWorkerClient.capabilities 语义）。 */
    public WorkerCapabilitiesResponse capabilities() {
        if (!remoteAvailable()) {
            return null;
        }
        long now = System.currentTimeMillis();
        WorkerCapabilitiesResponse cached = cachedCapabilities;
        if (cached != null && now - cachedCapabilitiesAtMs < CAPABILITIES_CACHE_TTL_MS) {
            return cached;
        }
        synchronized (capabilitiesCacheLock) {
            cached = cachedCapabilities;
            if (cached != null && now - cachedCapabilitiesAtMs < CAPABILITIES_CACHE_TTL_MS) {
                return cached;
            }
            try {
                ResponseEntity<WorkerCapabilitiesResponse> response = remoteRestTemplate().exchange(
                        properties.normalizedEndpoint() + CAPABILITIES_PATH,
                        HttpMethod.GET,
                        new HttpEntity<Void>(null, headers()),
                        WorkerCapabilitiesResponse.class);
                WorkerCapabilitiesResponse body = response.getBody();
                cachedCapabilities = body;
                cachedCapabilitiesAtMs = System.currentTimeMillis();
                return body;
            } catch (Exception ex) {
                cachedCapabilities = null;
                cachedCapabilitiesAtMs = 0L;
                return null;
            }
        }
    }

    /**
     * HTTP 主链路：提交 run（body=平台 AnalysisRequest 形态）→ 轮询终态 → 取回 facts。
     * worker 在提交请求内同步执行，轮询通常一次命中 COMPLETED。
     */
    public Map<String, Object> analyzeRemote(AnalysisRequest request) {
        Map<String, Object> handle = submitRemote(request);
        String runId = text(handle.get("analysisRunId"));
        if (!StringUtils.hasText(runId)) {
            throw new IllegalStateException("PHP Worker 未返回 analysisRunId");
        }
        String state = text(handle.get("state"));
        if (!isTerminal(state)) {
            state = awaitTerminal(runId);
        }
        if (!"COMPLETED".equals(state)) {
            throw new IllegalStateException("PHP Worker 分析失败 state=" + state
                    + " runId=" + runId);
        }
        Map<String, Object> envelope = collectRemote(runId);
        Object facts = envelope.get("facts");
        if (facts instanceof Map) {
            @SuppressWarnings("unchecked")
            Map<String, Object> factsMap = (Map<String, Object>) facts;
            return factsMap;
        }
        // worker-v2 分片：facts 为空且 factsShards 清单存在 → 逐片 GET 合并
        Object shardsMeta = envelope.get("factsShards");
        if (shardsMeta instanceof Map) {
            Object rawCount = ((Map<?, ?>) shardsMeta).get("count");
            if (!(rawCount instanceof Number)) {
                throw new IllegalStateException("PHP Worker 分片清单缺少 count: " + runId);
            }
            int count = ((Number) rawCount).intValue();
            if (count <= 0 || count > 10000) {
                throw new IllegalStateException("PHP Worker 分片数非法: " + count + " runId=" + runId);
            }
            List<Map<String, Object>> shards = new ArrayList<Map<String, Object>>(count);
            for (int i = 0; i < count; i++) {
                shards.add(fetchShard(runId, i));
            }
            return mergeShards(shards);
        }
        throw new IllegalStateException("PHP Worker 结果缺少 facts envelope: " + runId);
    }

    /** GET /worker/v2/analysis-runs/{id}/shards/{index}（worker-v2 分片端点）。 */
    private Map<String, Object> fetchShard(String runId, int index) {
        ResponseEntity<Map<String, Object>> response = remoteRestTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + runId + "/shards/" + index,
                HttpMethod.GET,
                new HttpEntity<Void>(null, headers()),
                new ParameterizedTypeReference<Map<String, Object>>() {
                });
        Map<String, Object> body = response.getBody();
        if (body == null) {
            throw new IllegalStateException("PHP Worker 分片 " + index + " 无响应体: " + runId);
        }
        return body;
    }

    /**
     * 分片合并（与 worker FactsSharder::merge 同构）：必须是完整、连续、同源的分片集；
     * 片 0 提供 schemaVersion/project/incremental，数组段按序拼接。包级可见供单测。
     */
    static Map<String, Object> mergeShards(List<Map<String, Object>> shards) {
        if (shards == null || shards.isEmpty()) {
            throw new IllegalArgumentException("PHP Worker 分片列表为空");
        }
        Map<String, Object> first = shards.get(0);
        Object rawCount = first.get("shardCount");
        if (!(rawCount instanceof Number)) {
            throw new IllegalArgumentException("PHP Worker 分片缺少 shardCount");
        }
        int expectedCount = ((Number) rawCount).intValue();
        if (expectedCount <= 0 || expectedCount != shards.size()) {
            throw new IllegalArgumentException("PHP Worker 分片数量不一致: shardCount="
                    + expectedCount + " received=" + shards.size());
        }
        Map<String, Object> merged = new LinkedHashMap<String, Object>();
        Map<String, Object> head = first;
        String schemaVersion = text(head.get("schemaVersion"));
        Object project = head.get("project");
        if (!StringUtils.hasText(schemaVersion) || !(project instanceof Map)) {
            throw new IllegalArgumentException("PHP Worker 分片缺少统一标头");
        }
        boolean hasIncremental = head.containsKey("incremental");
        for (int i = 0; i < shards.size(); i++) {
            Map<String, Object> shard = shards.get(i);
            if (shard == null) {
                throw new IllegalArgumentException("PHP Worker 分片为空: " + i);
            }
            Object rawIndex = shard.get("shardIndex");
            Object shardCount = shard.get("shardCount");
            if (!(rawIndex instanceof Number) || ((Number) rawIndex).intValue() != i
                    || !(shardCount instanceof Number) || ((Number) shardCount).intValue() != expectedCount) {
                throw new IllegalArgumentException("PHP Worker 分片索引/总数不连续: index=" + i);
            }
            if (!schemaVersion.equals(text(shard.get("schemaVersion")))
                    || !java.util.Objects.equals(project, shard.get("project"))
                    || shard.containsKey("incremental") != hasIncremental) {
                throw new IllegalArgumentException("PHP Worker 分片标头不一致: " + i);
            }
            for (String section : new String[]{"symbols", "routes", "calls", "findings", "parseErrors"}) {
                if (shard.containsKey(section) && !(shard.get(section) instanceof Iterable)) {
                    throw new IllegalArgumentException("PHP Worker 分片段不是数组: " + section + "@" + i);
                }
            }
        }
        merged.put("schemaVersion", head.getOrDefault("schemaVersion", "php-facts-v1"));
        merged.put("project", project);
        if (head.containsKey("incremental")) {
            merged.put("incremental", head.get("incremental"));
        }
        for (String section : new String[]{"symbols", "routes", "calls", "findings", "parseErrors"}) {
            List<Object> rows = new ArrayList<Object>();
            for (Map<String, Object> shard : shards) {
                Object part = shard.get(section);
                if (part instanceof Iterable) {
                    for (Object row : (Iterable<?>) part) {
                        rows.add(row);
                    }
                }
            }
            merged.put(section, rows);
        }
        return merged;
    }

    /** POST /worker/v2/analysis-runs → handle map。非 2xx 抛统一错误契约异常。 */
    public Map<String, Object> submitRemote(AnalysisRequest request) {
        assertRemoteConfigured();
        // worker-v2 契约：runId 白名单 [A-Za-z0-9._-]（run 记录落盘文件名）；平台 runId 形如
        // "taskId:ENGINE:revision" 含冒号（真实项目 HTTP 联调 TODO-021 暴露的契约断链）。
        // 提交侧合规化（冒号→下划线）；轮询使用 worker 回显 runId，不受影响。
        Map<String, Object> body = objectMapper.convertValue(request,
                new TypeReference<Map<String, Object>>() {
                });
        if (body != null && StringUtils.hasText(request.getAnalysisRunId())) {
            body.put("analysisRunId", sanitizeRunId(request.getAnalysisRunId()));
        }
        // worker-v2 分片协商：配置开启时请求分片输出（大项目 facts 按文件组分片）
        if (body != null && properties.isFactsSharding()) {
            Map<String, Object> options = body.get("analyzerOptions") instanceof Map
                    ? castMap(body.get("analyzerOptions"))
                    : new LinkedHashMap<String, Object>();
            Map<String, Object> sharding = new LinkedHashMap<String, Object>();
            sharding.put("enabled", true);
            sharding.put("targetShardFiles", 100);
            options.put("factsSharding", sharding);
            body.put("analyzerOptions", options);
        }
        ResponseEntity<Map<String, Object>> response = remoteRestTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH,
                HttpMethod.POST,
                new HttpEntity<Map<String, Object>>(body, headers()),
                new ParameterizedTypeReference<Map<String, Object>>() {
                });
        Map<String, Object> handle = response.getBody();
        if (handle == null) {
            throw new IllegalStateException("PHP Worker 提交无响应体");
        }
        return handle;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> castMap(Object raw) {
        return (Map<String, Object>) raw;
    }

    /** worker-v2 runId 合规化：白名单外字符（如平台 runId 的冒号）替换为下划线。 */
    static String sanitizeRunId(String raw) {
        return raw == null ? null : raw.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    /** GET /worker/v2/analysis-runs/{id} → status map。 */
    public Map<String, Object> queryRemote(String analysisRunId) {
        assertRemoteConfigured();
        String workerRunId = sanitizeRunId(analysisRunId);
        ResponseEntity<Map<String, Object>> response = remoteRestTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + workerRunId,
                HttpMethod.GET,
                new HttpEntity<Void>(null, headers()),
                new ParameterizedTypeReference<Map<String, Object>>() {
                });
        Map<String, Object> body = response.getBody();
        if (body == null) {
            throw new IllegalStateException("PHP Worker 状态查询无响应体");
        }
        return body;
    }

    /** GET /worker/v2/analysis-runs/{id}/result → {analysisRunId, engine, state, facts|factsShards}。 */
    public Map<String, Object> collectRemote(String analysisRunId) {
        assertRemoteConfigured();
        String workerRunId = sanitizeRunId(analysisRunId);
        ResponseEntity<Map<String, Object>> response = remoteRestTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + workerRunId + "/result",
                HttpMethod.GET,
                new HttpEntity<Void>(null, headers()),
                new ParameterizedTypeReference<Map<String, Object>>() {
                });
        Map<String, Object> body = response.getBody();
        if (body == null) {
            throw new IllegalStateException("PHP Worker 结果无响应体");
        }
        return body;
    }

    /** POST /worker/v2/analysis-runs/{id}/cancel。取消由 worker 子进程终止保证。 */
    public void cancel(String analysisRunId) {
        if (!remoteAvailable()) {
            return;
        }
        String workerRunId = sanitizeRunId(analysisRunId);
        remoteRestTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + workerRunId + "/cancel",
                HttpMethod.POST,
                new HttpEntity<Void>(null, headers()),
                Void.class);
    }

    private String awaitTerminal(String runId) {
        long deadline = System.currentTimeMillis()
                + Math.max(1, properties.getHttpPollTimeoutSeconds()) * 1000L;
        while (System.currentTimeMillis() <= deadline) {
            Map<String, Object> status = queryRemote(runId);
            String state = text(status.get("state"));
            if (isTerminal(state)) {
                if (!"COMPLETED".equals(state) && status.get("message") != null) {
                    throw new IllegalStateException(text(status.get("message")));
                }
                return state;
            }
            sleepQuietly(Math.max(100, properties.getHttpPollIntervalMillis()));
        }
        throw new IllegalStateException("PHP Worker 等待超时: " + runId);
    }

    private static boolean isTerminal(String state) {
        return "COMPLETED".equals(state) || "FAILED".equals(state)
                || "CANCELLED".equals(state) || "TIMEOUT".equals(state);
    }

    private HttpHeaders headers() {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        headers.setAccept(Collections.singletonList(MediaType.APPLICATION_JSON));
        if (StringUtils.hasText(properties.getHttpToken())) {
            headers.set(properties.getHttpAuthHeaderName(), properties.getHttpToken());
        }
        return headers;
    }

    private RestTemplate remoteRestTemplate() {
        RestTemplate current = remoteRestTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (remoteRestTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(Math.max(100, properties.getHttpConnectTimeoutMillis()));
                factory.setReadTimeout(Math.max(1000, properties.getHttpReadTimeoutMillis()));
                RestTemplate template = new RestTemplate(factory);
                template.getMessageConverters().add(0,
                        new StringHttpMessageConverter(StandardCharsets.UTF_8));
                remoteRestTemplate = installErrorHandler(template);
            }
            return remoteRestTemplate;
        }
    }

    /** 非 2xx 统一走 worker-v2 错误契约解析（PhpWorkerRemoteException）。 */
    private RestTemplate installErrorHandler(RestTemplate template) {
        template.setErrorHandler(new DefaultResponseErrorHandler() {
            @Override
            public void handleError(ClientHttpResponse response) throws IOException {
                throw PhpAnalysisWorkerClient.this.toRemoteException(response);
            }
        });
        return template;
    }

    /** 测试注入点（MockRestServiceServer 绑定；错误契约处理器同样生效）。 */
    void setRemoteRestTemplateForTesting(RestTemplate restTemplate) {
        this.remoteRestTemplate = installErrorHandler(restTemplate);
    }

    private PhpWorkerRemoteException toRemoteException(ClientHttpResponse response) {
        try {
            String body = readProcessOutput(response.getBody(), MAX_ERROR_BODY_BYTES);
            try {
                Map<String, Object> error = objectMapper.readValue(body,
                        new TypeReference<Map<String, Object>>() {
                        });
                String errorCode = text(error.get("errorCode"));
                if (StringUtils.hasText(errorCode)) {
                    return new PhpWorkerRemoteException(errorCode,
                            text(error.get("message")),
                            Boolean.TRUE.equals(error.get("retryable")));
                }
                return new PhpWorkerRemoteException("INTERNAL_ERROR", body, false);
            } catch (IOException ignored) {
                return new PhpWorkerRemoteException("INTERNAL_ERROR", body, false);
            }
        } catch (IOException e) {
            return new PhpWorkerRemoteException("INTERNAL_ERROR",
                    "读取 PHP Worker 错误响应失败: " + e.getMessage(), true);
        }
    }

    private void assertRemoteConfigured() {
        if (!remoteAvailable()) {
            throw new IllegalStateException("PHP Worker HTTP 未启用或 base-url 为空");
        }
    }

    private void sleepQuietly(int millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("PHP Worker 等待被中断", e);
        }
    }

    private static String text(Object value) {
        return value == null ? null : String.valueOf(value);
    }

    private String readProcessOutput(InputStream inputStream, int limit) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while (out.size() < limit && (read = inputStream.read(buffer)) >= 0) {
            out.write(buffer, 0, read);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void joinQuietly(Thread thread, long millis) {
        try {
            thread.join(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * §14.8：进程输出有界捕获——保留头部至 limit，其余字节持续排水丢弃（防子进程写阻塞），
     * 超限时可将头部现场落盘为诊断文件。
     */
    static final class ProcessOutputCapture implements Runnable {

        private final InputStream inputStream;
        private final int limit;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private volatile boolean truncated;
        private volatile long total;
        private volatile boolean done;

        ProcessOutputCapture(InputStream inputStream, int limit) {
            this.inputStream = inputStream;
            this.limit = limit;
        }

        @Override
        public void run() {
            byte[] chunk = new byte[4096];
            try {
                int read;
                while ((read = inputStream.read(chunk)) >= 0) {
                    total += read;
                    if (buffer.size() < limit) {
                        int allowed = Math.min(read, limit - buffer.size());
                        buffer.write(chunk, 0, allowed);
                        if (allowed < read) {
                            truncated = true;
                        }
                    } else {
                        truncated = true;
                    }
                }
            } catch (IOException ignored) {
                // 进程被销毁时管道关闭属预期
            } finally {
                done = true;
            }
        }

        String body() {
            return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
        }

        boolean isTruncated() {
            return truncated;
        }

        long totalBytes() {
            return total;
        }

        String truncationNote() {
            return truncated
                    ? "（输出超过 " + limit + " 字节被截断，总量 " + total + " 字节）"
                    : "";
        }

        /** 截断现场落盘：tmp 下 php-worker-output-<时间戳>.log；失败返回 null（不影响主流程）。 */
        Path dumpDiagnostic() {
            try {
                Path diagnostic = Files.createTempFile("php-worker-output-", ".log");
                Files.write(diagnostic, buffer.toByteArray());
                return diagnostic;
            } catch (IOException e) {
                log.warn("[PHP_WORKER] 截断输出落盘失败: {}", e.getMessage());
                return null;
            }
        }
    }
}
