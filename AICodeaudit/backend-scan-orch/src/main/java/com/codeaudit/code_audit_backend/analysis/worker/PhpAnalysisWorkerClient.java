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
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * PHP worker 客户端双形态：
 * <ul>
 *   <li>CLI 本地进程（{@link #analyze}，facts 文件解耦）；</li>
 *   <li>worker-v1 HTTP（capabilities / analysis-runs 提交与轮询 / 统一错误契约，
 *       对齐 {@link GoDeepWorkerClient} 的交互形态；结果取回 facts envelope）。</li>
 * </ul>
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class PhpAnalysisWorkerClient {

    private static final String RUNS_PATH = "/worker/v1/analysis-runs";
    private static final String CAPABILITIES_PATH = "/worker/v1/capabilities";
    private static final int MAX_ERROR_BODY_BYTES = 64 * 1024;

    private final PhpWorkerProperties properties;
    private final ObjectMapper objectMapper;
    private volatile RestTemplate remoteRestTemplate;

    public boolean localAvailable() {
        return properties.localAvailable();
    }

    public boolean remoteAvailable() {
        return properties.remoteAvailable();
    }

    /** CLI 本地形态：进程方式执行 worker 并读取 facts 文件。 */
    public Map<String, Object> analyze(Path projectDirectory, String framework) throws IOException {
        if (!localAvailable()) {
            throw new IllegalStateException("PHP Worker is not enabled or scriptPath is empty");
        }
        // worker 已支持 zip 制品安全解压（AnalysisPipeline/ZipArtifactExtractor），
        // 此处沿用目录或 .zip 文件均放行；旧守卫在无 PHP 主机上先于进程探测抛错，
        // 产生误导性的降级原因（TODO-023 实机联调补充修正）
        boolean zipArtifact = Files.isRegularFile(projectDirectory)
                && projectDirectory.getFileName() != null
                && projectDirectory.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".zip");
        if (projectDirectory == null || !Files.isDirectory(projectDirectory) && !zipArtifact) {
            throw new IllegalArgumentException("PHP Worker requires an unpacked project directory or a .zip artifact");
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

    // ---------------------------------------------------------------- worker-v1 HTTP 形态

    /** 能力协商；未启用或不可达返回 null（对齐 GoDeepWorkerClient.capabilities 语义）。 */
    public WorkerCapabilitiesResponse capabilities() {
        if (!remoteAvailable()) {
            return null;
        }
        try {
            ResponseEntity<WorkerCapabilitiesResponse> response = remoteRestTemplate().exchange(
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
        if (!(facts instanceof Map)) {
            throw new IllegalStateException("PHP Worker 结果缺少 facts envelope: " + runId);
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> factsMap = (Map<String, Object>) facts;
        return factsMap;
    }

    /** POST /worker/v1/analysis-runs → handle map。非 2xx 抛统一错误契约异常。 */
    public Map<String, Object> submitRemote(AnalysisRequest request) {
        assertRemoteConfigured();
        // worker-v1 契约：runId 白名单 [A-Za-z0-9._-]（run 记录落盘文件名）；平台 runId 形如
        // "taskId:ENGINE:revision" 含冒号（真实项目 HTTP 联调 TODO-021 暴露的契约断链）。
        // 提交侧合规化（冒号→下划线）；轮询使用 worker 回显 runId，不受影响。
        Map<String, Object> body = objectMapper.convertValue(request,
                new TypeReference<Map<String, Object>>() {
                });
        if (body != null && StringUtils.hasText(request.getAnalysisRunId())) {
            body.put("analysisRunId", sanitizeRunId(request.getAnalysisRunId()));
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

    /** worker-v1 runId 合规化：白名单外字符（如平台 runId 的冒号）替换为下划线。 */
    static String sanitizeRunId(String raw) {
        return raw == null ? null : raw.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    /** GET /worker/v1/analysis-runs/{id} → status map。 */
    public Map<String, Object> queryRemote(String analysisRunId) {
        assertRemoteConfigured();
        ResponseEntity<Map<String, Object>> response = remoteRestTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + analysisRunId,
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

    /** GET /worker/v1/analysis-runs/{id}/result → {analysisRunId, engine, state, facts}。 */
    public Map<String, Object> collectRemote(String analysisRunId) {
        assertRemoteConfigured();
        ResponseEntity<Map<String, Object>> response = remoteRestTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH + "/" + analysisRunId + "/result",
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

    /** 非 2xx 统一走 worker-v1 错误契约解析（PhpWorkerRemoteException）。 */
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
