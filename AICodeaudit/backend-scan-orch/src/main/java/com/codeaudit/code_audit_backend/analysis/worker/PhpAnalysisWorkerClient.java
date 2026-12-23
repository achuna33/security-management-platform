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
    private static final String INSPECT_AST_PATH = "/worker/v2/inspect/ast";
    private static final String INSPECT_SYNTAX_TREE_PATH = "/worker/v2/inspect/syntax-tree";
    private static final String INSPECT_CALL_GRAPH_PATH = "/worker/v2/inspect/call-graph";
    private static final String INSPECT_CPG_PATH = "/worker/v2/inspect/cpg";
    private static final int MAX_ERROR_BODY_BYTES = 64 * 1024;

    private static final long CAPABILITIES_CACHE_TTL_MS = 60_000L;

    /** inspect.* 同步检视短超时：交互式点击场景，与 analysis-runs 的长轮询配置解耦。 */
    private static final int INSPECT_CONNECT_TIMEOUT_MS = 2000;
    private static final int INSPECT_READ_TIMEOUT_MS = 20000;

    private final PhpWorkerProperties properties;
    private final ObjectMapper objectMapper;
    private final WorkerLogStore workerLogStore;
    private volatile RestTemplate remoteRestTemplate;
    private volatile RestTemplate inspectRestTemplate;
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
        return analyze(projectDirectory, framework, changedFiles, candidateSinkMethods, maxCallDepth, null);
    }

    /**
     * CLI 命令行装配。
     *
     * <p>条件升档三态（M-defect7）：未设置（null）不传参，Worker 侧按 auto 处理——首遍触帽且耗时不足
     * 时间预算一半时自适应升档一次；显式 true 传 {@code --depth-escalation}（T-01 固定开启）；
     * 显式 false 传 {@code --depth-escalation=false}（永不升档）。此前 false 时不传参，与"未设置"无法区分。
     * 时间预算取 Worker 超时秒数：Worker 用它判断还有没有余量做升档重跑。
     */
    static List<String> buildCliCommand(PhpWorkerProperties properties, Path projectDirectory, Path output,
                                        String framework, List<String> changedFiles,
                                        List<String> candidateSinkMethods, Integer maxCallDepth,
                                        Boolean depthEscalation) {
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
        if (Boolean.TRUE.equals(depthEscalation)) {
            command.add("--depth-escalation");
        } else if (Boolean.FALSE.equals(depthEscalation)) {
            command.add("--depth-escalation=false");
        }
        command.add("--timeout-budget-seconds");
        command.add(String.valueOf(Math.max(1, properties.getTimeoutSeconds())));
        return command;
    }

    /** CLI 本地形态（带任务上下文：worker 日志按 taskId 归档，ADR-3）。 */
    public Map<String, Object> analyze(Path projectDirectory, String framework,
                                       List<String> changedFiles,
                                       List<String> candidateSinkMethods,
                                       Integer maxCallDepth,
                                       AnalysisRequest request) throws IOException {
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
        List<String> command = buildCliCommand(properties, projectDirectory, output, framework,
                changedFiles, candidateSinkMethods, maxCallDepth,
                request != null ? request.getDepthEscalation() : null);

        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        builder.environment().put(
                "ANALYSIS_PHP_WORKER_FRAMEWORK_CVE_ENABLED",
                properties.isFrameworkCveEnabled() ? "true" : "false");
        Process process;
        com.codeaudit.common.log.BoundedProcessLogCapture capture;
        try {
            process = builder.start();
            // §14.8：输出与等待并发——先 waitFor 再读会在输出超过管道缓冲时把子进程写阻塞成伪超时；
            // 统一走 BoundedProcessLogCapture：排水 + 有界落盘 logs/worker/task-<taskId>.log（脱敏单点）
            capture = workerLogStore
                    .newCapture(process.getInputStream(), WorkerLogStore.OWNER_TASK,
                            WorkerLogStore.taskLogId(request))
                    .start();
        } catch (IOException spawnError) {
            // spawn 失败也要留痕：否则日志抽屉只剩误导性"未接入日志通道"空态
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "PHP_SAST", WorkerLogStore.SOURCE_SPAWN_FAILED,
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
            throw new IOException("PHP Worker interrupted", e);
        }
        if (!completed) {
            process.destroyForcibly();
        }
        capture.awaitDrain(2000);
        if (capture.isFileDegraded()) {
            log.warn("[PHP_WORKER] 日志文件降级 taskId={}：仅保留异常消息尾部", WorkerLogStore.taskLogId(request));
        }
        String logs = capture.tail();
        if (!completed) {
            throw new IOException("PHP Worker timed out after " + properties.getTimeoutSeconds() + "s; worker tail:\n"
                    + logs + capture.truncationNote());
        }
        if (process.exitValue() != 0) {
            throw new IOException("PHP Worker failed with exitCode=" + process.exitValue() + ": " + logs
                    + capture.truncationNote());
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

    // ---------------------------------------------------------------- worker-v2 inspect.*（同步检视）

    /** 结构树 Tab：php-parser AST 概览树。源码语法错误以 200 + parseError 带内返回。 */
    public WorkerInspectResponses.AstResponse inspectAst(String entryName, String sourceText) {
        return postInspect(INSPECT_AST_PATH, entryName, sourceText, WorkerInspectResponses.AstResponse.class);
    }

    /** 语法树 Tab：带属性名/标量叶的具体语法树。 */
    public WorkerInspectResponses.AstResponse inspectSyntaxTree(String entryName, String sourceText) {
        return postInspect(INSPECT_SYNTAX_TREE_PATH, entryName, sourceText, WorkerInspectResponses.AstResponse.class);
    }

    /** 调用链路 Tab：单文件调用图（nodes/edges/DOT）。 */
    public WorkerInspectResponses.CallGraphResponse inspectCallGraph(String entryName, String sourceText) {
        return postInspect(INSPECT_CALL_GRAPH_PATH, entryName, sourceText, WorkerInspectResponses.CallGraphResponse.class);
    }

    /** 属性图 Tab：单文件代码属性图（nodes/edges）。 */
    public WorkerInspectResponses.CpgResponse inspectCpg(String entryName, String sourceText) {
        return postInspect(INSPECT_CPG_PATH, entryName, sourceText, WorkerInspectResponses.CpgResponse.class);
    }

    private <T> T postInspect(String path, String entryName, String sourceText, Class<T> type) {
        assertRemoteConfigured();
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        body.put("entryName", entryName);
        body.put("sourceText", sourceText);
        ResponseEntity<T> response = inspectRestTemplate().exchange(
                properties.normalizedEndpoint() + path,
                HttpMethod.POST,
                new HttpEntity<Map<String, Object>>(body, headers()),
                type);
        T result = response.getBody();
        if (result == null) {
            throw new IllegalStateException("PHP Worker inspect 未返回结果: " + path);
        }
        return result;
    }

    /** inspect.* 专用短超时 client（连接 2s / 读 20s）。 */
    private RestTemplate inspectRestTemplate() {
        RestTemplate current = inspectRestTemplate;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (inspectRestTemplate == null) {
                SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
                factory.setConnectTimeout(INSPECT_CONNECT_TIMEOUT_MS);
                factory.setReadTimeout(INSPECT_READ_TIMEOUT_MS);
                RestTemplate template = new RestTemplate(factory);
                template.getMessageConverters().add(0,
                        new StringHttpMessageConverter(StandardCharsets.UTF_8));
                inspectRestTemplate = template;
            }
            return inspectRestTemplate;
        }
    }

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
        Map<String, Object> handle;
        try {
            handle = submitRemote(request);
        } catch (RuntimeException submitError) {
            // 提交失败无 runId 可拉日志，但失败本身必须落盘（含 endpoint，便于定位连不通/401）
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "PHP_SAST", WorkerLogStore.SOURCE_SUBMIT_FAILED,
                    "HTTP worker 提交失败 endpoint=" + properties.normalizedEndpoint() + RUNS_PATH
                            + "\n" + submitError);
            throw submitError;
        }
        String runId = text(handle.get("analysisRunId"));
        if (!StringUtils.hasText(runId)) {
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "PHP_SAST", WorkerLogStore.SOURCE_SUBMIT_FAILED,
                    "HTTP worker 提交响应缺少 analysisRunId endpoint="
                            + properties.normalizedEndpoint() + RUNS_PATH);
            throw new IllegalStateException("PHP Worker 未返回 analysisRunId");
        }
        String state = text(handle.get("state"));
        if (!isTerminal(state)) {
            state = awaitTerminal(runId, request);
        }
        if (!"COMPLETED".equals(state)) {
            pullAndSaveWorkerLogs(request, runId);
            throw new IllegalStateException("PHP Worker 分析失败 state=" + state
                    + " runId=" + runId);
        }
        pullAndSaveWorkerLogs(request, runId);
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

    /**
     * HTTP 通道日志拉取（ADR-5）：终态尽力拉一次 {runId}.log 尾部，经 WorkerLogStore
     * 落盘（脱敏单点）。拉取失败/拉到空日志均留痕（区分"拉到了但 worker 无输出"
     * 与"拉取本身失败"），不影响任务结果。响应为 JSON {content,...}。
     */
    private void pullAndSaveWorkerLogs(AnalysisRequest request, String runId) {
        try {
            ResponseEntity<Map<String, Object>> logsResp = remoteRestTemplate().exchange(
                    properties.normalizedEndpoint() + RUNS_PATH + "/" + runId + "/logs?tail=5000",
                    HttpMethod.GET,
                    new HttpEntity<Void>(null, headers()),
                    new ParameterizedTypeReference<Map<String, Object>>() {
                    });
            Map<String, Object> body = logsResp.getBody();
            Object content = body == null ? null : body.get("content");
            if (content instanceof String && !((String) content).trim().isEmpty()) {
                workerLogStore.saveHttpPull(WorkerLogStore.OWNER_TASK,
                        WorkerLogStore.taskLogId(request), "PHP_SAST", "http",
                        (String) content, false);
            } else {
                workerLogStore.saveHttpPull(WorkerLogStore.OWNER_TASK,
                        WorkerLogStore.taskLogId(request), "PHP_SAST", "http",
                        "# worker 日志为空 runId=" + runId, false);
            }
        } catch (Exception ex) {
            workerLogStore.saveChannelFailure(WorkerLogStore.OWNER_TASK, WorkerLogStore.taskLogId(request),
                    "PHP_SAST", WorkerLogStore.SOURCE_LOG_PULL_FAILED,
                    "worker 日志拉取失败 runId=" + runId + " reason=" + ex.getMessage());
            log.debug("[PHP_WORKER] 拉取 worker 日志失败 runId={}: {}", runId, ex.getMessage());
        }
    }

    /** GET /worker/v2/analysis-runs/{id}/shards/{index}（worker-v2 分片端点）。 */
    private Map<String, Object> fetchShard(String runId, int index) {        ResponseEntity<Map<String, Object>> response = remoteRestTemplate().exchange(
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
            if (shard.containsKey("businessRelationFacts") && (i != 0 || !(shard.get("businessRelationFacts") instanceof Map))) {
                throw new IllegalArgumentException("PHP Worker 业务事实只能由片0提供");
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
        if (head.containsKey("businessRelationFacts")) merged.put("businessRelationFacts", head.get("businessRelationFacts"));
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
        if (body != null) {
            // 自适应升档的时间预算（秒）：与 Java 侧等待 Worker 的超时一致，Worker 据此判断有无余量升档重跑
            body.put("timeoutBudgetSeconds", Integer.valueOf(Math.max(1, properties.getTimeoutSeconds())));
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

    /** 轮询到终态；抛出路径（终态带 message/超时）先拉一次 worker 日志，避免绕过日志落盘。 */
    private String awaitTerminal(String runId, AnalysisRequest request) {
        long deadline = System.currentTimeMillis()
                + Math.max(1, properties.getHttpPollTimeoutSeconds()) * 1000L;
        while (System.currentTimeMillis() <= deadline) {
            Map<String, Object> status = queryRemote(runId);
            String state = text(status.get("state"));
            if (isTerminal(state)) {
                if (!"COMPLETED".equals(state) && status.get("message") != null) {
                    pullAndSaveWorkerLogs(request, runId);
                    throw new IllegalStateException(text(status.get("message")));
                }
                return state;
            }
            sleepQuietly(Math.max(100, properties.getHttpPollIntervalMillis()));
        }
        pullAndSaveWorkerLogs(request, runId);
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
