package com.codeaudit.code_audit_backend.audit.ai.engine.replay;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmStreamCallback;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * TODO-162/A4 · PR-D：LLM record/replay 夹具客户端（INV-A3 基建）。
 * <p>
 * A4 设计：为巡检/审计的模型调用加录制层（request hash → response 夹具，含
 * model id + snapshot id）；replay 命中时离线跑四指标，同输入结果字节级一致。
 * <p>
 * <b>测试域纪律</b>：本类位于 {@code src/test}（物理上不进生产 jar，生产代码无法引用），
 * 仅测试与基准 harness 使用；激活必须显式设置系统属性 {@code benchmark.replay.mode}
 * （record/replay 二选一）与 {@code benchmark.replay.dir}——两者缺一即纯透传（零行为影响）。
 * API Key 永不进入夹具。
 * <p>
 * 夹具格式（{dir}/{requestHash}.json）：
 * <pre>
 * { "schema":"benchmark-replay/1", "requestHash":"sha256…", "modelId":"glm-4…",
 *   "snapshotId":"sha256(endpoint|model)", "protocol":"OPENAI_COMPATIBLE",
 *   "messageCount":12, "recordedAt":0(由写入方决定，默认省略保证确定性),
 *   "result": { …AuditLlmResult 全字段… } }
 * </pre>
 */
@Slf4j
public final class BenchmarkReplayClient implements AuditLlmClient {

    public static final String MODE_RECORD = "record";
    public static final String MODE_REPLAY = "replay";

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .configure(com.fasterxml.jackson.databind.SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);

    private final AuditLlmClient delegate;
    private final String mode;
    private final File fixtureDir;
    private final ObjectMapper mapper;
    /** replay 模式懒加载缓存：hash → 反序列化结果（确定性要求下结果只读）。 */
    private final Map<String, AuditLlmResult> replayCache = new ConcurrentHashMap<String, AuditLlmResult>();

    private BenchmarkReplayClient(AuditLlmClient delegate, String mode, File fixtureDir, ObjectMapper mapper) {
        this.delegate = delegate;
        this.mode = mode;
        this.fixtureDir = fixtureDir;
        this.mapper = mapper;
    }

    /**
     * 按系统属性装配（record/replay 二选一 + 目录）；属性缺失返回 null——
     * 调用方（测试/harness）以 null 判定「不包装」，生产路径永不设置这些属性。
     */
    public static AuditLlmClient wrapIfEnabled(AuditLlmClient delegate) {
        String mode = System.getProperty("benchmark.replay.mode", "").trim();
        String dir = System.getProperty("benchmark.replay.dir", "").trim();
        if (mode.isEmpty() || dir.isEmpty()) {
            return delegate; // 未激活：纯透传
        }
        if (!MODE_RECORD.equals(mode) && !MODE_REPLAY.equals(mode)) {
            throw new IllegalArgumentException("benchmark.replay.mode 非法: " + mode + "（仅 record/replay）");
        }
        File fixtureDir = new File(dir);
        if (MODE_RECORD.equals(mode) && !fixtureDir.isDirectory() && !fixtureDir.mkdirs()) {
            throw new IllegalStateException("benchmark.replay.dir 不可写: " + dir);
        }
        if (MODE_REPLAY.equals(mode) && !fixtureDir.isDirectory()) {
            throw new IllegalStateException("benchmark.replay.dir 不存在（replay 需预录夹具）: " + dir);
        }
        log.info("BenchmarkReplayClient 激活 mode={} dir={}", mode, dir);
        return new BenchmarkReplayClient(delegate, mode, fixtureDir, MAPPER);
    }

    @Override
    public com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol protocol() {
        return delegate.protocol();
    }

    @Override
    public AuditLlmResult sendBlocking(AuditLlmRequest request, AuditLlmStreamCallback callback) {
        if (MODE_REPLAY.equals(mode)) {
            return replay(request);
        }
        AuditLlmResult result = delegate.sendBlocking(request, callback);
        if (MODE_RECORD.equals(mode) && result != null) {
            try {
                record(request, result);
            } catch (Exception e) {
                // 录制失败不阻断被测路径（夹具可在下次重录）
                log.warn("基准夹具录制失败（不阻断）: {}", e.getMessage());
            }
        }
        return result;
    }

    // ------------------------------------------------------------------
    // request 哈希（稳定规范形：不含 API Key；端点参与哈希但明文不入夹具）
    // ------------------------------------------------------------------

    public static String requestHash(AuditLlmRequest request) {
        StringBuilder canonical = new StringBuilder();
        canonical.append(nullSafe(request.getModel())).append('\n');
        canonical.append(nullSafe(request.getEndpoint())).append('\n');
        canonical.append(request.getTemperature() != null ? request.getTemperature() : "").append('\n');
        canonical.append(request.getMaxTokens() != null ? request.getMaxTokens() : "").append('\n');
        if (request.getMessages() != null) {
            for (com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage m : request.getMessages()) {
                canonical.append(m != null ? nullSafe(m.getRole()) : "").append('|')
                        .append(m != null ? nullSafe(m.getContent()) : "").append('|')
                        .append(m != null ? nullSafe(m.getToolCallId()) : "").append('\n');
            }
        }
        if (request.getTools() != null) {
            canonical.append(request.getTools().toJSONString()).append('\n');
        }
        return sha256(canonical.toString());
    }

    /** snapshot id：provider 绑定指纹（endpoint|model 的 sha256——与 §7.1 语义对齐，明文不落夹具）。 */
    public static String snapshotId(AuditLlmRequest request) {
        return sha256(nullSafe(request.getEndpoint()) + "|" + nullSafe(request.getModel()));
    }

    private static String sha256(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    private static String nullSafe(String s) {
        return s == null ? "" : s;
    }

    // ------------------------------------------------------------------
    // record / replay
    // ------------------------------------------------------------------

    private void record(AuditLlmRequest request, AuditLlmResult result) throws Exception {
        String hash = requestHash(request);
        Map<String, Object> fixture = new LinkedHashMap<String, Object>();
        fixture.put("schema", "benchmark-replay/1");
        fixture.put("requestHash", hash);
        fixture.put("modelId", nullSafe(request.getModel()));
        fixture.put("snapshotId", snapshotId(request));
        fixture.put("protocol", delegate.protocol() != null ? delegate.protocol().name() : "");
        fixture.put("messageCount", request.getMessages() != null ? request.getMessages().size() : 0);
        fixture.put("result", result);
        File file = new File(fixtureDir, hash + ".json");
        mapper.writerWithDefaultPrettyPrinter().writeValue(file, fixture);
        log.info("基准夹具已录制 {} (model={})", file.getName(), request.getModel());
    }

    private AuditLlmResult replay(AuditLlmRequest request) {
        final String hash = requestHash(request);
        AuditLlmResult cached = replayCache.get(hash);
        if (cached != null) {
            return cached;
        }
        File file = new File(fixtureDir, hash + ".json");
        if (!file.isFile()) {
            // INV-A3 纪律：replay 未命中必须显式失败——静默穿透到 live 会破坏离线可复现性
            throw new IllegalStateException("benchmark replay 夹具未命中 requestHash=" + hash
                    + "（dir=" + fixtureDir + "）——先以 record 模式录制该请求，禁止静默 live 穿透");
        }
        try {
            Map<String, Object> raw = mapper.readValue(file,
                    new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {
                    });
            Object resultObj = raw.get("result");
            String json = mapper.writeValueAsString(resultObj);
            AuditLlmResult result = mapper.readValue(json, AuditLlmResult.class);
            // 夹具元数据校验：model 漂移立即暴露（防「换个模型跑旧夹具」的隐性不一致）
            String fixtureModel = String.valueOf(raw.get("modelId"));
            if (request.getModel() != null && !fixtureModel.equals(request.getModel())) {
                throw new IllegalStateException("benchmark replay 模型漂移: 请求 model=" + request.getModel()
                        + " 夹具 modelId=" + fixtureModel + "（hash=" + hash + "）——须重录夹具");
            }
            replayCache.put(hash, result);
            return result;
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("benchmark replay 夹具读取失败 " + file.getName() + ": " + e.getMessage(), e);
        }
    }
}
