package com.codeaudit.code_audit_backend.audit.ai.codestore;

import com.codeaudit.common.artifact.S3SigV4Signer;
import lombok.extern.slf4j.Slf4j;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;

/**
 * 对象存储后端(目标形态):path-style {endpoint}/{bucket}/{projectId}/{key}。
 *
 * <p>零 SDK 依赖;桶保持**私有**,所有请求经 {@link S3SigV4Signer} 做 AWS SigV4 签名
 * (docs/supplement-code-store-design.md §2.3 修订:不使用匿名读写)。
 *
 * <p>超时:连接 2s / 读 5s;GET 网络类失败重试 1 次;DELETE 幂等(404 视为成功)。
 * 实例由 {@link ContentBlobStoreFactory} 按当前生效配置构造并缓存,非 Spring Bean。
 */
@Slf4j
public class HttpObjectBlobStore implements ContentBlobStore {

    private static final int CONNECT_TIMEOUT_MS = 2000;
    private static final int READ_TIMEOUT_MS = 5000;
    private static final int MAX_VALUE_BYTES = 16 * 1024 * 1024;
    private static final String EMPTY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    /** TODO-128 L1：探测超时（连接/读各 3s，健康探测无需等待业务超时口径）。 */
    public static final int PROBE_TIMEOUT_MS = 3000;

    private final String endpoint;
    private final String bucket;
    private final String accessKey;
    private final String secretKey;

    public HttpObjectBlobStore(String endpoint, String bucket, String accessKey, String secretKey) {
        this.endpoint = endpoint == null ? "" : endpoint.replaceAll("/+$", "");
        this.bucket = bucket == null ? "" : bucket.trim();
        this.accessKey = accessKey == null ? "" : accessKey.trim();
        this.secretKey = secretKey == null ? "" : secretKey.trim();
    }

    @Override
    public String putText(long projectId, String text) {
        if (text == null) {
            throw new ContentBlobStore.BlobStoreException("text is null");
        }
        String key = SignatureKeys.sha256Hex(text);
        byte[] body = text.getBytes(StandardCharsets.UTF_8);
        execute(objectPath(projectId, key), "", "PUT", body, true);
        return key;
    }

    @Override
    public String getText(long projectId, String contentKey) {
        if (contentKey == null || contentKey.isEmpty()) {
            return null;
        }
        byte[] first = execute(objectPath(projectId, contentKey), "", "GET", null, false);
        if (first == null) {
            first = execute(objectPath(projectId, contentKey), "", "GET", null, true);
        }
        return first != null ? new String(first, StandardCharsets.UTF_8) : null;
    }

    @Override
    public boolean containsText(long projectId, String contentKey) {
        if (contentKey == null || contentKey.isEmpty()) {
            return false;
        }
        return execute(objectPath(projectId, contentKey), "", "HEAD", null, false) != null;
    }

    @Override
    public void deleteProject(long projectId) {
        // S3 ListObjectsV2 分页列举 + 逐键 DELETE(全部签名);失败仅记日志(纯派生物可重建)
        int deleted = 0;
        try {
            String startAfter = null;
            while (true) {
                Map<String, String> params = new LinkedHashMap<>();
                params.put("list-type", "2");
                params.put("max-keys", "1000");
                params.put("prefix", projectId + "/");
                if (startAfter != null) {
                    params.put("start-after", startAfter);
                }
                String query = S3SigV4Signer.canonicalQuery(params);
                byte[] body = execute("/" + bucket, query, "GET", null, false);
                if (body == null) {
                    return;
                }
                String xml = new String(body, StandardCharsets.UTF_8);
                List<String> keys = extractObjectKeys(xml);
                if (keys.isEmpty()) {
                    break;
                }
                for (String key : keys) {
                    execute("/" + bucket + "/" + key, "", "DELETE", null, false);
                    deleted++;
                }
                if (!xml.contains("<IsTruncated>true</IsTruncated>")) {
                    break;
                }
                startAfter = keys.get(keys.size() - 1);
            }
            log.info("object store deleteProject done projectId={} deleted={}", projectId, deleted);
        } catch (Exception e) {
            log.warn("object store deleteProject failed projectId={} deleted={}: {}",
                    projectId, deleted, e.getMessage());
        }
    }

    @Override
    public java.util.List<String> listKeys(long projectId) {
        java.util.List<String> keys = new java.util.ArrayList<>();
        try {
            String startAfter = null;
            while (true) {
                Map<String, String> params = new LinkedHashMap<>();
                params.put("list-type", "2");
                params.put("max-keys", "1000");
                params.put("prefix", projectId + "/");
                if (startAfter != null) {
                    params.put("start-after", startAfter);
                }
                String query = S3SigV4Signer.canonicalQuery(params);
                byte[] body = execute("/" + bucket, query, "GET", null, false);
                if (body == null) {
                    return keys;
                }
                String xml = new String(body, StandardCharsets.UTF_8);
                List<String> objects = extractObjectKeys(xml);
                if (objects.isEmpty()) {
                    return keys;
                }
                for (String objectKey : objects) {
                    int slash = objectKey.lastIndexOf('/');
                    keys.add(slash >= 0 ? objectKey.substring(slash + 1) : objectKey);
                }
                if (!xml.contains("<IsTruncated>true</IsTruncated>")) {
                    return keys;
                }
                startAfter = objects.get(objects.size() - 1);
            }
        } catch (Exception e) {
            log.warn("object store listKeys failed projectId={}: {}", projectId, e.getMessage());
            return keys;
        }
    }

    @Override
    public void deleteKey(long projectId, String contentKey) {
        if (contentKey == null || contentKey.isEmpty()) {
            return;
        }
        execute(objectPath(projectId, contentKey), "", "DELETE", null, false);
    }

    @Override
    public String backend() {
        return "object";
    }

    /** 对象 canonical 路径:/bucket/{projectId}/{sha 前2}/{sha}(字符集安全,无需编码)。 */
    private String objectPath(long projectId, String key) {
        return "/" + bucket + "/" + projectId + "/" + key.substring(0, 2) + "/" + key;
    }

    /** 从 ListObjectsV2 XML 提取 <Key>(键字符集为数字/十六进制/斜杠,无需解码)。 */
    private static List<String> extractObjectKeys(String xml) {
        java.util.List<String> keys = new java.util.ArrayList<>();
        java.util.regex.Matcher matcher = java.util.regex.Pattern
                .compile("<Key>([^<]+)</Key>").matcher(xml);
        while (matcher.find()) {
            keys.add(matcher.group(1));
        }
        return keys;
    }

    /**
     * @return GET/HEAD 成功时载荷/空标记;404/失败返回 null
     * @throws ContentBlobStore.BlobStoreException PUT/DELETE 失败时(导入侧感知)
     */
    private byte[] execute(String canonicalPath, String canonicalQuery, String method,
                           byte[] body, boolean isRetry) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(endpoint + canonicalPath
                    + (canonicalQuery == null || canonicalQuery.isEmpty() ? "" : "?" + canonicalQuery));
            String host = url.getHost() + (url.getPort() == -1 ? "" : ":" + url.getPort());
            String payloadSha = body != null
                    ? S3SigV4Signer.hex(S3SigV4Signer.sha256(body)) : EMPTY_SHA256;
            String amzDate = amzDateNow();
            String authorization = S3SigV4Signer.authorization(
                    method, host, canonicalPath, canonicalQuery, payloadSha, amzDate, accessKey, secretKey);

            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setRequestMethod(method);
            conn.setRequestProperty("x-amz-date", amzDate);
            conn.setRequestProperty("x-amz-content-sha256", payloadSha);
            conn.setRequestProperty("Authorization", authorization);
            if (body != null) {
                conn.setDoOutput(true);
                conn.setFixedLengthStreamingMode(body.length);
                conn.setRequestProperty("Content-Type", "text/plain; charset=utf-8");
                try (OutputStream out = conn.getOutputStream()) {
                    out.write(body);
                }
            }
            int status = conn.getResponseCode();
            if (status == 200 || status == 204) {
                if ("GET".equals(method) && status == 200) {
                    try (InputStream in = conn.getInputStream()) {
                        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
                        byte[] chunk = new byte[8192];
                        int read;
                        while ((read = in.read(chunk)) != -1 && buffer.size() <= MAX_VALUE_BYTES) {
                            buffer.write(chunk, 0, read);
                        }
                        return buffer.toByteArray();
                    }
                }
                return new byte[0];
            }
            if (status == 404) {
                return null;
            }
            if ("PUT".equals(method) || "DELETE".equals(method)) {
                throw new ContentBlobStore.BlobStoreException(
                        "object store " + method + " failed: HTTP " + status + " " + endpoint);
            }
            log.debug("object store {} non-2xx (non-throwing): {} {}", method, status, canonicalPath);
            return null;
        } catch (IOException e) {
            if ("PUT".equals(method)) {
                throw new ContentBlobStore.BlobStoreException(
                        "object store put io error: " + e.getMessage(), e);
            }
            log.debug("object store {} io error{}: {}", method, isRetry ? " (retry done)" : "", e.getMessage());
            return null;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static String amzDateNow() {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'");
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return fmt.format(new Date());
    }

    /**
     * TODO-128 L1：endpoint 连通性探测（GET {endpoint}/minio/health/live，匿名健康端点）。
     * 供设置保存防呆与状态页红绿展示使用；不签名、不触碰桶数据。
     */
    public static ProbeResult probe(String endpoint) {
        long start = System.currentTimeMillis();
        String base = endpoint == null ? "" : endpoint.trim().replaceAll("/+$", "");
        if (base.isEmpty() || !base.startsWith("http://") && !base.startsWith("https://")) {
            return new ProbeResult(false, -1, "endpoint 为空或非 http(s) 地址", 0);
        }
        HttpURLConnection conn = null;
        try {
            URL url = new URL(base + "/minio/health/live");
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(PROBE_TIMEOUT_MS);
            conn.setReadTimeout(PROBE_TIMEOUT_MS);
            conn.setRequestMethod("GET");
            int status = conn.getResponseCode();
            boolean ok = status >= 200 && status < 300;
            return new ProbeResult(ok, status, ok ? null : "HTTP " + status,
                    System.currentTimeMillis() - start);
        } catch (IOException e) {
            return new ProbeResult(false, -1,
                    e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(),
                    System.currentTimeMillis() - start);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    /** TODO-128 L1：探测结果（reachable / HTTP 状态 / 错误信息 / 耗时 ms）。 */
    public static final class ProbeResult {
        public final boolean reachable;
        public final int httpStatus;
        public final String error;
        public final long latencyMs;

        public ProbeResult(boolean reachable, int httpStatus, String error, long latencyMs) {
            this.reachable = reachable;
            this.httpStatus = httpStatus;
            this.error = error;
            this.latencyMs = latencyMs;
        }
    }
}
