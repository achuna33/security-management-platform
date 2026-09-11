package com.codeaudit.common.artifact;

import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.TimeZone;

/**
 * 对象存储实现（S3 / MinIO，M1 制品存储切换）：S3 为持久真身，本地目录降级为
 * 物化缓存（materialized cache），键名保持与 {@link LocalArtifactStore} 完全一致的
 * 平铺布局（{@code uploads/<uuid>.zip}），读路径零变化。
 *
 * <p>设计要点（docs《扫描引擎与Server分离落地方案》M1 存储里程碑）：
 * <ul>
 * <li>写：{@link #openOutputStream} 先写本地 spool 文件（同缓存布局）并同步计算
 * SHA-256，close 时以实际哈希签名流式 PUT 到对象存储，成功后 spool 原地转正为
 * 缓存文件——即「写穿」：MinIO 与本地缓存同时持有制品，MinIO 是真身。</li>
 * <li>读：{@link #toLocalPath} 发现缓存缺失时自动从对象存储物化（过渡期沿用
 * Files.* 的既有读路径都经由此桥）；远端也无此对象时返回目标路径由调用方判存在。</li>
 * <li>删：缓存与对象存储双向清理；对象存储侧清理失败仅记日志（删除为尽力而为，
 * 孤儿对象交由桶生命周期策略兜底）。</li>
 * <li>键名迁往 {@code artifacts/{tenant}/{project}/{sha256}/...} 的结构化布局
 * 涉及 file_uuid 数据模型迁移，推迟到 M2；当前键 = 平铺文件名 + 可选桶内前缀。</li>
 * </ul>
 *
 * <p>安全约束与 {@link LocalArtifactStore} 相同：key 必须解析为缓存根内的相对
 * 路径，拒绝路径穿越与绝对路径。零 SDK 依赖，请求经 {@link S3SigV4Signer} 签名。
 */
public class S3ArtifactStore implements ArtifactStore {

    private static final int CONNECT_TIMEOUT_MS = 3000;
    private static final int READ_TIMEOUT_MS = 30000;

    private final String endpoint;
    private final String bucket;
    private final String accessKey;
    private final String secretKey;
    private final String keyPrefix;
    private final Path cacheDir;

    public S3ArtifactStore(String endpoint, String bucket, String accessKey, String secretKey,
            String keyPrefix, Path cacheDir) {
        this.endpoint = endpoint == null ? "" : endpoint.replaceAll("/+$", "");
        this.bucket = bucket == null ? "" : bucket.trim();
        this.accessKey = accessKey == null ? "" : accessKey.trim();
        this.secretKey = secretKey == null ? "" : secretKey.trim();
        String prefix = keyPrefix == null ? "" : keyPrefix.trim();
        if (!prefix.isEmpty() && !prefix.endsWith("/")) {
            prefix = prefix + "/";
        }
        this.keyPrefix = prefix;
        Path normalized = cacheDir == null ? null : cacheDir.toAbsolutePath().normalize();
        if (normalized == null) {
            throw new IllegalArgumentException("cacheDir must not be null");
        }
        this.cacheDir = normalized;
    }

    @Override
    public String scheme() {
        return SCHEME_S3;
    }

    /** 桶内对象键 = 前缀 + 平铺文件名（键字符集为 uuid/扩展名，无需编码，防御性编码除外）。 */
    private String objectKey(String key) {
        return keyPrefix + key;
    }

    @Override
    public OutputStream openOutputStream(String key) throws IOException {
        Path target = safeResolve(key);
        if (target.getParent() != null) {
            Files.createDirectories(target.getParent());
        }
        Path spool = target.resolveSibling(target.getFileName() + ".s3upload");
        Files.deleteIfExists(spool);
        return new SpoolAndUploadOutputStream(key, objectKey(key), spool, target);
    }

    @Override
    public InputStream openInputStream(String key) throws IOException {
        Path cached = materialize(key);
        return Files.newInputStream(cached, java.nio.file.StandardOpenOption.READ);
    }

    @Override
    public boolean exists(String key) {
        Path cached = safeResolve(key);
        if (Files.isRegularFile(cached)) {
            return true;
        }
        return head(objectKey(key)) == 200;
    }

    @Override
    public void delete(String key) throws IOException {
        try {
            Files.deleteIfExists(safeResolve(key));
        } catch (IOException e) {
            // 缓存清理失败不阻断对象存储侧删除
        }
        int status = request("DELETE", objectKey(key), null, null, 0, null);
        if (status != 200 && status != 204 && status != 404) {
            throw new IOException("s3 delete failed: HTTP " + status + " key=" + key);
        }
    }

    @Override
    public String toUri(String key) {
        return scheme() + ":" + bucket + "/" + objectKey(key);
    }

    @Override
    public String toKey(String uri) {
        if (uri == null) {
            throw new IllegalArgumentException("uri must not be null");
        }
        String prefix = scheme() + ":";
        if (!uri.startsWith(prefix)) {
            throw new IllegalArgumentException("unsupported uri scheme (expect '" + prefix + "'): " + uri);
        }
        String rest = uri.substring(prefix.length());
        String bucketSlash = bucket + "/";
        if (!rest.startsWith(bucketSlash)) {
            throw new IllegalArgumentException("uri bucket mismatch: " + uri);
        }
        String key = rest.substring(bucketSlash.length());
        if (!keyPrefix.isEmpty() && key.startsWith(keyPrefix)) {
            key = key.substring(keyPrefix.length());
        }
        safeResolve(key);
        return key;
    }

    @Override
    public Path toLocalPath(String key) {
        Path cached = safeResolve(key);
        if (Files.isRegularFile(cached)) {
            return cached;
        }
        try {
            return materialize(key);
        } catch (IOException e) {
            // 远端缺失/不可达：按写意图返回目标路径，由调用方判存在
            return cached;
        }
    }

    /** 缓存命中直接返回；否则从对象存储下载物化（.s3download 临时文件原子转正）。 */
    private Path materialize(String key) throws IOException {
        Path target = safeResolve(key);
        if (Files.isRegularFile(target)) {
            return target;
        }
        if (target.getParent() != null) {
            Files.createDirectories(target.getParent());
        }
        Path temp = target.resolveSibling(target.getFileName() + ".s3download");
        Files.deleteIfExists(temp);
        int status = request("GET", objectKey(key), null, temp, 0, null);
        if (status != 200) {
            Files.deleteIfExists(temp);
            throw new IOException("s3 get failed: HTTP " + status + " key=" + key);
        }
        try {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException e) {
            Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
        }
        return target;
    }

    private int head(String objectKey) {
        return request("HEAD", objectKey, null, null, 0, null);
    }

    /** 桶可达性探测（HEAD /bucket）；可达（含 403 凭据问题）即视为服务在线。 */
    public boolean pingBucket() {
        return request("HEAD", "", null, null, 0, null) > 0;
    }

    /**
     * 执行一次签名请求。
     *
     * @param bodyFile PUT 的载荷来源（流式，固定长度 + 实际 SHA-256 签名）
     * @param sink     GET 的载荷落盘目标（不落内存，制品可达数百 MB）
     * @return HTTP 状态码；网络类异常返回 -1（调用方按缺失/失败语义处理）
     */
    private int request(String method, String objectKey, Path bodyFile, Path sink,
            long bodySize, String bodySha256Hex) {
        HttpURLConnection conn = null;
        String canonicalPath = "/" + bucket
                + (objectKey.isEmpty() ? "" : "/" + S3SigV4Signer.urlEncode(objectKey)
                        .replace("%2F", "/"));
        try {
            URL url = new URL(endpoint + canonicalPath);
            String host = url.getHost() + (url.getPort() == -1 ? "" : ":" + url.getPort());
            String payloadSha = bodySha256Hex != null ? bodySha256Hex : S3SigV4Signer.EMPTY_SHA256;
            String amzDate = amzDateNow();
            String authorization = S3SigV4Signer.authorization(
                    method, host, canonicalPath, "", payloadSha, amzDate, accessKey, secretKey);

            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
            conn.setReadTimeout(READ_TIMEOUT_MS);
            conn.setRequestMethod(method);
            conn.setRequestProperty("x-amz-date", amzDate);
            conn.setRequestProperty("x-amz-content-sha256", payloadSha);
            conn.setRequestProperty("Authorization", authorization);
            if (bodyFile != null) {
                conn.setDoOutput(true);
                conn.setFixedLengthStreamingMode(bodySize);
                conn.setRequestProperty("Content-Type", "application/octet-stream");
                try (InputStream in = Files.newInputStream(bodyFile);
                     OutputStream out = conn.getOutputStream()) {
                    copy(in, out);
                }
            }
            int status = conn.getResponseCode();
            if (sink != null && status == 200) {
                try (InputStream in = conn.getInputStream()) {
                    try (OutputStream out = new FileOutputStream(sink.toFile())) {
                        copy(in, out);
                    }
                }
            }
            return status;
        } catch (IOException e) {
            return -1;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
        }
    }

    private static String amzDateNow() {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'");
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return fmt.format(new Date());
    }

    /** 把 key 解析为缓存根内的绝对路径；拒绝空值、绝对 key、null 字节与穿越。 */
    private Path safeResolve(String key) {
        if (key == null || key.isEmpty()) {
            throw new IllegalArgumentException("key must not be blank");
        }
        if (key.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("key must not contain NUL bytes");
        }
        Path raw = Paths.get(key);
        if (raw.isAbsolute()) {
            throw new IllegalArgumentException("key must be relative: " + key);
        }
        Path resolved = cacheDir.resolve(raw).normalize();
        if (!resolved.startsWith(cacheDir)) {
            throw new IllegalArgumentException("key escapes cache dir: " + key);
        }
        return resolved;
    }

    /**
     * 写穿流：字节先落本地 spool 文件（同缓存布局）并同步计算 SHA-256；
     * close 时以实际哈希签名流式 PUT，成功后 spool 原子转正为缓存文件。
     * PUT 失败抛 IOException 且清理 spool——MinIO 是真身，上传失败必须让调用方感知。
     */
    private final class SpoolAndUploadOutputStream extends OutputStream {

        private final String key;
        private final String objectKey;
        private final Path spool;
        private final Path target;
        private final FileOutputStream out;
        private final MessageDigest digest = newDigest();
        private long size;

        SpoolAndUploadOutputStream(String key, String objectKey, Path spool, Path target)
                throws IOException {
            this.key = key;
            this.objectKey = objectKey;
            this.spool = spool;
            this.target = target;
            this.out = new FileOutputStream(spool.toFile());
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            digest.update((byte) b);
            size++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            digest.update(b, off, len);
            size += len;
        }

        @Override
        public void flush() throws IOException {
            out.flush();
        }

        @Override
        public void close() throws IOException {
            out.close();
            try {
                String sha = S3SigV4Signer.hex(digest.digest());
                int status = request("PUT", objectKey, spool, null, size, sha);
                if (status != 200) {
                    throw new IOException("s3 put failed: HTTP " + status + " key=" + key);
                }
                try {
                    Files.move(spool, target, StandardCopyOption.REPLACE_EXISTING,
                            StandardCopyOption.ATOMIC_MOVE);
                } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                    Files.move(spool, target, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(spool);
            }
        }
    }

    private static MessageDigest newDigest() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
