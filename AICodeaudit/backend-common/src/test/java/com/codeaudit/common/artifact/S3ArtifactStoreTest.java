package com.codeaudit.common.artifact;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * 以进程内 fake S3（JDK HttpServer）验证 S3ArtifactStore 的写穿/物化/双删契约。
 * 不依赖真实 MinIO；仅校验方法语义与本地缓存桥，不校验签名算法本身（由真实
 * MinIO 端到端链路覆盖）。
 */
class S3ArtifactStoreTest {

    @TempDir
    Path cacheDir;

    private HttpServer server;
    private FakeS3 fakeS3;
    private S3ArtifactStore store;
    private String endpoint;

    @BeforeEach
    void setUp() throws IOException {
        fakeS3 = new FakeS3();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", fakeS3);
        server.start();
        endpoint = "http://127.0.0.1:" + server.getAddress().getPort();
        store = new S3ArtifactStore(endpoint, "bucket", "ak", "sk", "artifacts/", cacheDir);
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void writeThroughPutsObjectAndKeepsLocalCache() throws IOException {
        byte[] content = "hello artifact".getBytes(StandardCharsets.UTF_8);
        try (OutputStream out = store.openOutputStream("a1b2c3.zip")) {
            out.write(content);
        }

        assertEquals(new String(content, StandardCharsets.UTF_8),
                fakeS3.objects.get("artifacts/a1b2c3.zip"));
        assertEquals(new String(content, StandardCharsets.UTF_8),
                new String(Files.readAllBytes(cacheDir.resolve("a1b2c3.zip")), StandardCharsets.UTF_8));
        assertTrue(fakeS3.lastPutHadAuthorization);
    }

    @Test
    void openInputStreamReadsFromCache() throws IOException {
        try (OutputStream out = store.openOutputStream("k.zip")) {
            out.write(42);
        }
        try (InputStream in = store.openInputStream("k.zip")) {
            assertEquals(42, in.read());
        }
    }

    @Test
    void missingCacheMaterializesFromObjectStorage() throws IOException {
        fakeS3.objects.put("artifacts/remote.zip", "remote-bytes");
        try (InputStream in = store.openInputStream("remote.zip")) {
            assertEquals("remote-bytes", readAll(in));
        }
        // 物化后本地缓存存在
        assertEquals("remote-bytes",
                new String(Files.readAllBytes(cacheDir.resolve("remote.zip")), StandardCharsets.UTF_8));
    }

    @Test
    void toLocalPathMaterializesAndFallsBackToTargetWhenRemoteMissing() throws IOException {
        fakeS3.objects.put("artifacts/only-remote.zip", "x");
        assertEquals(cacheDir.resolve("only-remote.zip"), store.toLocalPath("only-remote.zip"));
        assertTrue(Files.exists(cacheDir.resolve("only-remote.zip")));

        Path missing = store.toLocalPath("never-exists.zip");
        assertEquals(cacheDir.resolve("never-exists.zip"), missing);
        assertFalse(Files.exists(missing));
    }

    @Test
    void existsChecksCacheThenRemote() throws IOException {
        fakeS3.objects.put("artifacts/remote-only.zip", "x");
        assertTrue(store.exists("remote-only.zip"));

        Files.write(cacheDir.resolve("local-only.zip"), new byte[] {1});
        fakeS3.downs.clear();
        assertTrue(store.exists("local-only.zip"));

        assertFalse(store.exists("nothing.zip"));
    }

    @Test
    void deleteRemovesCacheAndObject() throws IOException {
        try (OutputStream out = store.openOutputStream("gone.zip")) {
            out.write(1);
        }
        store.delete("gone.zip");
        assertFalse(Files.exists(cacheDir.resolve("gone.zip")));
        assertFalse(fakeS3.objects.containsKey("artifacts/gone.zip"));
    }

    @Test
    void uriKeyRoundTrip() {
        assertEquals("s3:bucket/artifacts/abc.zip", store.toUri("abc.zip"));
        assertEquals("abc.zip", store.toKey(store.toUri("abc.zip")));
        assertThrows(IllegalArgumentException.class, () -> store.toKey("local:abc.zip"));
    }

    @Test
    void rejectsTraversalAndAbsoluteKeys() {
        assertThrows(IllegalArgumentException.class, () -> store.openOutputStream("../escape.zip"));
        assertThrows(IllegalArgumentException.class, () -> store.toLocalPath("/abs.zip"));
        assertDoesNotThrow(() -> store.toLocalPath("sub/ok.zip"));
    }

    @Test
    void putFailurePropagatesAndLeavesNoCache() {
        fakeS3.failPuts = true;
        assertThrows(IOException.class, () -> {
            try (OutputStream out = store.openOutputStream("doomed.zip")) {
                out.write(1);
            }
        });
        assertFalse(Files.exists(cacheDir.resolve("doomed.zip")));
        assertFalse(Files.exists(cacheDir.resolve("doomed.zip.s3upload")));
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            buffer.write(b);
        }
        return new String(buffer.toByteArray(), StandardCharsets.UTF_8);
    }

    /** 极简 S3 语义桩：PUT 存内存、GET 回放、HEAD/DELETE 维护存在性、可注入 PUT 失败。 */
    private static final class FakeS3 implements com.sun.net.httpserver.HttpHandler {

        final Map<String, String> objects = new ConcurrentHashMap<String, String>();
        final Map<String, Integer> downs = new LinkedHashMap<String, Integer>();
        volatile boolean failPuts;
        volatile boolean lastPutHadAuthorization;

        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String path = exchange.getRequestURI().getPath();
            String method = exchange.getRequestMethod();
            record(method, path);
            if ("PUT".equals(method)) {
                lastPutHadAuthorization = exchange.getRequestHeaders().getFirst("Authorization") != null;
                if (failPuts) {
                    respond(exchange, 500, 0);
                    return;
                }
                ByteArrayOutputStream buffer = new ByteArrayOutputStream();
                byte[] chunk = new byte[8192];
                int read;
                try (InputStream in = exchange.getRequestBody()) {
                    while ((read = in.read(chunk)) != -1) {
                        buffer.write(chunk, 0, read);
                    }
                }
                objects.put(stripBucket(path), new String(buffer.toByteArray(), StandardCharsets.UTF_8));
                respond(exchange, 200, 0);
                return;
            }
            String key = stripBucket(path);
            if ("GET".equals(method)) {
                String body = objects.get(key);
                if (body == null) {
                    respond(exchange, 404, 0);
                    return;
                }
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                respond(exchange, 200, bytes.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(bytes);
                }
                return;
            }
            if ("HEAD".equals(method)) {
                respond(exchange, objects.containsKey(key) ? 200 : 404, 0);
                return;
            }
            if ("DELETE".equals(method)) {
                objects.remove(key);
                respond(exchange, 204, 0);
                return;
            }
            respond(exchange, 400, 0);
        }

        /** /bucket/<key> → <key>；桶本身路径返回空。 */
        private static String stripBucket(String path) {
            String rest = path.substring(1);
            int slash = rest.indexOf('/');
            return slash < 0 ? "" : rest.substring(slash + 1);
        }

        private void record(String method, String path) {
            Integer count = downs.get(method + " " + path);
            downs.put(method + " " + path, count == null ? 1 : count + 1);
        }

        private static void respond(HttpExchange exchange, int status, int bodyLength) throws IOException {
            exchange.sendResponseHeaders(status, bodyLength == 0 ? -1 : bodyLength);
            if (bodyLength == 0) {
                exchange.close();
            }
        }
    }
}
