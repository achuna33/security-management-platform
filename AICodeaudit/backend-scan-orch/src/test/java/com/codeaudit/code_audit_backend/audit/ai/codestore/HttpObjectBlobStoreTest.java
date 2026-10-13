package com.codeaudit.code_audit_backend.audit.ai.codestore;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

import java.net.HttpURLConnection;
import java.net.URL;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 对象存储后端集成测试(私有桶 + SigV4 签名):仅当本地 MinIO 可达时执行,
 * 离线自动跳过。凭据经系统属性注入,默认对齐 docker-compose minio 服务。
 * 覆盖 put/get/contains/deleteProject(含 ListObjectsV2 分页删除)全回环。
 */
class HttpObjectBlobStoreTest {

    private static final String ENDPOINT = System.getProperty(
            "code.store.blob.endpoint", "http://localhost:9000");
    private static final String BUCKET = System.getProperty(
            "code.store.blob.bucket", "aicodeaudit-derived");
    private static final String ACCESS_KEY = System.getProperty(
            "code.store.blob.access-key", "aicodeaudit");
    private static final String SECRET_KEY = System.getProperty(
            "code.store.blob.secret-key", "aicodeaudit-minio-secret");

    private static boolean endpointReachable() {
        try {
            HttpURLConnection conn = (HttpURLConnection) new URL(ENDPOINT + "/" + BUCKET)
                    .openConnection();
            conn.setConnectTimeout(1500);
            conn.setReadTimeout(1500);
            conn.setRequestMethod("GET");
            int status = conn.getResponseCode();
            conn.disconnect();
            return status >= 200 && status < 500; // 401/403(私有桶)也代表服务在
        } catch (Exception e) {
            return false;
        }
    }

    @Test
    void putGetContainsDeleteRoundTrip_privateBucketSigV4() {
        Assumptions.assumeTrue(endpointReachable(), "本地 MinIO 不可达,跳过 object 后端集成测试");

        HttpObjectBlobStore store = new HttpObjectBlobStore(ENDPOINT, BUCKET, ACCESS_KEY, SECRET_KEY);
        assertEquals("object", store.backend());

        String text = "func IntegrationOnly() {} // " + System.nanoTime();
        String key = store.putText(9001L, text);
        assertEquals(SignatureKeys.sha256Hex(text), key);
        assertTrue(store.containsText(9001L, key));
        assertEquals(text, store.getText(9001L, key));

        store.deleteProject(9001L);
        assertFalse(store.containsText(9001L, key));
    }

    @Test
    void wrongCredentials_failClosed() {
        Assumptions.assumeTrue(endpointReachable(), "本地 MinIO 不可达,跳过");

        // 错误凭据:GET 必须 403 → null(不抛);PUT 抛 BlobStoreException(导入侧感知)
        HttpObjectBlobStore bad = new HttpObjectBlobStore(ENDPOINT, BUCKET, "wrong", "wrong");
        org.junit.jupiter.api.Assertions.assertNull(bad.getText(9002L, SignatureKeys.sha256Hex("x")));
        boolean threw = false;
        try {
            bad.putText(9002L, "should-not-write");
        } catch (ContentBlobStore.BlobStoreException expected) {
            threw = true;
        }
        assertTrue(threw, "错误凭据 PUT 必须失败(不得匿名写入)");
    }

    @Test
    void getText_returnsNullWhenBackendDown() {
        HttpObjectBlobStore store = new HttpObjectBlobStore(
                "http://127.0.0.1:1", BUCKET, ACCESS_KEY, SECRET_KEY);
        // 查询侧失败一律 null,不抛(接口纪律)
        org.junit.jupiter.api.Assertions.assertNull(store.getText(9003L, SignatureKeys.sha256Hex("x")));
        assertFalse(store.containsText(9003L, SignatureKeys.sha256Hex("x")));
    }

    /** TODO-128 L1：endpoint 连通性探测——拒连地址/非法地址/真实 MinIO 三态。 */
    @Test
    void probe_classifiesReachability() {
        HttpObjectBlobStore.ProbeResult refused = HttpObjectBlobStore.probe("http://127.0.0.1:1");
        assertFalse(refused.reachable);
        assertTrue(refused.error != null && !refused.error.isEmpty());

        HttpObjectBlobStore.ProbeResult malformed = HttpObjectBlobStore.probe("not-a-url");
        assertFalse(malformed.reachable);

        HttpObjectBlobStore.ProbeResult blank = HttpObjectBlobStore.probe("");
        assertFalse(blank.reachable);

        Assumptions.assumeTrue(endpointReachable(), "本地 MinIO 不可达,跳过可达分支");
        HttpObjectBlobStore.ProbeResult ok = HttpObjectBlobStore.probe(ENDPOINT);
        assertTrue(ok.reachable);
        assertEquals(200, ok.httpStatus);
        assertTrue(ok.latencyMs >= 0);
    }
}
