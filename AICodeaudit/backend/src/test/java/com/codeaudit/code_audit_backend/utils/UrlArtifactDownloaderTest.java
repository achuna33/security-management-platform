package com.codeaudit.code_audit_backend.utils;

import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import com.codeaudit.common.error.AppException;
import com.codeaudit.common.error.ErrorCode;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * URL 直链下载器防线测试：协议白名单、回环地址守卫（SSRF 底线）、
 * Content-Disposition 文件名优先、下载体积上限（平台上限与 URL 固定上限取较小值）。
 */
class UrlArtifactDownloaderTest {

    private HttpServer server;
    private String baseUrl;
    private final UrlArtifactDownloader downloader = new UrlArtifactDownloader();

    @TempDir
    Path tmp;

    @BeforeEach
    void setUp() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        byte[] zipBytes = buildZipBytes();
        server.createContext("/pkg.zip", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/zip");
            exchange.sendResponseHeaders(200, zipBytes.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(zipBytes);
            }
        });
        server.createContext("/artifacts/download", exchange -> {
            exchange.getResponseHeaders().add("Content-Disposition",
                    "attachment; filename=\"service-1.0.tar.gz\"");
            byte[] body = "fake-gzip-body".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        configure(downloader, 5, 10, 500, false);
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void rejectsNonHttpSchemes() {
        assertThrows(IllegalArgumentException.class,
                () -> downloader.download("ftp://example.com/a.zip", UrlArtifactDownloader.AuthSpec.none()));
        assertThrows(IllegalArgumentException.class,
                () -> downloader.download("file:///etc/passwd", UrlArtifactDownloader.AuthSpec.none()));
        assertThrows(IllegalArgumentException.class,
                () -> downloader.download("", UrlArtifactDownloader.AuthSpec.none()));
    }

    @Test
    void rejectsLoopbackUnlessExplicitlyAllowed() {
        IllegalArgumentException error = assertThrows(IllegalArgumentException.class,
                () -> downloader.download(baseUrl + "/pkg.zip", UrlArtifactDownloader.AuthSpec.none()));
        assertTrue(error.getMessage().contains("allow-loopback"), "unexpected: " + error.getMessage());

        // 显式放开后可下载（本机文件服务场景）
        configure(downloader, 5, 10, 500, true);
        try {
            UrlArtifactDownloader.DownloadedArtifact downloaded =
                    downloader.download(baseUrl + "/pkg.zip", UrlArtifactDownloader.AuthSpec.none());
            assertEquals("pkg.zip", downloaded.getFilename());
            assertTrue(Files.size(downloaded.getTempFile()) > 0);
            Files.deleteIfExists(downloaded.getTempFile());
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    @Test
    void prefersContentDispositionFilename() throws Exception {
        configure(downloader, 5, 10, 500, true);
        UrlArtifactDownloader.DownloadedArtifact downloaded =
                downloader.download(baseUrl + "/artifacts/download?raw=true", UrlArtifactDownloader.AuthSpec.none());
        assertEquals("service-1.0.tar.gz", downloaded.getFilename());
        Files.deleteIfExists(downloaded.getTempFile());
    }

    @Test
    void enforcesDownloadSizeCap() {
        configure(downloader, 5, 10, 0, true); // 0MB 上限：任何内容都超限
        assertThrows(java.io.IOException.class,
                () -> downloader.download(baseUrl + "/pkg.zip", UrlArtifactDownloader.AuthSpec.none()));
    }

    @Test
    void platformLimitTighterThanUrlCapYields413() {
        // 平台上限（64 字节）比 URL 固定上限（500MB）更严：按平台上限拦，回 413 并指向平台设置
        configure(downloader, 5, 10, 500, true);
        ReflectionTestUtils.setField(downloader, "uploadLimitResolver", platformLimitOf(64L));

        AppException error = assertThrows(AppException.class,
                () -> downloader.download(baseUrl + "/pkg.zip", UrlArtifactDownloader.AuthSpec.none()));

        assertEquals(ErrorCode.PAYLOAD_TOO_LARGE, error.getErrorCode());
        assertTrue(error.getMessage().contains("平台设置"), "unexpected: " + error.getMessage());
    }

    @Test
    void urlCapTighterKeepsExistingFailureChannel() {
        // URL 固定上限（0MB）比平台上限（1GB）更严：沿用既有 IOException 通道，不冒充平台限制
        configure(downloader, 5, 10, 0, true);
        ReflectionTestUtils.setField(downloader, "uploadLimitResolver", platformLimitOf(1024L * 1024 * 1024));

        assertThrows(java.io.IOException.class,
                () -> downloader.download(baseUrl + "/pkg.zip", UrlArtifactDownloader.AuthSpec.none()));
    }

    @Test
    void rejectsByContentLengthBeforeDownloading() {
        // 远端声明 10MB：平台上限 64 字节，读第一个字节之前就拒
        configure(downloader, 5, 10, 500, true);
        ReflectionTestUtils.setField(downloader, "uploadLimitResolver", platformLimitOf(64L));
        byte[] big = new byte[10 * 1024 * 1024];
        server.createContext("/big.zip", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/zip");
            exchange.sendResponseHeaders(200, big.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(big);
            }
        });

        AppException error = assertThrows(AppException.class,
                () -> downloader.download(baseUrl + "/big.zip", UrlArtifactDownloader.AuthSpec.none()));

        assertEquals(ErrorCode.PAYLOAD_TOO_LARGE, error.getErrorCode());
        // 实际大小等于远端声明长度 = 走的是声明预检；若是流式熔断，只会带首个 8KB 分块的大小
        assertEquals(10L * 1024 * 1024, ((Map<?, ?>) error.getDetails()).get("actualBytes"));
    }

    private static UploadLimitResolver platformLimitOf(long maxBytes) {
        UploadLimitResolver resolver = mock(UploadLimitResolver.class);
        when(resolver.maxBytes()).thenReturn(maxBytes);
        when(resolver.limitExceeded(anyLong())).thenAnswer(invocation -> {
            long actual = invocation.getArgument(0);
            Map<String, Object> details = new LinkedHashMap<String, Object>();
            details.put("actualBytes", actual);
            return new AppException(ErrorCode.PAYLOAD_TOO_LARGE,
                    "代码包 " + actual + " 字节超过平台上限（可在「平台设置 → 上传限制」调整）", details);
        });
        return resolver;
    }

    @Test
    void reportsHttpFailureWithStatus() {
        configure(downloader, 5, 10, 500, true);
        server.createContext("/missing", exchange -> {
            exchange.sendResponseHeaders(404, 0);
            exchange.close();
        });
        assertThrows(java.io.IOException.class,
                () -> downloader.download(baseUrl + "/missing", null));
    }

    private static void configure(UrlArtifactDownloader downloader, int connectSeconds,
            int readSeconds, long maxMb, boolean allowLoopback) {
        ReflectionTestUtils.setField(downloader, "connectTimeoutSeconds", connectSeconds);
        ReflectionTestUtils.setField(downloader, "readTimeoutSeconds", readSeconds);
        ReflectionTestUtils.setField(downloader, "maxDownloadSizeMb", maxMb);
        ReflectionTestUtils.setField(downloader, "allowLoopback", allowLoopback);
    }

    private static byte[] buildZipBytes() throws Exception {
        java.io.ByteArrayOutputStream buffer = new java.io.ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(buffer)) {
            zos.putNextEntry(new ZipEntry("hello.txt"));
            zos.write("url-import".getBytes(StandardCharsets.UTF_8));
        }
        return buffer.toByteArray();
    }
}
