package com.codeaudit.code_audit_backend.utils;

import com.codeaudit.code_audit_backend.service.UploadLimitResolver;
import lombok.Getter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * URL 直链源码包下载器：服务端代取内网 Nexus/Artifactory 等制品直链，复用上传归一化链路。
 * 防线：仅 http/https；回环/链路本地/通配地址默认拒绝（SSRF 底线，可用配置放开）；
 * 连接/读取超时与下载体积上限；2xx 校验；Content-Disposition 文件名优先。
 * 内网私网地址默认放行——内网制品源是本能力的主用途，收紧策略由部署方自行配置。
 */
@Component
public class UrlArtifactDownloader {

    private static final Pattern FILENAME_PARAM = Pattern.compile("filename\\*?=\"?([^\";]+)\"?", Pattern.CASE_INSENSITIVE);
    private static final long MB = 1024L * 1024L;

    @Value("${url-source.connect-timeout-seconds:10}")
    private int connectTimeoutSeconds;

    @Value("${url-source.read-timeout-seconds:120}")
    private int readTimeoutSeconds;

    @Value("${url-source.max-download-size-mb:500}")
    private long maxDownloadSizeMb;

    /** 回环/链路本地/通配地址默认拒绝；本机文件服务场景可显式放开。 */
    @Value("${url-source.allow-loopback:false}")
    private boolean allowLoopback;

    /** 代码包平台上限（平台设置「上传限制」）；与 url-source.max-download-size-mb 取较小值。 */
    @Autowired
    private UploadLimitResolver uploadLimitResolver;

    /** 下载结果：临时文件（调用方负责删除）与推导出的文件名（用于格式白名单判定与回显）。 */
    @Getter
    public static final class DownloadedArtifact {
        private final Path tempFile;
        private final String filename;

        public DownloadedArtifact(Path tempFile, String filename) {
            this.tempFile = tempFile;
            this.filename = filename;
        }
    }

    /** 已解析的鉴权材料（工具层不接触持久化实体，由调用方从凭证记录换算）。 */
    public static final class AuthSpec {
        private final String kind;
        private final String username;
        private final String password;
        private final String token;

        private AuthSpec(String kind, String username, String password, String token) {
            this.kind = kind;
            this.username = username;
            this.password = password;
            this.token = token;
        }

        public static AuthSpec none() {
            return new AuthSpec(null, null, null, null);
        }

        /** 用户名密码 → HTTP Basic。 */
        public static AuthSpec basic(String username, String password) {
            if (!StringUtils.hasText(username) || !StringUtils.hasText(password)) {
                throw new IllegalArgumentException("密码凭证必须包含用户名和密码");
            }
            return new AuthSpec("PASSWORD", username, password, null);
        }

        /** 访问令牌 → Authorization: Bearer。 */
        public static AuthSpec bearer(String token) {
            if (!StringUtils.hasText(token)) {
                throw new IllegalArgumentException("Key凭证必须包含AccessKey");
            }
            return new AuthSpec("KEY", null, null, token);
        }
    }

    public DownloadedArtifact download(String rawUrl, AuthSpec auth) throws IOException {
        if (!StringUtils.hasText(rawUrl)) {
            throw new IllegalArgumentException("URL不能为空");
        }
        URL url = parseAndGuard(rawUrl.trim());

        HttpURLConnection connection = (HttpURLConnection) url.openConnection();
        connection.setConnectTimeout(connectTimeoutSeconds * 1000);
        connection.setReadTimeout(readTimeoutSeconds * 1000);
        connection.setInstanceFollowRedirects(true);
        applyAuthorization(connection, auth);

        int status = connection.getResponseCode();
        if (status < 200 || status >= 300) {
            String detail = readBoundedError(connection);
            connection.disconnect();
            throw new IOException("URL 拉取失败（HTTP " + status + (detail.isEmpty() ? "" : "：" + detail) + "）");
        }

        String filename = resolveFilename(connection, url);
        // 平台上限（平台设置「上传限制」）与 URL 拉取自身的固定上限取较小值：平台上限调低时 URL 导入同步收紧；
        // 默认（2048MB）时仍是 url-source.max-download-size-mb 说了算，行为与此前一致
        long platformLimit = uploadLimitResolver != null ? uploadLimitResolver.maxBytes() : Long.MAX_VALUE;
        boolean platformBound = platformLimit <= maxDownloadSizeMb * MB;
        long limitBytes = Math.min(platformLimit, maxDownloadSizeMb * MB);
        long declaredLength = connection.getContentLengthLong();
        if (declaredLength > limitBytes) {
            // 远端给了 Content-Length：还没开始下载就拒，不必先把超限内容拉回来
            connection.disconnect();
            throwExceedsLimit(declaredLength, platformBound);
        }
        Path tempFile = Files.createTempFile("url-source-", "-download");
        try {
            long total = 0L;
            try (InputStream input = connection.getInputStream();
                 OutputStream output = Files.newOutputStream(tempFile)) {
                byte[] buffer = new byte[8192];
                int read;
                while ((read = input.read(buffer)) != -1) {
                    total += read;
                    if (total > limitBytes) {
                        throwExceedsLimit(total, platformBound);
                    }
                    output.write(buffer, 0, read);
                }
            }
            if (total == 0L) {
                throw new IOException("URL 拉取内容为空");
            }
            connection.disconnect();
            return new DownloadedArtifact(tempFile, filename);
        } catch (IOException | RuntimeException failure) {
            connection.disconnect();
            try {
                Files.deleteIfExists(tempFile);
            } catch (IOException ignored) {
            }
            throw failure;
        }
    }

    /**
     * 超过的是平台上限 → 413（文案指向「平台设置 → 上传限制」，由 UrlSourceController 透传）；
     * 超过的是 URL 拉取固定上限 → 沿用既有的 400 通道。两者异常类型不同，调用点按 if/else 各自抛。
     */
    private void throwExceedsLimit(long actualBytes, boolean platformBound) throws IOException {
        if (platformBound) {
            // platformBound 为真时 resolver 必非空（resolver 为空时平台上限视为无穷大）
            throw uploadLimitResolver.limitExceeded(actualBytes);
        }
        throw new IOException("URL 拉取内容超过上限（" + maxDownloadSizeMb + "MB），已中止");
    }

    private URL parseAndGuard(String rawUrl) throws IOException {
        URL url;
        try {
            url = new URL(rawUrl);
        } catch (IOException e) {
            throw new IllegalArgumentException("URL无效: " + rawUrl);
        }
        String protocol = url.getProtocol() == null ? "" : url.getProtocol().toLowerCase(Locale.ROOT);
        if (!"http".equals(protocol) && !"https".equals(protocol)) {
            throw new IllegalArgumentException("URL直链仅支持 http/https");
        }
        String host = url.getHost();
        if (!StringUtils.hasText(host)) {
            throw new IllegalArgumentException("URL缺少主机名");
        }
        if (!allowLoopback) {
            for (InetAddress address : InetAddress.getAllByName(host)) {
                if (address.isLoopbackAddress() || address.isLinkLocalAddress()
                        || address.isAnyLocalAddress()) {
                    throw new IllegalArgumentException(
                            "默认禁止拉取本机/链路本地地址（如确需请在服务端配置 url-source.allow-loopback=true）");
                }
            }
        }
        return url;
    }

    private static void applyAuthorization(HttpURLConnection connection, AuthSpec auth) {
        if (auth == null || auth.kind == null) {
            return;
        }
        if ("PASSWORD".equals(auth.kind)) {
            String token = Base64.getEncoder().encodeToString(
                    (auth.username + ":" + auth.password).getBytes(StandardCharsets.UTF_8));
            connection.setRequestProperty("Authorization", "Basic " + token);
        } else if ("KEY".equals(auth.kind)) {
            connection.setRequestProperty("Authorization", "Bearer " + auth.token);
        } else {
            throw new IllegalArgumentException("不支持的凭证类型: " + auth.kind);
        }
    }

    /** 文件名：Content-Disposition 优先，其次 URL 末段；调用方再做白名单后缀校验。 */
    private static String resolveFilename(HttpURLConnection connection, URL url) {
        String disposition = connection.getHeaderField("Content-Disposition");
        if (StringUtils.hasText(disposition)) {
            Matcher matcher = FILENAME_PARAM.matcher(disposition);
            if (matcher.find()) {
                String candidate = matcher.group(1).trim();
                if (StringUtils.hasText(candidate)) {
                    return candidate;
                }
            }
        }
        String path = url.getPath();
        if (StringUtils.hasText(path)) {
            String segment = Paths.get(path.replace('\\', '/')).getFileName().toString();
            if (StringUtils.hasText(segment) && segment.indexOf('.') > 0) {
                return segment;
            }
        }
        return "";
    }

    private static String readBoundedError(HttpURLConnection connection) {
        try (InputStream error = connection.getErrorStream()) {
            if (error == null) {
                return "";
            }
            byte[] buffer = new byte[512];
            int read = error.read(buffer);
            return read > 0 ? new String(buffer, 0, read, StandardCharsets.UTF_8).trim() : "";
        } catch (IOException e) {
            return "";
        }
    }
}
