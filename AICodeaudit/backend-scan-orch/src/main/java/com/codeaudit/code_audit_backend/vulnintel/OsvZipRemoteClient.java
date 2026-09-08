package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

/**
 * 通过 HEAD/条件 GET 拉取 OSV all.zip，避免远端未变化时重复全量下载。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class OsvZipRemoteClient {

    private final VulnIntelHttpConnectionHelper connectionHelper;

    @Value("${vuln.intel.osv.bucket-base:https://osv-vulnerabilities.storage.googleapis.com}")
    private String osvBucketBase;

    @Value("${vuln.intel.sync.connect-timeout-ms:30000}")
    private int connectTimeoutMs;

    @Value("${vuln.intel.sync.download-timeout-ms:3600000}")
    private int downloadTimeoutMs;

    @Value("${vuln.intel.sync.download-retries:2}")
    private int downloadRetries;

    @Value("${vuln.intel.sync.skip-unchanged:true}")
    private boolean skipUnchangedEnabled;

    public String buildZipUrl(String ecosystem) {
        return osvBucketBase.replaceAll("/+$", "") + "/" + ecosystem + "/all.zip";
    }

    public boolean isSkipUnchangedEnabled() {
        return skipUnchangedEnabled;
    }

    /**
     * 探测远端 all.zip 元数据；HEAD 失败时返回 null（调用方应回退全量下载）。
     */
    public OsvRemoteZipMetadata probeRemote(String zipUrl) {
        HttpURLConnection connection = null;
        try {
            connection = openConnection(zipUrl, "HEAD");
            int code = connection.getResponseCode();
            if (code < 200 || code >= 300) {
                log.warn("OSV HEAD failed url={} HTTP {}", zipUrl, code);
                return null;
            }
            return readMetadata(connection);
        } catch (Exception ex) {
            log.warn("OSV HEAD error url={}: {}", zipUrl, ex.getMessage());
            return null;
        } finally {
            disconnect(connection);
        }
    }

    public OsvZipFetchResult fetchZip(String ecosystem, boolean forceFullDownload, VulnIntelRemoteSnapshotService snapshotService) {
        String zipUrl = buildZipUrl(ecosystem);
        VulnIntelRemoteSnapshot recorded = snapshotService.find(ecosystem);
        OsvRemoteZipMetadata remote = probeRemote(zipUrl);

        if (!forceFullDownload && skipUnchangedEnabled && remote != null
                && snapshotService.canSkipUnchanged(ecosystem, remote)) {
            log.info("OSV zip unchanged, skip download ecosystem={} etag={}", ecosystem, remote.getEtag());
            return OsvZipFetchResult.skippedUnchanged(remote);
        }

        int attempts = Math.max(1, downloadRetries);
        Exception last = null;
        for (int attempt = 1; attempt <= attempts; attempt++) {
            File tempZip = null;
            try {
                tempZip = Files.createTempFile("osv-" + ecosystem + "-", ".zip").toFile();
                OsvRemoteZipMetadata downloadedMeta = downloadToTempFile(zipUrl, ecosystem, tempZip, recorded, forceFullDownload);
                if (downloadedMeta == null) {
                    deleteQuietly(tempZip);
                    if (!snapshotService.hasLocalEntries(ecosystem)) {
                        log.warn("OSV 304 but local DB empty ecosystem={}, forcing full download", ecosystem);
                        return forceDownload(zipUrl, ecosystem);
                    }
                    OsvRemoteZipMetadata meta = remote != null ? remote : new OsvRemoteZipMetadata(null, 0, 0);
                    return OsvZipFetchResult.notModified(meta);
                }
                return OsvZipFetchResult.downloaded(tempZip, downloadedMeta);
            } catch (NotModifiedException ex) {
                deleteQuietly(tempZip);
                if (!snapshotService.hasLocalEntries(ecosystem)) {
                    log.warn("OSV 304 but local DB empty ecosystem={}, forcing full download", ecosystem);
                    return forceDownload(zipUrl, ecosystem);
                }
                OsvRemoteZipMetadata meta = remote != null ? remote : new OsvRemoteZipMetadata(null, 0, 0);
                return OsvZipFetchResult.notModified(meta);
            } catch (Exception ex) {
                last = ex;
                deleteQuietly(tempZip);
                log.warn("OSV download attempt {}/{} failed ecosystem={}: {}",
                        attempt, attempts, ecosystem, ex.getMessage());
                if (attempt < attempts) {
                    try {
                        Thread.sleep(Math.min(5000L * attempt, 15000L));
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException("下载 OSV 数据包被中断", ie);
                    }
                }
            }
        }
        throw last != null ? new IllegalStateException(last.getMessage(), last) : new IllegalStateException("下载 OSV 数据包失败");
    }

    private OsvZipFetchResult forceDownload(String zipUrl, String ecosystem) {
        File tempZip = null;
        try {
            tempZip = Files.createTempFile("osv-" + ecosystem + "-", ".zip").toFile();
            OsvRemoteZipMetadata meta = downloadToTempFile(zipUrl, ecosystem, tempZip, null, true);
            return OsvZipFetchResult.downloaded(tempZip, meta);
        } catch (Exception ex) {
            deleteQuietly(tempZip);
            throw new IllegalStateException("强制全量下载失败: " + ex.getMessage(), ex);
        }
    }

    private OsvRemoteZipMetadata downloadToTempFile(
            String zipUrl,
            String ecosystem,
            File tempZip,
            VulnIntelRemoteSnapshot recorded,
            boolean forceFullDownload) throws Exception {
        HttpURLConnection connection = null;
        long totalBytes = 0;
        try {
            connection = openConnection(zipUrl, "GET");
            if (!forceFullDownload && skipUnchangedEnabled && recorded != null) {
                applyConditionalHeaders(connection, recorded);
            }
            int code = connection.getResponseCode();
            if (code == HttpURLConnection.HTTP_NOT_MODIFIED) {
                throw new NotModifiedException();
            }
            if (code < 200 || code >= 300) {
                throw new IllegalStateException("下载 OSV 数据包失败 HTTP " + code + ": " + zipUrl);
            }
            try (InputStream raw = connection.getInputStream();
                 BufferedInputStream bis = new BufferedInputStream(raw);
                 FileOutputStream fos = new FileOutputStream(tempZip)) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = bis.read(buf)) > 0) {
                    fos.write(buf, 0, n);
                    totalBytes += n;
                }
            }
            if (totalBytes <= 0) {
                throw new IllegalStateException("下载的 OSV 数据包为空: " + zipUrl);
            }
            OsvRemoteZipMetadata meta = readMetadata(connection);
            if (meta == null || !meta.hasComparableFingerprint()) {
                meta = new OsvRemoteZipMetadata(null, 0, totalBytes);
            }
            log.info("Downloaded OSV zip ecosystem={} bytes={} etag={}", ecosystem, totalBytes, meta.getEtag());
            return meta;
        } finally {
            disconnect(connection);
        }
    }

    private void applyConditionalHeaders(HttpURLConnection connection, VulnIntelRemoteSnapshot recorded) {
        if (StringUtils.hasText(recorded.getEtag())) {
            connection.setRequestProperty("If-None-Match", recorded.getEtag());
        }
        if (recorded.getLastModifiedMillis() != null && recorded.getLastModifiedMillis() > 0) {
            connection.setRequestProperty("If-Modified-Since", formatHttpDate(recorded.getLastModifiedMillis()));
        }
    }

    private OsvRemoteZipMetadata readMetadata(HttpURLConnection connection) {
        String etag = connection.getHeaderField("ETag");
        long lastModified = connection.getHeaderFieldDate("Last-Modified", 0L);
        long contentLength = connection.getContentLengthLong();
        if (contentLength < 0) {
            String lenHeader = connection.getHeaderField("Content-Length");
            if (StringUtils.hasText(lenHeader)) {
                try {
                    contentLength = Long.parseLong(lenHeader.trim());
                } catch (NumberFormatException ignore) {
                    contentLength = 0L;
                }
            }
        }
        return new OsvRemoteZipMetadata(etag, lastModified, contentLength);
    }

    private HttpURLConnection openConnection(String zipUrl, String method) throws Exception {
        return connectionHelper.open(zipUrl, method, connectTimeoutMs, downloadTimeoutMs);
    }

    private void disconnect(HttpURLConnection connection) {
        if (connection != null) {
            connection.disconnect();
        }
    }

    private void deleteQuietly(File file) {
        if (file != null && file.exists() && !file.delete()) {
            log.warn("Failed to delete temp file: {}", file.getAbsolutePath());
        }
    }

    static String formatHttpDate(long millis) {
        SimpleDateFormat sdf = new SimpleDateFormat("EEE, dd MMM yyyy HH:mm:ss zzz", Locale.US);
        sdf.setTimeZone(TimeZone.getTimeZone("GMT"));
        return sdf.format(new Date(millis));
    }

    private static final class NotModifiedException extends Exception {
        private static final long serialVersionUID = 1L;
    }
}
