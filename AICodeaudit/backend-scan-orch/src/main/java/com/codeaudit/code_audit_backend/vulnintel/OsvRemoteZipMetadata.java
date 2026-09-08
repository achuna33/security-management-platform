package com.codeaudit.code_audit_backend.vulnintel;

import org.springframework.util.StringUtils;

/**
 * OSV all.zip 远端元数据（来自 HEAD/GET 响应头）。
 */
public final class OsvRemoteZipMetadata {

    private final String etag;
    private final long lastModifiedMillis;
    private final long contentLength;

    public OsvRemoteZipMetadata(String etag, long lastModifiedMillis, long contentLength) {
        this.etag = etag != null ? etag.trim() : null;
        this.lastModifiedMillis = lastModifiedMillis;
        this.contentLength = contentLength;
    }

    public String getEtag() {
        return etag;
    }

    public long getLastModifiedMillis() {
        return lastModifiedMillis;
    }

    public long getContentLength() {
        return contentLength;
    }

    public boolean hasComparableFingerprint() {
        return StringUtils.hasText(etag)
                || (lastModifiedMillis > 0 && contentLength > 0);
    }

    /**
     * 与已记录的远端快照比对，判断 all.zip 是否未变化。
     */
    public boolean matchesRecorded(VulnIntelRemoteSnapshot recorded) {
        if (recorded == null || !hasComparableFingerprint()) {
            return false;
        }
        if (StringUtils.hasText(etag) && StringUtils.hasText(recorded.getEtag())) {
            return etag.equals(recorded.getEtag());
        }
        if (lastModifiedMillis > 0 && recorded.getLastModifiedMillis() != null) {
            boolean sameTime = lastModifiedMillis == recorded.getLastModifiedMillis().longValue();
            boolean sameSize = contentLength > 0
                    && recorded.getContentLength() != null
                    && contentLength == recorded.getContentLength().longValue();
            return sameTime && sameSize;
        }
        return false;
    }
}
