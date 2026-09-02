package com.codeaudit.code_audit_backend.vulnintel;

import java.io.File;

/**
 * OSV all.zip 拉取结果。
 */
public final class OsvZipFetchResult {

    public enum Outcome {
        /** 已下载新包 */
        DOWNLOADED,
        /** 条件 GET 返回 304 */
        NOT_MODIFIED,
        /** HEAD 比对未变化，未发起下载 */
        SKIPPED_UNCHANGED
    }

    private final Outcome outcome;
    private final File tempZip;
    private final OsvRemoteZipMetadata remoteMetadata;

    private OsvZipFetchResult(Outcome outcome, File tempZip, OsvRemoteZipMetadata remoteMetadata) {
        this.outcome = outcome;
        this.tempZip = tempZip;
        this.remoteMetadata = remoteMetadata;
    }

    public static OsvZipFetchResult skippedUnchanged(OsvRemoteZipMetadata remoteMetadata) {
        return new OsvZipFetchResult(Outcome.SKIPPED_UNCHANGED, null, remoteMetadata);
    }

    public static OsvZipFetchResult notModified(OsvRemoteZipMetadata remoteMetadata) {
        return new OsvZipFetchResult(Outcome.NOT_MODIFIED, null, remoteMetadata);
    }

    public static OsvZipFetchResult downloaded(File tempZip, OsvRemoteZipMetadata remoteMetadata) {
        return new OsvZipFetchResult(Outcome.DOWNLOADED, tempZip, remoteMetadata);
    }

    public Outcome getOutcome() {
        return outcome;
    }

    public File getTempZip() {
        return tempZip;
    }

    public OsvRemoteZipMetadata getRemoteMetadata() {
        return remoteMetadata;
    }

    public boolean isSkipped() {
        return outcome == Outcome.NOT_MODIFIED || outcome == Outcome.SKIPPED_UNCHANGED;
    }
}
