package com.codeaudit.code_audit_backend.vulnintel;

import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class OsvRemoteZipMetadataTest {

    @Test
    void matchesRecorded_byEtag() {
        VulnIntelRemoteSnapshot recorded = snapshot("Maven", "\"abc123\"", null, null);
        OsvRemoteZipMetadata remote = new OsvRemoteZipMetadata("\"abc123\"", 0, 0);
        assertTrue(remote.matchesRecorded(recorded));
        assertFalse(new OsvRemoteZipMetadata("\"other\"", 0, 0).matchesRecorded(recorded));
    }

    @Test
    void matchesRecorded_byLastModifiedAndSize() {
        VulnIntelRemoteSnapshot recorded = snapshot("npm", null, 1_700_000_000_000L, 99_999L);
        OsvRemoteZipMetadata remote = new OsvRemoteZipMetadata(null, 1_700_000_000_000L, 99_999L);
        assertTrue(remote.matchesRecorded(recorded));
        assertFalse(new OsvRemoteZipMetadata(null, 1_700_000_000_001L, 99_999L).matchesRecorded(recorded));
    }

    private static VulnIntelRemoteSnapshot snapshot(
            String eco, String etag, Long lastModified, Long contentLength) {
        VulnIntelRemoteSnapshot snap = new VulnIntelRemoteSnapshot();
        snap.setEcosystem(eco);
        snap.setEtag(etag);
        snap.setLastModifiedMillis(lastModified);
        snap.setContentLength(contentLength);
        snap.setRecordedAt(LocalDateTime.now());
        return snap;
    }
}
