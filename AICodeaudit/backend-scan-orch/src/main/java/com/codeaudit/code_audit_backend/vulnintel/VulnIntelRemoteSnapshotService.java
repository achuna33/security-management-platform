package com.codeaudit.code_audit_backend.vulnintel;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;

@Service
@RequiredArgsConstructor
public class VulnIntelRemoteSnapshotService {

    private final VulnIntelRemoteSnapshotRepository snapshotRepository;
    private final VulnIntelEntryRepository entryRepository;

    public VulnIntelRemoteSnapshot find(String ecosystem) {
        return snapshotRepository.findById(ecosystem).orElse(null);
    }

    /**
     * 远端指纹未变且本地仍有该生态数据时，可跳过下载与导入。
     */
    public boolean canSkipUnchanged(String ecosystem, OsvRemoteZipMetadata remote) {
        if (remote == null || !remote.hasComparableFingerprint()) {
            return false;
        }
        if (!hasLocalEntries(ecosystem)) {
            return false;
        }
        return remote.matchesRecorded(find(ecosystem));
    }

    public boolean hasLocalEntries(String ecosystem) {
        return entryRepository.countByEcosystem(ecosystem) > 0;
    }

    @Transactional
    public void recordSuccessfulImport(String ecosystem, OsvRemoteZipMetadata remote, long entryCount) {
        if (remote == null || !remote.hasComparableFingerprint()) {
            return;
        }
        VulnIntelRemoteSnapshot snap = snapshotRepository.findById(ecosystem).orElse(new VulnIntelRemoteSnapshot());
        snap.setEcosystem(ecosystem);
        snap.setEtag(remote.getEtag());
        snap.setLastModifiedMillis(remote.getLastModifiedMillis() > 0 ? remote.getLastModifiedMillis() : null);
        snap.setContentLength(remote.getContentLength() > 0 ? remote.getContentLength() : null);
        snap.setEntryCount(entryCount);
        snap.setRecordedAt(LocalDateTime.now());
        snapshotRepository.save(snap);
    }

    @Transactional
    public void clearEcosystem(String ecosystem) {
        snapshotRepository.deleteById(ecosystem);
    }
}
