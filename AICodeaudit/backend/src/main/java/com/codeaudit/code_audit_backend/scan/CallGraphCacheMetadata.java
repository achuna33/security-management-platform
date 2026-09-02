package com.codeaudit.code_audit_backend.scan;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

/** 持久化的调用图构建证据；缺失或不完整时禁止缓存命中。 */
@Data
public class CallGraphCacheMetadata {

    public static final String METADATA_VERSION = "call-graph-cache-metadata-v2";

    private String metadataVersion;
    private String semanticProfileFingerprint;
    private String semanticProfileCanonical;
    private boolean complete;
    private String strategy;
    private String algorithm;
    private int totalFiles;
    private int successFiles;
    private int emptyFiles;
    private int failedFiles;
    private int totalNodes;
    private int totalEdges;
    private List<String> failedEntries = new ArrayList<String>();
    private List<String> emptyEntries = new ArrayList<String>();
    private String completedAt;

    public static CallGraphCacheMetadata complete(CallGraphSemanticProfile profile,
                                                  CallGraphParseStats stats) {
        CallGraphCacheMetadata metadata = new CallGraphCacheMetadata();
        metadata.setMetadataVersion(METADATA_VERSION);
        metadata.setSemanticProfileFingerprint(profile.getFingerprint());
        metadata.setSemanticProfileCanonical(profile.getCanonical());
        metadata.setComplete(stats != null && stats.isComplete());
        if (stats != null) {
            metadata.setStrategy(stats.getStrategy());
            metadata.setAlgorithm(stats.getAlgorithm());
            metadata.setTotalFiles(stats.getTotalFiles());
            metadata.setSuccessFiles(stats.getSuccessFiles());
            metadata.setEmptyFiles(stats.getEmptyFiles());
            metadata.setFailedFiles(stats.getFailedFiles());
            metadata.setTotalNodes(stats.getTotalNodes());
            metadata.setTotalEdges(stats.getTotalEdges());
            metadata.setFailedEntries(new ArrayList<String>(stats.getFailedEntries()));
            metadata.setEmptyEntries(new ArrayList<String>(stats.getEmptyEntries()));
        }
        metadata.setCompletedAt(java.time.LocalDateTime.now().toString());
        return metadata;
    }

    public boolean reusableWith(CallGraphSemanticProfile profile) {
        return profile != null
                && METADATA_VERSION.equals(metadataVersion)
                && complete
                && totalFiles > 0
                && failedFiles == 0
                && profile.getFingerprint().equals(semanticProfileFingerprint)
                && profile.getCanonical().equals(semanticProfileCanonical);
    }
}
