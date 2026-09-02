package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.analysis.AnalysisWarning;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Detailed result for the lightweight artifact detector stage.
 *
 * <p>The legacy API still returns only the finding count. This model makes
 * coverage gaps observable without changing existing callers.</p>
 */
public final class ArtifactDetectorScanResult {

    private final int findingCount;
    private final int totalEntryCount;
    private final int loadedEntryCount;
    private final int candidateEntryCount;
    private final int scannedEntryCount;
    private final int sourceEntryCount;
    private final int decompiledClassEntryCount;
    private final int dependencyEntryCount;
    private final Map<String, Integer> skippedByReason;
    private final Map<String, Integer> decodedByCharset;
    private final List<AnalysisWarning> warnings;

    public ArtifactDetectorScanResult(int findingCount,
                                      int totalEntryCount,
                                      int loadedEntryCount,
                                      int candidateEntryCount,
                                      int scannedEntryCount,
                                      int sourceEntryCount,
                                      int decompiledClassEntryCount,
                                      int dependencyEntryCount,
                                      Map<String, Integer> skippedByReason,
                                      Map<String, Integer> decodedByCharset,
                                      List<AnalysisWarning> warnings) {
        this.findingCount = Math.max(0, findingCount);
        this.totalEntryCount = Math.max(0, totalEntryCount);
        this.loadedEntryCount = Math.max(0, loadedEntryCount);
        this.candidateEntryCount = Math.max(0, candidateEntryCount);
        this.scannedEntryCount = Math.max(0, scannedEntryCount);
        this.sourceEntryCount = Math.max(0, sourceEntryCount);
        this.decompiledClassEntryCount = Math.max(0, decompiledClassEntryCount);
        this.dependencyEntryCount = Math.max(0, dependencyEntryCount);
        this.skippedByReason = immutableMap(skippedByReason);
        this.decodedByCharset = immutableMap(decodedByCharset);
        this.warnings = warnings == null
                ? Collections.<AnalysisWarning>emptyList()
                : Collections.unmodifiableList(new ArrayList<AnalysisWarning>(warnings));
    }

    public static ArtifactDetectorScanResult empty() {
        return new ArtifactDetectorScanResult(
                0, 0, 0, 0, 0, 0, 0, 0,
                Collections.<String, Integer>emptyMap(),
                Collections.<String, Integer>emptyMap(),
                Collections.<AnalysisWarning>emptyList());
    }

    public int getFindingCount() {
        return findingCount;
    }

    public int getTotalEntryCount() {
        return totalEntryCount;
    }

    public int getLoadedEntryCount() {
        return loadedEntryCount;
    }

    public int getCandidateEntryCount() {
        return candidateEntryCount;
    }

    public int getScannedEntryCount() {
        return scannedEntryCount;
    }

    public int getSourceEntryCount() {
        return sourceEntryCount;
    }

    public int getDecompiledClassEntryCount() {
        return decompiledClassEntryCount;
    }

    public int getDependencyEntryCount() {
        return dependencyEntryCount;
    }

    public Map<String, Integer> getSkippedByReason() {
        return skippedByReason;
    }

    public Map<String, Integer> getDecodedByCharset() {
        return decodedByCharset;
    }

    public List<AnalysisWarning> getWarnings() {
        return warnings;
    }

    public Map<String, Object> toMetricsMap() {
        Map<String, Object> metrics = new LinkedHashMap<String, Object>();
        metrics.put("totalEntryCount", totalEntryCount);
        metrics.put("loadedEntryCount", loadedEntryCount);
        metrics.put("candidateEntryCount", candidateEntryCount);
        metrics.put("scannedEntryCount", scannedEntryCount);
        metrics.put("sourceEntryCount", sourceEntryCount);
        metrics.put("decompiledClassEntryCount", decompiledClassEntryCount);
        metrics.put("dependencyEntryCount", dependencyEntryCount);
        metrics.put("findingCount", findingCount);
        metrics.put("skippedByReason", skippedByReason);
        metrics.put("decodedByCharset", decodedByCharset);
        return metrics;
    }

    private static Map<String, Integer> immutableMap(Map<String, Integer> source) {
        if (source == null || source.isEmpty()) {
            return Collections.emptyMap();
        }
        return Collections.unmodifiableMap(new LinkedHashMap<String, Integer>(source));
    }
}
