package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanScopeSnapshotTest {

    @Test
    void ruleOrAnalysisModelChangesInvalidateResultReuse() {
        ScanScopeSnapshot baseline = ScanScopeSnapshot.from("INTERNAL", options("rules-1", "model-1"), 2);
        ScanScopeSnapshot ruleChanged = ScanScopeSnapshot.from("INTERNAL", options("rules-2", "model-1"), 2);
        ScanScopeSnapshot modelChanged = ScanScopeSnapshot.from("INTERNAL", options("rules-1", "model-2"), 2);

        assertTrue(baseline.isComplete());
        assertNotEquals(baseline.getFingerprint(), ruleChanged.getFingerprint());
        assertNotEquals(baseline.getFingerprint(), modelChanged.getFingerprint());
        assertFalse(baseline.compatibleWith(ruleChanged));
        assertFalse(baseline.compatibleWith(modelChanged));
    }

    @Test
    void callGraphSemanticVersionChangesInvalidateIdenticalReplay() {
        ScanOptions firstOptions = options("rules-1", "model-1");
        ScanOptions changedOptions = options("rules-1", "model-1");
        changedOptions.setCallGraphSemanticVersion("graph-v2");
        ScanScopeSnapshot first = ScanScopeSnapshot.from("INTERNAL", firstOptions, 2);
        ScanScopeSnapshot changed = ScanScopeSnapshot.from("INTERNAL", changedOptions, 2);

        assertNotEquals(first.getFingerprint(), changed.getFingerprint());
        assertFalse(first.compatibleWith(changed));
    }

    @Test
    void legacySnapshotWithoutRuleAndModelVersionIsIncomplete() {
        ScanOptions legacy = new ScanOptions();
        legacy.setScanComponentVulnerabilities(false);
        legacy.setUnzipFileBlacklist("");

        ScanScopeSnapshot snapshot = ScanScopeSnapshot.from("INTERNAL", legacy, 2);

        assertFalse(snapshot.isComplete());
        assertFalse(snapshot.compatibleWith(snapshot));
    }

    private static ScanOptions options(String ruleVersion, String modelVersion) {
        ScanOptions options = new ScanOptions();
        options.setScanComponentVulnerabilities(false);
        options.setAnalyzeDependencyCode(false);
        options.setUnzipFileBlacklist("");
        options.setRuleSetVersion(ruleVersion);
        options.setAnalysisModelVersion(modelVersion);
        options.setCallGraphSemanticVersion("graph-v1");
        return options;
    }

    @Test
    void analyzeDependencyCodeToggleChangesFingerprintAndDepth() {
        ScanOptions off = options("rules-1", "model-1");
        off.setScanComponentVulnerabilities(true);
        off.setAnalyzeDependencyCode(false);
        ScanOptions on = options("rules-1", "model-1");
        on.setScanComponentVulnerabilities(true);
        on.setAnalyzeDependencyCode(true);

        ScanScopeSnapshot offSnapshot = ScanScopeSnapshot.from("INTERNAL", off, 3);
        ScanScopeSnapshot onSnapshot = ScanScopeSnapshot.from("INTERNAL", on, 3);

        assertTrue(offSnapshot.isComplete());
        assertTrue(onSnapshot.isComplete());
        assertEquals(1, offSnapshot.getUnpackMaxDepth());
        assertEquals(3, onSnapshot.getUnpackMaxDepth());
        assertNotEquals(offSnapshot.getFingerprint(), onSnapshot.getFingerprint());
        assertFalse(offSnapshot.compatibleWith(onSnapshot));
    }
}
