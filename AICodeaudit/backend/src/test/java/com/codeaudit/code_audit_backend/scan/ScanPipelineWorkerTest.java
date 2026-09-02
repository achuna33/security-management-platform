package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanPipelineWorkerTest {

    @Test
    void reusableCallGraphBaselineDependsOnCallGraphCompletenessOnly() {
        CallGraphParseStats complete = new CallGraphParseStats(
                "java源码", "AST", 12, 12, 0, 0, 120, 48,
                Collections.<String>emptyList(), Collections.<String>emptyList());
        CallGraphParseStats incomplete = new CallGraphParseStats(
                "java源码", "AST", 12, 11, 0, 1, 120, 48,
                Collections.singletonList("Broken.java"), Collections.<String>emptyList());

        assertTrue(ScanPipelineWorker.isReusableCallGraphBaseline(complete));
        assertFalse(ScanPipelineWorker.isReusableCallGraphBaseline(incomplete));
        assertFalse(ScanPipelineWorker.isReusableCallGraphBaseline(null));
    }

    @Test
    void fullScanOnlyForcesCallGraphRebuildWhenOverwriteIsRequested() {
        assertFalse(ScanPipelineWorker.shouldForceCallGraphRebuild(false));
        assertTrue(ScanPipelineWorker.shouldForceCallGraphRebuild(true));
    }
}
