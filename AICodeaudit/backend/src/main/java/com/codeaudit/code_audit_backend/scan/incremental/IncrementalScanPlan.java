package com.codeaudit.code_audit_backend.scan.incremental;

import lombok.Builder;
import lombok.Value;

import java.util.Collections;
import java.util.List;
import java.util.Set;

@Value
@Builder
public class IncrementalScanPlan {

    IncrementalScanMode mode;
    Long baselineTaskId;
    List<String> changedFiles;
    List<String> addedFiles;
    List<String> modifiedFiles;
    List<String> deletedFiles;
    Set<String> impactMethodIds;
    Set<String> impactClassNames;
    double changeRatio;
    boolean dependencyManifestChanged;
    String reason;

    public boolean isIncremental() {
        return mode == IncrementalScanMode.INCREMENTAL;
    }

    public boolean isIdenticalReplay() {
        return mode == IncrementalScanMode.IDENTICAL;
    }

    public boolean shouldSkipSastScan() {
        return mode == IncrementalScanMode.IDENTICAL;
    }

    public boolean shouldSkipCallGraphParse() {
        return mode == IncrementalScanMode.IDENTICAL;
    }

    public boolean shouldSkipComponentScan() {
        return mode == IncrementalScanMode.IDENTICAL
                || (mode == IncrementalScanMode.INCREMENTAL && !dependencyManifestChanged);
    }

    public List<String> safeChangedFiles() {
        return changedFiles != null ? changedFiles : Collections.<String>emptyList();
    }

    public Set<String> safeImpactMethodIds() {
        return impactMethodIds != null ? impactMethodIds : Collections.<String>emptySet();
    }

    public Set<String> safeImpactClassNames() {
        return impactClassNames != null ? impactClassNames : Collections.<String>emptySet();
    }

    public static IncrementalScanPlan fullScan(String reason) {
        return IncrementalScanPlan.builder()
                .mode(IncrementalScanMode.FULL)
                .changedFiles(Collections.<String>emptyList())
                .addedFiles(Collections.<String>emptyList())
                .modifiedFiles(Collections.<String>emptyList())
                .deletedFiles(Collections.<String>emptyList())
                .impactMethodIds(Collections.<String>emptySet())
                .impactClassNames(Collections.<String>emptySet())
                .changeRatio(1.0)
                .dependencyManifestChanged(true)
                .reason(reason)
                .build();
    }
}
