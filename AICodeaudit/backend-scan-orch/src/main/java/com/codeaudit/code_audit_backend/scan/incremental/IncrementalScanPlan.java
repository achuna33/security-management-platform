package com.codeaudit.code_audit_backend.scan.incremental;

import lombok.Builder;
import lombok.Value;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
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
    boolean componentBaselineReusable;
    String reason;

    public boolean isIncremental() {
        return mode == IncrementalScanMode.INCREMENTAL;
    }

    public boolean isFullScan() {
        return mode == IncrementalScanMode.FULL;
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
                || (mode == IncrementalScanMode.INCREMENTAL
                && !dependencyManifestChanged
                && componentBaselineReusable);
    }

    public boolean canReuseComponentBaseline() {
        return componentBaselineReusable;
    }

    public List<String> safeChangedFiles() {
        return changedFiles != null ? changedFiles : Collections.<String>emptyList();
    }

    public List<String> safeDeletedFiles() {
        return deletedFiles != null ? deletedFiles : Collections.<String>emptyList();
    }

    public List<String> safeAffectedFiles() {
        if (safeChangedFiles().isEmpty() && safeDeletedFiles().isEmpty()) {
            return Collections.<String>emptyList();
        }
        java.util.LinkedHashSet<String> affected = new java.util.LinkedHashSet<String>();
        affected.addAll(safeChangedFiles());
        affected.addAll(safeDeletedFiles());
        return new java.util.ArrayList<String>(affected);
    }

    public Set<String> safeImpactMethodIds() {
        return impactMethodIds != null ? impactMethodIds : Collections.<String>emptySet();
    }

    public Set<String> safeImpactClassNames() {
        return impactClassNames != null ? impactClassNames : Collections.<String>emptySet();
    }

    public Map<String, Object> toSummaryMap() {
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("mode", mode != null ? mode.name() : null);
        summary.put("effectiveMode", mode != null ? mode.name() : null);
        summary.put("fallbackReason", isFullScan() ? reason : null);
        summary.put("baselineTaskId", baselineTaskId);
        summary.put("changedFiles", safeChangedFiles());
        summary.put("addedFiles", addedFiles != null ? addedFiles : Collections.<String>emptyList());
        summary.put("modifiedFiles", modifiedFiles != null ? modifiedFiles : Collections.<String>emptyList());
        summary.put("deletedFiles", safeDeletedFiles());
        summary.put("impactMethodCount", safeImpactMethodIds().size());
        summary.put("impactClassCount", safeImpactClassNames().size());
        summary.put("changeRatio", changeRatio);
        summary.put("dependencyManifestChanged", dependencyManifestChanged);
        summary.put("componentBaselineReusable", componentBaselineReusable);
        summary.put("reason", reason);
        return summary;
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
                .componentBaselineReusable(false)
                .reason(reason)
                .build();
    }

    public static IncrementalScanPlan identicalReplay(Long baselineTaskId, String reason) {
        return IncrementalScanPlan.builder()
                .mode(IncrementalScanMode.IDENTICAL)
                .baselineTaskId(baselineTaskId)
                .changedFiles(Collections.<String>emptyList())
                .addedFiles(Collections.<String>emptyList())
                .modifiedFiles(Collections.<String>emptyList())
                .deletedFiles(Collections.<String>emptyList())
                .impactMethodIds(Collections.<String>emptySet())
                .impactClassNames(Collections.<String>emptySet())
                .changeRatio(0.0)
                .dependencyManifestChanged(false)
                .componentBaselineReusable(true)
                .reason(reason)
                .build();
    }
}
