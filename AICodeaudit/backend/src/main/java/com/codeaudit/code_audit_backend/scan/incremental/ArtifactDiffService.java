package com.codeaudit.code_audit_backend.scan.incremental;

import lombok.Value;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

@Service
public class ArtifactDiffService {

    public ArtifactDiff diff(Map<String, String> baseline, Map<String, String> target) {
        if (baseline == null) {
            baseline = Collections.emptyMap();
        }
        if (target == null) {
            target = Collections.emptyMap();
        }
        Set<String> allKeys = new TreeSet<String>();
        allKeys.addAll(baseline.keySet());
        allKeys.addAll(target.keySet());

        List<String> added = new ArrayList<String>();
        List<String> modified = new ArrayList<String>();
        List<String> deleted = new ArrayList<String>();
        int unchanged = 0;

        for (String key : allKeys) {
            boolean inBase = baseline.containsKey(key);
            boolean inTarget = target.containsKey(key);
            if (!inBase && inTarget) {
                added.add(key);
            } else if (inBase && !inTarget) {
                deleted.add(key);
            } else if (inBase) {
                if (baseline.get(key).equals(target.get(key))) {
                    unchanged++;
                } else {
                    modified.add(key);
                }
            }
        }

        List<String> changed = new ArrayList<String>(added.size() + modified.size());
        changed.addAll(added);
        changed.addAll(modified);

        int unionSize = Math.max(1, allKeys.size());
        double ratio = (double) (added.size() + modified.size() + deleted.size()) / (double) unionSize;

        return new ArtifactDiff(added, modified, deleted, changed, unchanged, ratio);
    }

    @Value
    public static class ArtifactDiff {
        List<String> added;
        List<String> modified;
        List<String> deleted;
        List<String> changed;
        int unchanged;
        double changeRatio;

        public boolean isIdentical() {
            return added.isEmpty() && modified.isEmpty() && deleted.isEmpty();
        }

        public boolean dependencyManifestChanged() {
            for (String path : changed) {
                if (ArtifactPathNormalizer.isDependencyManifest(path)) {
                    return true;
                }
            }
            for (String path : deleted) {
                if (ArtifactPathNormalizer.isDependencyManifest(path)) {
                    return true;
                }
            }
            return false;
        }

        public boolean callGraphSemanticConfigChanged() {
            return contains(changed, true) || contains(deleted, true);
        }

        public boolean codeAddedOrDeleted() {
            return contains(added, false) || contains(deleted, false);
        }

        private boolean contains(List<String> paths, boolean semanticConfig) {
            for (String path : paths != null ? paths : Collections.<String>emptyList()) {
                if (semanticConfig
                        ? ArtifactPathNormalizer.isCallGraphSemanticConfig(path)
                        : ArtifactPathNormalizer.isCodeEntry(path)) {
                    return true;
                }
            }
            return false;
        }
    }
}
