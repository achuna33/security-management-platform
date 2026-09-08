package com.codeaudit.code_audit_backend.scan.incremental;

import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 增量调用图：混编制品下变更文件去重与解析子集构建（源码类优先于字节码）。
 */
public final class IncrementalArtifactSubsetBuilder {

    private IncrementalArtifactSubsetBuilder() {
    }

    /**
     * 同一类同时变更 .java 与 .class 时，仅保留源码路径（用于变更规模统计与规划）。
     */
    public static List<String> collapseBytecodeWhenSourceChanged(List<String> changedFiles) {
        if (changedFiles == null || changedFiles.isEmpty()) {
            return changedFiles != null ? changedFiles : new ArrayList<String>();
        }
        Set<String> sourceClassNames = new HashSet<String>();
        for (String path : changedFiles) {
            if (path != null && path.endsWith(".java")) {
                String className = ArtifactPathNormalizer.toClassName(path);
                if (StringUtils.hasText(className)) {
                    sourceClassNames.add(className);
                }
            }
        }
        if (sourceClassNames.isEmpty()) {
            return new ArrayList<String>(changedFiles);
        }
        List<String> collapsed = new ArrayList<String>();
        for (String path : changedFiles) {
            if (path == null) {
                continue;
            }
            if (path.endsWith(".class")) {
                String className = ArtifactPathNormalizer.toClassName(path);
                boolean coveredByChangedSource = false;
                for (String sourceClassName : sourceClassNames) {
                    if (sourceClassName.equals(className)
                            || (className != null && className.startsWith(sourceClassName + "$"))) {
                        coveredByChangedSource = true;
                        break;
                    }
                }
                if (coveredByChangedSource) {
                    continue;
                }
            }
            collapsed.add(path);
        }
        return collapsed;
    }

    /**
     * 从完整制品中取出待重解析条目：匹配变更路径，且同类存在 .java 时优先源码、忽略 .class。
     */
    public static Map<String, byte[]> buildParseSubset(Map<String, byte[]> fullArtifact,
                                                       List<String> changedFiles) {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        if (fullArtifact == null || fullArtifact.isEmpty()
                || changedFiles == null || changedFiles.isEmpty()) {
            return result;
        }

        Set<String> impactedClassNames = new HashSet<String>();
        for (String changed : changedFiles) {
            if (!StringUtils.hasText(changed)) {
                continue;
            }
            for (Map.Entry<String, byte[]> entry : fullArtifact.entrySet()) {
                if (ArtifactPathNormalizer.pathsMatch(entry.getKey(), changed)) {
                    String className = ArtifactPathNormalizer.toClassName(entry.getKey());
                    if (StringUtils.hasText(className)) {
                        impactedClassNames.add(className);
                    }
                }
            }
            String fromChanged = ArtifactPathNormalizer.toClassName(changed);
            if (StringUtils.hasText(fromChanged)) {
                impactedClassNames.add(fromChanged);
            }
        }

        for (String className : impactedClassNames) {
            String javaEntry = findJavaEntry(fullArtifact, className);
            if (javaEntry != null) {
                result.put(javaEntry, fullArtifact.get(javaEntry));
                continue;
            }
            for (Map.Entry<String, byte[]> entry : fullArtifact.entrySet()) {
                if (!entry.getKey().endsWith(".class")) {
                    continue;
                }
                if (className.equals(ArtifactPathNormalizer.toClassName(entry.getKey()))) {
                    boolean matched = false;
                    for (String changed : changedFiles) {
                        if (ArtifactPathNormalizer.pathsMatch(entry.getKey(), changed)) {
                            matched = true;
                            break;
                        }
                    }
                    if (matched) {
                        result.put(entry.getKey(), entry.getValue());
                    }
                }
            }
        }
        return result;
    }

    private static String findJavaEntry(Map<String, byte[]> fullArtifact, String className) {
        for (Map.Entry<String, byte[]> entry : fullArtifact.entrySet()) {
            if (!entry.getKey().endsWith(".java")) {
                continue;
            }
            if (className.equals(ArtifactPathNormalizer.toClassName(entry.getKey()))) {
                return entry.getKey();
            }
        }
        return null;
    }
}
