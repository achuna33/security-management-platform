package com.codeaudit.code_audit_backend.scan;

import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * 将制品按 .java / .class 分流；混编时源码类作为主图，保留同类 .class 用于补充字节码边。
 */
public final class CallGraphArtifactSplit {

    public enum Mode {
        SOURCE_ONLY,
        BYTECODE_ONLY,
        MIXED
    }

    private final Mode mode;
    private final Map<String, byte[]> javaFiles;
    private final Map<String, byte[]> classFiles;
    private final int overlappingClassFiles;

    public CallGraphArtifactSplit(Mode mode,
                                    Map<String, byte[]> javaFiles,
                                    Map<String, byte[]> classFiles,
                                    int overlappingClassFiles) {
        this.mode = mode;
        this.javaFiles = javaFiles != null ? javaFiles : Collections.<String, byte[]>emptyMap();
        this.classFiles = classFiles != null ? classFiles : Collections.<String, byte[]>emptyMap();
        this.overlappingClassFiles = Math.max(0, overlappingClassFiles);
    }

    public Mode getMode() {
        return mode;
    }

    public Map<String, byte[]> getJavaFiles() {
        return javaFiles;
    }

    public Map<String, byte[]> getClassFiles() {
        return classFiles;
    }

    public int getSkippedDuplicateClassFiles() {
        return overlappingClassFiles;
    }

    public int getOverlappingClassFiles() {
        return overlappingClassFiles;
    }

    /**
     * @param raw 解压后的 entry → bytes（可含 .java 与 .class）
     */
    public static CallGraphArtifactSplit split(Map<String, byte[]> raw, String projectLanguage) {
        if (raw == null || raw.isEmpty()) {
            return new CallGraphArtifactSplit(Mode.BYTECODE_ONLY,
                    Collections.<String, byte[]>emptyMap(),
                    Collections.<String, byte[]>emptyMap(),
                    0);
        }

        Map<String, byte[]> normalizedJava = normalizeJavaSourceKeys(raw);
        Set<String> sourceClassNames = new HashSet<String>();
        for (String entry : normalizedJava.keySet()) {
            String className = CallGraphClassNameResolver.entryToClassName(entry);
            if (StringUtils.hasText(className)) {
                sourceClassNames.add(className);
            }
        }

        Map<String, byte[]> classFiles = new HashMap<String, byte[]>();
        int overlappingClasses = 0;
        for (Map.Entry<String, byte[]> entry : raw.entrySet()) {
            String key = entry.getKey();
            if (!key.endsWith(".class")) {
                continue;
            }
            String className = CallGraphClassNameResolver.entryToClassName(key);
            if (sourceClassNames.contains(className)) {
                overlappingClasses++;
            }
            classFiles.put(key, entry.getValue());
        }

        Mode mode;
        if (normalizedJava.isEmpty() && classFiles.isEmpty()) {
            mode = Mode.BYTECODE_ONLY;
        } else if (normalizedJava.isEmpty()) {
            mode = Mode.BYTECODE_ONLY;
        } else if (classFiles.isEmpty()) {
            mode = Mode.SOURCE_ONLY;
        } else {
            mode = Mode.MIXED;
        }

        return new CallGraphArtifactSplit(mode, normalizedJava, classFiles, overlappingClasses);
    }

    static Map<String, byte[]> normalizeJavaSourceKeys(Map<String, byte[]> raw) {
        Map<String, byte[]> result = new HashMap<String, byte[]>();
        Map<String, String> rawKeyByNormalized = new HashMap<String, String>();
        for (Map.Entry<String, byte[]> e : raw.entrySet()) {
            String rawKey = e.getKey();
            if (!rawKey.endsWith(".java")) {
                continue;
            }
            String normalizedKey = CallGraphClassNameResolver.javaMapKey(rawKey);
            if (normalizedKey.isEmpty()) {
                continue;
            }
            String previousRaw = rawKeyByNormalized.get(normalizedKey);
            if (previousRaw != null) {
                if (!CallGraphClassNameResolver.shouldPreferJavaEntry(previousRaw, rawKey)) {
                    continue;
                }
                org.slf4j.LoggerFactory.getLogger(CallGraphArtifactSplit.class)
                        .warn("[CallGraph] normalize 路径冲突，保留优先 entry: key={} kept={} dropped={}",
                                normalizedKey, rawKey, previousRaw);
            }
            result.put(normalizedKey, e.getValue());
            rawKeyByNormalized.put(normalizedKey, rawKey);
        }
        return result;
    }

    static String entryToClassName(String entryName) {
        return CallGraphClassNameResolver.entryToClassName(entryName);
    }
}
