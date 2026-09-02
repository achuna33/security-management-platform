package com.codeaudit.javaanalysisworker.analysis;

import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class ArtifactExtractionResult {

    private final List<TextArtifact> textArtifacts = new ArrayList<TextArtifact>();
    private final Set<String> classpathEntries = new LinkedHashSet<String>();
    private final Set<String> declaredClassNames = new LinkedHashSet<String>();
    private final Set<String> referencedClassNames = new LinkedHashSet<String>();
    private final Set<String> jvmMethodSignatures = new LinkedHashSet<String>();
    private final List<JvmInvocationSite> jvmInvocationSites = new ArrayList<JvmInvocationSite>();
    private final Map<String, Set<String>> classParents = new LinkedHashMap<String, Set<String>>();
    private final List<Map<String, Object>> warnings = new ArrayList<Map<String, Object>>();
    private final List<String> fingerprintInputs = new ArrayList<String>();
    private int archiveCount;
    private int nestedArchiveCount;
    private int classFileCount;
    private int scannedEntryCount;
    private boolean scanTruncated;
    private boolean methodLimitWarningAdded;
    private boolean invocationLimitWarningAdded;

    public List<TextArtifact> getTextArtifacts() {
        return Collections.unmodifiableList(textArtifacts);
    }

    public List<String> getClasspathEntries() {
        return sorted(classpathEntries);
    }

    public List<String> getDeclaredClassNames() {
        return sorted(declaredClassNames);
    }

    public List<String> getJvmMethodSignatures() {
        return sorted(jvmMethodSignatures);
    }

    public List<JvmInvocationSite> getJvmInvocationSites() {
        return Collections.unmodifiableList(jvmInvocationSites);
    }

    public Map<String, Set<String>> getClassParents() {
        Map<String, Set<String>> result = new LinkedHashMap<String, Set<String>>();
        for (Map.Entry<String, Set<String>> entry : classParents.entrySet()) {
            result.put(entry.getKey(), Collections.unmodifiableSet(new LinkedHashSet<String>(entry.getValue())));
        }
        return Collections.unmodifiableMap(result);
    }

    public List<String> getUnresolvedClassNames() {
        Set<String> unresolved = new LinkedHashSet<String>();
        for (String referenced : referencedClassNames) {
            if (!declaredClassNames.contains(referenced) && !isRuntimeType(referenced)) {
                unresolved.add(referenced);
            }
        }
        return sorted(unresolved);
    }

    public List<Map<String, Object>> getWarnings() {
        return Collections.unmodifiableList(warnings);
    }

    public int getArchiveCount() {
        return archiveCount;
    }

    public int getNestedArchiveCount() {
        return nestedArchiveCount;
    }

    public int getClassFileCount() {
        return classFileCount;
    }

    public int getScannedEntryCount() {
        return scannedEntryCount;
    }

    public boolean isScanTruncated() {
        return scanTruncated;
    }

    public String getClasspathFingerprint() {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            List<String> inputs = new ArrayList<String>(fingerprintInputs);
            inputs.add("java.version=" + System.getProperty("java.version", "unknown"));
            Collections.sort(inputs);
            for (String input : inputs) {
                digest.update(input.getBytes(StandardCharsets.UTF_8));
                digest.update((byte) '\n');
            }
            return toHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    void addTextArtifact(TextArtifact artifact) {
        if (artifact != null) {
            textArtifacts.add(artifact);
        }
    }

    void addClasspathEntry(String entry) {
        if (StringUtils.hasText(entry)) {
            classpathEntries.add(entry);
        }
    }

    void addClass(String className, byte[] bytecode, String logicalPath) {
        classFileCount++;
        if (StringUtils.hasText(className)) {
            declaredClassNames.add(className);
        }
        if (bytecode != null) {
            fingerprintInputs.add(defaultText(logicalPath, className) + ":" + sha256(bytecode));
        }
    }

    void addReferencedClass(String className) {
        if (StringUtils.hasText(className)) {
            referencedClassNames.add(className);
        }
    }

    void addClassParent(String className, String parentName) {
        if (!StringUtils.hasText(className) || !StringUtils.hasText(parentName)) {
            return;
        }
        Set<String> parents = classParents.get(className);
        if (parents == null) {
            parents = new LinkedHashSet<String>();
            classParents.put(className, parents);
        }
        parents.add(parentName);
        addReferencedClass(parentName);
    }

    boolean addJvmMethodSignature(String signature, int maxJvmMethods) {
        if (!StringUtils.hasText(signature) || jvmMethodSignatures.contains(signature)) {
            return true;
        }
        if (jvmMethodSignatures.size() >= Math.max(1, maxJvmMethods)) {
            scanTruncated = true;
            if (!methodLimitWarningAdded) {
                addWarning(
                        "JVM_METHOD_LIMIT_REACHED",
                        "JVM 方法签名数量达到上限 " + Math.max(1, maxJvmMethods) + "，方法索引已截断",
                        "RESOLVE_CLASSPATH",
                        null);
                methodLimitWarningAdded = true;
            }
            return false;
        }
        jvmMethodSignatures.add(signature);
        return true;
    }

    void addJvmInvocationSite(JvmInvocationSite invocationSite, int maxJvmMethods) {
        if (invocationSite == null) {
            return;
        }
        if (jvmInvocationSites.size() >= Math.max(1, maxJvmMethods)) {
            scanTruncated = true;
            if (!invocationLimitWarningAdded) {
                addWarning(
                        "JVM_INVOCATION_LIMIT_REACHED",
                        "JVM 调用点数量达到上限 " + Math.max(1, maxJvmMethods) + "，调用绑定索引已截断",
                        "RESOLVE_CLASSPATH",
                        null);
                invocationLimitWarningAdded = true;
            }
            return;
        }
        jvmInvocationSites.add(invocationSite);
    }

    void incrementArchiveCount() {
        archiveCount++;
    }

    void incrementNestedArchiveCount() {
        nestedArchiveCount++;
    }

    void incrementScannedEntryCount() {
        scannedEntryCount++;
    }

    void markScanTruncated() {
        scanTruncated = true;
    }

    void addWarning(String code, String message, String stage, String path) {
        Map<String, Object> warning = new LinkedHashMap<String, Object>();
        warning.put("code", code);
        warning.put("message", message);
        warning.put("stage", stage);
        if (StringUtils.hasText(path)) {
            warning.put("path", path);
        }
        warnings.add(warning);
    }

    private List<String> sorted(Set<String> values) {
        List<String> result = new ArrayList<String>(values);
        Collections.sort(result);
        return Collections.unmodifiableList(result);
    }

    private boolean isRuntimeType(String className) {
        if (className.startsWith("java.")
                || className.startsWith("jdk.")
                || className.startsWith("sun.")
                || className.startsWith("com.sun.")) {
            return true;
        }
        try {
            Class.forName(className, false, ClassLoader.getPlatformClassLoader());
            return true;
        } catch (ClassNotFoundException | LinkageError ignored) {
            return false;
        }
    }

    private String sha256(byte[] bytes) {
        try {
            return toHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is unavailable", e);
        }
    }

    private String toHex(byte[] bytes) {
        StringBuilder hex = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            hex.append(String.format("%02x", value & 0xff));
        }
        return hex.toString();
    }

    private String defaultText(String value, String fallback) {
        return StringUtils.hasText(value) ? value : fallback;
    }
}
