package com.codeaudit.code_audit_backend.scan;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 所有会改变调用图节点、边或目标解析结果的语义输入快照。
 */
public final class CallGraphSemanticProfile {

    public static final String PROFILE_VERSION = "call-graph-semantic-profile-v2";

    private final String javaSourceAlgorithm;
    private final String parserVersion;
    private final String graphSchemaVersion;
    private final String reflectionModelVersion;
    private final String frameworkModelVersion;
    private final String classpathResolverVersion;
    private final boolean dependencyCodeAnalysis;
    private final int effectiveUnpackDepth;
    private final boolean reflectionEnabled;
    private final int reflectionMaxTargetsPerSite;
    private final boolean reflectionBytecodeRequireProjectClass;
    private final int reflectionBytecodeMethodNameWindow;
    private final boolean reflectionDynamicMethodNameFallback;
    private final List<String> globalBlacklist;
    private final List<String> scanBlacklist;
    private final String canonical;
    private final String fingerprint;

    public CallGraphSemanticProfile(String javaSourceAlgorithm,
                                    String parserVersion,
                                    String graphSchemaVersion,
                                    String reflectionModelVersion,
                                    String frameworkModelVersion,
                                    String classpathResolverVersion,
                                    boolean dependencyCodeAnalysis,
                                    int effectiveUnpackDepth,
                                    boolean reflectionEnabled,
                                    int reflectionMaxTargetsPerSite,
                                    boolean reflectionBytecodeRequireProjectClass,
                                    int reflectionBytecodeMethodNameWindow,
                                    boolean reflectionDynamicMethodNameFallback,
                                    List<String> globalBlacklist,
                                    List<String> scanBlacklist) {
        this.javaSourceAlgorithm = text(javaSourceAlgorithm);
        this.parserVersion = text(parserVersion);
        this.graphSchemaVersion = text(graphSchemaVersion);
        this.reflectionModelVersion = text(reflectionModelVersion);
        this.frameworkModelVersion = text(frameworkModelVersion);
        this.classpathResolverVersion = text(classpathResolverVersion);
        this.dependencyCodeAnalysis = dependencyCodeAnalysis;
        this.effectiveUnpackDepth = Math.max(1, effectiveUnpackDepth);
        this.reflectionEnabled = reflectionEnabled;
        this.reflectionMaxTargetsPerSite = Math.max(0, reflectionMaxTargetsPerSite);
        this.reflectionBytecodeRequireProjectClass = reflectionBytecodeRequireProjectClass;
        this.reflectionBytecodeMethodNameWindow = Math.max(0, reflectionBytecodeMethodNameWindow);
        this.reflectionDynamicMethodNameFallback = reflectionDynamicMethodNameFallback;
        this.globalBlacklist = immutable(globalBlacklist);
        this.scanBlacklist = immutable(scanBlacklist);
        this.canonical = buildCanonical();
        this.fingerprint = sha256(canonical);
    }

    public String getCanonical() {
        return canonical;
    }

    public String getFingerprint() {
        return fingerprint;
    }

    public int getEffectiveUnpackDepth() {
        return effectiveUnpackDepth;
    }

    private String buildCanonical() {
        StringBuilder value = new StringBuilder();
        field(value, "profileVersion", PROFILE_VERSION);
        field(value, "javaSourceAlgorithm", javaSourceAlgorithm);
        field(value, "parserVersion", parserVersion);
        field(value, "graphSchemaVersion", graphSchemaVersion);
        field(value, "reflectionModelVersion", reflectionModelVersion);
        field(value, "frameworkModelVersion", frameworkModelVersion);
        field(value, "classpathResolverVersion", classpathResolverVersion);
        field(value, "dependencyCodeAnalysis", dependencyCodeAnalysis);
        field(value, "effectiveUnpackDepth", effectiveUnpackDepth);
        field(value, "reflectionEnabled", reflectionEnabled);
        field(value, "reflectionMaxTargetsPerSite", reflectionMaxTargetsPerSite);
        field(value, "reflectionBytecodeRequireProjectClass", reflectionBytecodeRequireProjectClass);
        field(value, "reflectionBytecodeMethodNameWindow", reflectionBytecodeMethodNameWindow);
        field(value, "reflectionDynamicMethodNameFallback", reflectionDynamicMethodNameFallback);
        for (String item : globalBlacklist) {
            field(value, "globalBlacklist", item);
        }
        for (String item : scanBlacklist) {
            field(value, "scanBlacklist", item);
        }
        return value.toString();
    }

    private static void field(StringBuilder target, String name, Object raw) {
        String value = raw == null ? "" : String.valueOf(raw);
        target.append(name.length()).append(':').append(name)
                .append('=').append(value.length()).append(':').append(value).append(';');
    }

    private static List<String> immutable(List<String> values) {
        List<String> copy = values == null
                ? new ArrayList<String>()
                : new ArrayList<String>(values);
        Collections.sort(copy);
        return Collections.unmodifiableList(copy);
    }

    private static String text(String value) {
        return value == null ? "" : value.trim();
    }

    static String sha256(String value) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(bytes.length * 2);
            for (byte item : bytes) {
                hex.append(String.format("%02x", item & 0xff));
            }
            return hex.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }
}
