package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import lombok.Value;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * 单次扫描任务的扫描范围快照。规划、manifest 和结果复用必须使用同一口径。
 */
@Value
public class ScanScopeSnapshot {

    private static final String VERSION = "scan-scope-v3";

    String engine;
    int unpackMaxDepth;
    Boolean scanDependencies;
    Boolean scanComponentVulnerabilities;
    List<String> blacklistPatterns;
    List<String> componentIgnoreJarStems;
    String ruleSetVersion;
    String analysisModelVersion;
    String callGraphSemanticVersion;
    String fingerprint;
    boolean complete;

    public static ScanScopeSnapshot from(String engine, ScanOptions options, int unpackMaxDepth) {
        String normalizedEngine = normalizeEngine(engine);
        Boolean scanComponentVulnerabilities = options != null
                ? options.getScanComponentVulnerabilities()
                : null;
        Boolean analyzeDependencyCode = options != null ? options.getAnalyzeDependencyCode() : null;
        // 依赖代码进分析由 analyzeDependencyCode 单独决定（与 SCA 开关独立；旧任务无字段按关闭）
        boolean dependencyCodeAnalysis = Boolean.TRUE.equals(analyzeDependencyCode);
        Boolean scanDependencies = dependencyCodeAnalysis;
        List<String> blacklist = normalizeBlacklist(options != null ? options.getUnzipFileBlacklist() : null);
        List<String> ignoreStems = normalizeStems(options != null ? options.getComponentIgnoreJarStems() : null);
        // 依赖白名单模式（analyzeDependencyCode 开启时生效）：模式与规则摘要进指纹——变化触发全量重扫
        String dependencyScanMode = options != null && options.getDependencyScanMode() != null
                ? options.getDependencyScanMode().trim().toUpperCase()
                : "ALL";
        String dependencyPatternsDigest = "CUSTOM".equals(dependencyScanMode)
                ? com.codeaudit.code_audit_backend.utils.archive.DependencyPatternMatcher
                        .fromLines(options != null ? options.getDependencyCustomPatterns() : null)
                        .digestSummary()
                : "n/a";
        String ruleSetVersion = text(options != null ? options.getRuleSetVersion() : null);
        String analysisModelVersion = text(options != null ? options.getAnalysisModelVersion() : null);
        String callGraphSemanticVersion = text(options != null ? options.getCallGraphSemanticVersion() : null);
        boolean complete = scanComponentVulnerabilities != null
                && analyzeDependencyCode != null
                && StringUtils.hasText(ruleSetVersion)
                && StringUtils.hasText(analysisModelVersion)
                && StringUtils.hasText(callGraphSemanticVersion);
        int effectiveUnpackDepth = dependencyCodeAnalysis ? Math.max(1, unpackMaxDepth) : 1;
        // 任务请求中携带的 scopeFingerprint 只能作为旧客户端字段，不能覆盖当前语义计算结果。
        // 否则调用图/规则版本变化可能被伪造的旧指纹绕过。
        String fingerprint = complete
                ? fingerprint(normalizedEngine, effectiveUnpackDepth,
                dependencyCodeAnalysis, blacklist, ignoreStems,
                dependencyScanMode + ":" + dependencyPatternsDigest,
                ruleSetVersion, analysisModelVersion, callGraphSemanticVersion)
                : null;
        return new ScanScopeSnapshot(
                normalizedEngine,
                effectiveUnpackDepth,
                scanDependencies,
                scanComponentVulnerabilities,
                blacklist,
                ignoreStems,
                ruleSetVersion,
                analysisModelVersion,
                callGraphSemanticVersion,
                fingerprint,
                complete);
    }

    public boolean compatibleWith(ScanScopeSnapshot other) {
        return other != null
                && complete
                && other.complete
                && StringUtils.hasText(fingerprint)
                && fingerprint.equals(other.fingerprint);
    }

    public Map<String, Object> toSummaryMap() {
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("engine", engine);
        summary.put("unpackMaxDepth", unpackMaxDepth);
        summary.put("scanDependencies", scanDependencies);
        summary.put("scanComponentVulnerabilities", scanComponentVulnerabilities);
        summary.put("blacklistPatterns", blacklistPatterns);
        summary.put("ruleSetVersion", ruleSetVersion);
        summary.put("analysisModelVersion", analysisModelVersion);
        summary.put("callGraphSemanticVersion", callGraphSemanticVersion);
        summary.put("fingerprint", fingerprint);
        summary.put("complete", complete);
        return summary;
    }

    private static List<String> normalizeBlacklist(String value) {
        if (!StringUtils.hasText(value)) {
            return Collections.emptyList();
        }
        Set<String> normalized = new TreeSet<String>();
        String[] parts = value.split("[,;\\r\\n]+");
        for (String part : parts) {
            if (StringUtils.hasText(part)) {
                normalized.add(part.trim().replace('\\', '/'));
            }
        }
        return new ArrayList<String>(normalized);
    }

    private static List<String> normalizeStems(List<String> stems) {
        if (stems == null || stems.isEmpty()) {
            return Collections.emptyList();
        }
        Set<String> normalized = new TreeSet<String>();
        for (String stem : stems) {
            if (StringUtils.hasText(stem)) {
                normalized.add(stem.trim());
            }
        }
        return new ArrayList<String>(normalized);
    }

    private static String fingerprint(String engine,
                                      int unpackMaxDepth,
                                      Boolean scanComponentVulnerabilities,
                                      List<String> blacklist,
                                      List<String> componentIgnoreJarStems,
                                      String dependencyScanScope,
                                      String ruleSetVersion,
                                      String analysisModelVersion,
                                      String callGraphSemanticVersion) {
        StringBuilder builder = new StringBuilder();
        builder.append(VERSION)
                .append("|engine=").append(engine)
                .append("|depth=").append(Math.max(0, unpackMaxDepth))
                .append("|dependencyCodeAnalysis=")
                .append(Boolean.TRUE.equals(scanComponentVulnerabilities))
                .append("|dependencyScanScope=").append(dependencyScanScope)
                .append("|ruleSetVersion=").append(ruleSetVersion)
                .append("|analysisModelVersion=").append(analysisModelVersion)
                .append("|callGraphSemanticVersion=").append(callGraphSemanticVersion);
        for (String entry : blacklist != null ? blacklist : Collections.<String>emptyList()) {
            builder.append("|blacklist=").append(entry);
        }
        for (String entry : componentIgnoreJarStems != null
                ? componentIgnoreJarStems : Collections.<String>emptyList()) {
            builder.append("|ignoreJarStem=").append(entry);
        }
        return sha256Hex(builder.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static String normalizeEngine(String engine) {
        String normalized = AnalysisEngineCodes.normalize(engine);
        return StringUtils.hasText(normalized) ? normalized : "";
    }

    private static String text(String value) {
        return value == null ? null : value.trim();
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(bytes);
            StringBuilder sb = new StringBuilder(hash.length * 2);
            for (byte b : hash) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }
}
