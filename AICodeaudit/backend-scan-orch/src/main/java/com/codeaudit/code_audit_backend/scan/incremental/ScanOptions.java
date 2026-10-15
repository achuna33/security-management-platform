package com.codeaudit.code_audit_backend.scan.incremental;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import lombok.Data;

import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

@Data
@JsonIgnoreProperties(ignoreUnknown = true)
public class ScanOptions {

    /** auto | full | incremental */
    private String scanMode;

    private Long baseTaskId;

    private String baseRevision;

    private String branchName;

    private String parentRevision;

    private Long parentTaskId;

    private List<String> changedFiles;

    private Boolean scanDependencies;

    private Boolean scanComponentVulnerabilities;

    /** SAST 与 AI 分析依赖代码（与组件漏洞开关 AND 门控；null=关闭，兼容存量任务 JSON）。 */
    private Boolean analyzeDependencyCode;

    private String unzipFileBlacklist;

    /** 任务创建时冻结的组件忽略名单 jar 名主干（Maven artifactId；目录前缀已并入 unzipFileBlacklist）。 */
    private List<String> componentIgnoreJarStems;

    /** 依赖代码扫描模式：ALL=忽略名单外全扫（默认）；CUSTOM=只扫白名单（null 视为 ALL）。 */
    private String dependencyScanMode;

    /** CUSTOM 模式白名单规则（每行一条，* 为通配）。 */
    private String dependencyCustomPatterns;

    private String scopeFingerprint;

    /** 任务创建时冻结的实际启用规则集版本。 */
    private String ruleSetVersion;

    /** 任务创建时冻结的分析器/模型合同版本。 */
    private String analysisModelVersion;

    /** 会改变调用图节点/边的语义配置版本。 */
    private String callGraphSemanticVersion;

    public static final String MODE_AUTO = "auto";
    public static final String MODE_FULL = "full";
    public static final String MODE_INCREMENTAL = "incremental";

    public boolean requestsIncremental() {
        return MODE_INCREMENTAL.equalsIgnoreCase(normalize(scanMode))
                || MODE_AUTO.equalsIgnoreCase(normalize(scanMode));
    }

    public boolean requestsFull() {
        return MODE_FULL.equalsIgnoreCase(normalize(scanMode));
    }

    public boolean hasScanProfileSnapshot() {
        return scanComponentVulnerabilities != null
                && analyzeDependencyCode != null
                && unzipFileBlacklist != null
                && ruleSetVersion != null && !ruleSetVersion.trim().isEmpty()
                && analysisModelVersion != null && !analysisModelVersion.trim().isEmpty()
                && callGraphSemanticVersion != null && !callGraphSemanticVersion.trim().isEmpty();
    }

    public boolean sameScanProfile(ScanOptions other) {
        if (other == null || !hasScanProfileSnapshot() || !other.hasScanProfileSnapshot()) {
            return false;
        }
        return scanComponentVulnerabilities.equals(other.scanComponentVulnerabilities)
                && normalizeFlag(analyzeDependencyCode).equals(normalizeFlag(other.analyzeDependencyCode))
                && normalizeBlacklist(unzipFileBlacklist).equals(normalizeBlacklist(other.unzipFileBlacklist))
                && ruleSetVersion.trim().equals(other.ruleSetVersion.trim())
                && analysisModelVersion.trim().equals(other.analysisModelVersion.trim())
                && callGraphSemanticVersion.trim().equals(other.callGraphSemanticVersion.trim());
    }

    private static Boolean normalizeFlag(Boolean value) {
        return Boolean.TRUE.equals(value);
    }

    private Set<String> normalizeBlacklist(String value) {
        if (value == null || value.trim().isEmpty()) {
            return Collections.emptySet();
        }
        Set<String> normalized = new TreeSet<String>();
        String[] parts = value.split("[,;\\r\\n]+");
        for (String part : parts) {
            if (part != null && !part.trim().isEmpty()) {
                normalized.add(part.trim().replace('\\', '/'));
            }
        }
        return normalized;
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase();
    }
}
