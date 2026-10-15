package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.DependencyScanPolicy;
import com.codeaudit.code_audit_backend.scan.incremental.IncrementalScanPlan;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Builder;
import lombok.Data;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Data
@Builder
public class AnalysisRequest {
    private String analysisRunId;
    private Long taskId;
    private Long projectId;
    private String revision;
    private String engine;
    private String artifactPath;
    private String artifactSha256;
    private String artifactType;
    private Long artifactSize;
    private String language;
    private String profile;
    private String classpathMode;
    private List<String> changedFiles;
    private List<String> impactedMethods;
    private List<String> candidateSinkMethods;
    /**
     * M-R3：污点跨方法深度帽（1..14）。显式请求为 power-user 语义（T-01 解钳）；
     * 缺省由 Worker 按 8 处理。
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Integer maxCallDepth;
    /**
     * T-01 条件升档：Phase B 触帽丢弃前沿非空时 Worker 加深 +4 重跑（帽 ABSOLUTE）。
     * 默认不设置（关）；php-deep overlay/显式请求开启。CLI 映射 --depth-escalation，
     * HTTP 映射 body depthEscalation。
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private Boolean depthEscalation;
    private List<String> ruleCodes;
    private String modelPackVersion;
    private String baselineRunId;
    private Map<String, Object> resourceLimits;
    private Map<String, Object> analyzerOptions;
    @JsonIgnore
    private transient ScanExecutionContext scanExecutionContext;
    @JsonIgnore
    private transient IncrementalScanPlan incrementalScanPlan;

    public static AnalysisRequest fromScanContext(ScanExecutionContext ctx, IncrementalScanPlan plan) {
        String engine = ctx != null ? AnalysisEngineCodes.normalize(ctx.getEngine()) : AnalysisEngineCodes.INTERNAL;
        String profile;
        if (AnalysisEngineCodes.isInternalFast(engine)) {
            profile = AnalysisProfile.FAST.name();
        } else if (AnalysisEngineCodes.JAVA_DEEP.equals(engine)
                || AnalysisEngineCodes.GO_DEEP.equals(engine)
                || AnalysisEngineCodes.AI_MEM.equals(engine)) {
            profile = AnalysisProfile.DEEP.name();
        } else {
            profile = AnalysisProfile.BALANCED.name();
        }
        return AnalysisRequest.builder()
                .analysisRunId(buildRunId(ctx, engine))
                .taskId(ctx != null ? ctx.getTaskId() : null)
                .projectId(ctx != null ? ctx.getProjectId() : null)
                .revision(ctx != null ? ctx.getRevision() : null)
                .engine(engine)
                .artifactPath(ctx != null ? ctx.getArtifactPath() : null)
                .artifactSha256(ctx != null ? ctx.getArtifactSha256() : null)
                .artifactSize(ctx != null ? ctx.getArtifactSize() : null)
                .language(LanguageCodes.normalize(ctx != null ? ctx.getLanguage() : null))
                .profile(profile)
                // PHP 增量图替换需要把 deletedFiles 也传给 Worker；对其它引擎这是
                // 同样合法的受影响文件集合，避免删除文件仍被基线误认为未变更。
                .changedFiles(plan != null ? plan.safeAffectedFiles() : null)
                .resourceLimits(buildResourceLimits(ctx))
                .analyzerOptions(buildAnalyzerOptions(ctx))
                .scanExecutionContext(ctx)
                .incrementalScanPlan(plan)
                .build();
    }

    private static Map<String, Object> buildResourceLimits(ScanExecutionContext ctx) {
        Map<String, Object> limits = new LinkedHashMap<String, Object>();
        if (ctx != null && ctx.getTimeoutSeconds() != null && ctx.getTimeoutSeconds().intValue() > 0) {
            limits.put("timeoutSeconds", ctx.getTimeoutSeconds());
        }
        return limits;
    }

    private static Map<String, Object> buildAnalyzerOptions(ScanExecutionContext ctx) {
        Map<String, Object> options = new LinkedHashMap<String, Object>();
        if (ctx != null && ctx.getScanOptions() != null) {
            boolean includeDependencyCode = DependencyScanPolicy.includesDependencyCode(
                    ctx.getScanOptions(), null);
            // Worker 兼容字段；其值由组件漏洞开关派生，不再接受旧扫描依赖字段控制。
            options.put("scanDependencies", includeDependencyCode);
            options.put("scanComponentVulnerabilities",
                    Boolean.TRUE.equals(ctx.getScanOptions().getScanComponentVulnerabilities()));
            options.put("unzipFileBlacklist", ctx.getScanOptions().getUnzipFileBlacklist());
            // 组件忽略名单：目录前缀已并入 unzipFileBlacklist；jar 主干单独下发（worker 跳过对应归档）
            options.put("componentIgnoreJarStems",
                    ctx.getScanOptions().getComponentIgnoreJarStems() != null
                            ? ctx.getScanOptions().getComponentIgnoreJarStems()
                            : java.util.Collections.emptyList());
            // 依赖白名单模式：CUSTOM 时 worker 仅分析匹配规则的依赖条目
            options.put("dependencyScanMode",
                    ctx.getScanOptions().getDependencyScanMode() != null
                            ? ctx.getScanOptions().getDependencyScanMode() : "ALL");
            options.put("dependencyCustomPatterns",
                    ctx.getScanOptions().getDependencyCustomPatterns() != null
                            ? ctx.getScanOptions().getDependencyCustomPatterns() : "");
        }
        return options;
    }

    private static String buildRunId(ScanExecutionContext ctx, String engine) {
        String taskPart = ctx != null && ctx.getTaskId() != null ? String.valueOf(ctx.getTaskId()) : "manual";
        String revision = ctx != null && StringUtils.hasText(ctx.getRevision()) ? ctx.getRevision().trim() : "latest";
        String safeRevision = revision.replaceAll("[^A-Za-z0-9._-]", "_");
        return taskPart + ":" + engine + ":" + safeRevision;
    }
}
