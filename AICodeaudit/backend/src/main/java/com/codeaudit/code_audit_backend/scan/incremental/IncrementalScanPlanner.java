package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.entity.FileInfo;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphParseService;
import com.codeaudit.code_audit_backend.service.FileInfoService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class IncrementalScanPlanner {

    private final IncrementalScanProperties properties;
    private final AuditTaskRepository auditTaskRepository;
    private final FileInfoService fileInfoService;
    private final ArtifactManifestService artifactManifestService;
    private final ArtifactDiffService artifactDiffService;
    private final IncrementalImpactService incrementalImpactService;
    private final CallGraphParseService callGraphParseService;
    private final ProjectScanModeService projectScanModeService;

    public IncrementalScanPlan plan(Long projectId,
                                    Path currentArtifactPath,
                                    ScanOptions options,
                                    String triggerSource) {
        if (projectScanModeService.isFirstScan(projectId)) {
            return IncrementalScanPlan.fullScan("项目首次扫描");
        }
        ScanOptions effective = resolveOptions(projectId, options);

        if (!properties.isEnabled() || effective.requestsFull()) {
            return IncrementalScanPlan.fullScan("scanMode=full 或未启用增量");
        }
        if (!effective.requestsIncremental()) {
            return IncrementalScanPlan.fullScan("非增量扫描请求");
        }
        if (ScanOptions.MODE_AUTO.equalsIgnoreCase(normalize(effective.getScanMode()))
                && !isCiTrigger(triggerSource)) {
            return IncrementalScanPlan.fullScan("auto 模式仅对 CI 触发启用增量");
        }

        AuditTask baselineTask = resolveBaselineTask(projectId, effective);
        if (baselineTask == null) {
            return IncrementalScanPlan.fullScan("无可用基线任务");
        }

        Path baselineArtifactPath = resolveArtifactPath(baselineTask, projectId);
        if (baselineArtifactPath == null || currentArtifactPath == null) {
            return IncrementalScanPlan.fullScan("无法定位基线或当前制品路径");
        }

        try {
            List<String> blackList = Collections.emptyList();
            Map<String, String> baselineManifest = artifactManifestService.buildManifest(baselineArtifactPath, blackList);
            Map<String, String> currentManifest = artifactManifestService.buildManifest(currentArtifactPath, blackList);

            if (properties.isIdenticalArtifactFastPath() && manifestsIdentical(baselineManifest, currentManifest)) {
                return IncrementalScanPlan.builder()
                        .mode(IncrementalScanMode.IDENTICAL)
                        .baselineTaskId(baselineTask.getId())
                        .changedFiles(Collections.<String>emptyList())
                        .addedFiles(Collections.<String>emptyList())
                        .modifiedFiles(Collections.<String>emptyList())
                        .deletedFiles(Collections.<String>emptyList())
                        .impactMethodIds(Collections.<String>emptySet())
                        .impactClassNames(Collections.<String>emptySet())
                        .changeRatio(0.0)
                        .dependencyManifestChanged(false)
                        .reason("制品清单与基线完全一致")
                        .build();
            }

            List<String> changedFiles = resolveChangedFiles(effective, baselineManifest, currentManifest);
            changedFiles = IncrementalArtifactSubsetBuilder.collapseBytecodeWhenSourceChanged(changedFiles);
            if (changedFiles.isEmpty()) {
                return IncrementalScanPlan.fullScan("未检测到可扫描的变更文件");
            }

            ArtifactDiffService.ArtifactDiff diff = artifactDiffService.diff(baselineManifest, currentManifest);
            if (changedFiles.size() > properties.getMaxChangedFilesForIncremental()) {
                return IncrementalScanPlan.fullScan("变更文件数超过阈值: " + changedFiles.size());
            }
            if (diff.getChangeRatio() > properties.getMaxChangeRatioForIncremental()) {
                return IncrementalScanPlan.fullScan("变更占比超过阈值: " + diff.getChangeRatio());
            }

            IncrementalImpactService.ImpactSet impact = incrementalImpactService.computeImpact(projectId, changedFiles);
            return IncrementalScanPlan.builder()
                    .mode(IncrementalScanMode.INCREMENTAL)
                    .baselineTaskId(baselineTask.getId())
                    .changedFiles(changedFiles)
                    .addedFiles(diff.getAdded())
                    .modifiedFiles(diff.getModified())
                    .deletedFiles(diff.getDeleted())
                    .impactMethodIds(impact.getMethodIds())
                    .impactClassNames(impact.getClassNames())
                    .changeRatio(diff.getChangeRatio())
                    .dependencyManifestChanged(diff.dependencyManifestChanged())
                    .reason("影响面增量扫描")
                    .build();
        } catch (Exception e) {
            log.warn("增量扫描规划失败，回退全量 projectId={}: {}", projectId, e.getMessage());
            return IncrementalScanPlan.fullScan("规划异常: " + e.getMessage());
        }
    }

    private ScanOptions resolveOptions(Long projectId, ScanOptions options) {
        ScanOptions effective = options != null ? options : new ScanOptions();
        if (!StringUtils.hasText(effective.getScanMode())) {
            effective.setScanMode(projectScanModeService.resolveEffectiveScanMode(projectId, options));
        }
        return effective;
    }

    private List<String> resolveChangedFiles(ScanOptions options,
                                             Map<String, String> baselineManifest,
                                             Map<String, String> currentManifest) {
        if (options.getChangedFiles() != null && !options.getChangedFiles().isEmpty()) {
            List<String> normalized = new ArrayList<String>();
            for (String file : options.getChangedFiles()) {
                String path = ArtifactPathNormalizer.normalize(file);
                if (StringUtils.hasText(path)) {
                    normalized.add(path);
                }
            }
            return normalized;
        }
        return artifactDiffService.diff(baselineManifest, currentManifest).getChanged();
    }

    private AuditTask resolveBaselineTask(Long projectId, ScanOptions options) {
        if (options.getBaseTaskId() != null) {
            return auditTaskRepository.findById(options.getBaseTaskId())
                    .filter(task -> task.getProject() != null && projectId.equals(task.getProject().getId()))
                    .filter(task -> task.getStatus() == AuditTask.TaskStatus.success)
                    .orElse(null);
        }
        if (StringUtils.hasText(options.getBaseRevision())) {
            return auditTaskRepository
                    .findTopByProjectIdAndRevisionAndStatusOrderByIdDesc(
                            projectId, options.getBaseRevision().trim(), AuditTask.TaskStatus.success)
                    .orElse(null);
        }
        return auditTaskRepository
                .findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(projectId, AuditTask.TaskStatus.success)
                .orElse(null);
    }

    private Path resolveArtifactPath(AuditTask task, Long projectId) {
        if (task != null && StringUtils.hasText(task.getFileUuid())) {
            Path byTask = callGraphParseService.resolveUploadedArtifactPath(task.getFileUuid());
            if (byTask != null) {
                return byTask;
            }
        }
        Optional<FileInfo> fileInfo = fileInfoService.getFileInfoByProjectId(projectId);
        if (fileInfo.isPresent() && StringUtils.hasText(fileInfo.get().getFilePath())) {
            return java.nio.file.Paths.get(fileInfo.get().getFilePath());
        }
        return null;
    }

    private boolean manifestsIdentical(Map<String, String> baseline, Map<String, String> current) {
        if (baseline.size() != current.size()) {
            return false;
        }
        for (Map.Entry<String, String> entry : baseline.entrySet()) {
            String other = current.get(entry.getKey());
            if (other == null || !other.equals(entry.getValue())) {
                return false;
            }
        }
        return true;
    }

    private boolean isCiTrigger(String triggerSource) {
        if (!StringUtils.hasText(triggerSource)) {
            return false;
        }
        String source = triggerSource.trim().toLowerCase();
        return source.startsWith("ci") || "api".equals(source);
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase();
    }
}
