package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class IncrementalScanResultMerger {

    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final ProjectComponentRepository projectComponentRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final ProjectConfigRepository projectConfigRepository;
    private final FindingFingerprintService fingerprintService;
    private final IncrementalSastFilter incrementalSastFilter;
    private final IncrementalScanRuntimeMetrics runtimeMetrics;
    private final IncrementalResultBatchWriter batchWriter;
    private final ScanOptionsCodec scanOptionsCodec;

    @Transactional
    public int mergeBaselineResults(Long projectId, Long targetTaskId, IncrementalScanPlan plan) {
        return mergeBaselineResultsDetailed(projectId, targetTaskId, plan).copied;
    }

    public MergeStats mergeBaselineResultsDetailed(Long projectId, Long targetTaskId, IncrementalScanPlan plan) {
        long startedAt = System.nanoTime();
        try {
            MergeStats stats = mergeBaselineResultsInternal(projectId, targetTaskId, plan);
            runtimeMetrics.recordResultMerge(plan, stats.copied, System.nanoTime() - startedAt);
            return stats;
        } catch (RuntimeException ex) {
            runtimeMetrics.recordResultMergeFailure(plan, System.nanoTime() - startedAt);
            throw ex;
        }
    }

    public static final class MergeStats {
        public final int copied;
        public final int removedCount;

        public MergeStats(int copied, int removedCount) {
            this.copied = copied;
            this.removedCount = removedCount;
        }
    }

    private MergeStats mergeBaselineResultsInternal(Long projectId,
                                             Long targetTaskId,
                                             IncrementalScanPlan plan) {
        if (plan == null || plan.getBaselineTaskId() == null || targetTaskId == null) {
            return new MergeStats(0, 0);
        }
        if (!plan.isIdenticalReplay() && !plan.isIncremental()) {
            return new MergeStats(0, 0);
        }
        AuditTask targetTask = auditTaskRepository.findById(targetTaskId)
                .orElseThrow(() -> new IllegalStateException("任务不存在: " + targetTaskId));
        LocalDateTime detectedAt = LocalDateTime.now();
        if (plan.isIdenticalReplay()) {
            return copyAllBaselineResults(
                    projectId, plan.getBaselineTaskId(), targetTask, detectedAt);
        }
        return mergeUnchangedZone(
                projectId, plan.getBaselineTaskId(), targetTask, plan, detectedAt);
    }

    private MergeStats copyAllBaselineResults(Long projectId,
                                       Long baselineTaskId,
                                       AuditTask targetTask,
                                       LocalDateTime detectedAt) {
        vulnerabilityRepository.deleteByAuditTaskId(targetTask.getId());

        int copied = copySastRows(baselineTaskId, targetTask, null, detectedAt);
        if (isComponentScanEnabled(targetTask, projectId)) {
            copied += copyComponentBaseline(baselineTaskId, targetTask, detectedAt);
        } else {
            componentVulnerabilityRepository.deleteByAuditTaskId(targetTask.getId());
            projectComponentRepository.deleteByAuditTaskId(targetTask.getId());
        }
        log.info("制品一致快路径：复用基线结果 projectId={} baselineTaskId={} targetTaskId={} copied={}",
                projectId, baselineTaskId, targetTask.getId(), copied);
        return new MergeStats(copied, 0);
    }

    private MergeStats mergeUnchangedZone(Long projectId,
                                   Long baselineTaskId,
                                   AuditTask targetTask,
                                   IncrementalScanPlan plan,
                                   LocalDateTime detectedAt) {
        Set<String> currentFingerprints = loadSastFingerprints(projectId, targetTask.getId());
        List<Vulnerability> sastCopies = new ArrayList<Vulnerability>();
        int removedCount = 0;
        for (Vulnerability baseline : vulnerabilityRepository.findByAuditTaskId(baselineTaskId)) {
            if (incrementalSastFilter.vulnerabilityInImpactZone(baseline.getFile(), plan)) {
                removedCount++;
                continue;
            }
            String fingerprint = fingerprintService.sastFingerprintV3(projectId, baseline);
            if (currentFingerprints.contains(fingerprint)) {
                continue;
            }
            sastCopies.add(cloneSastRow(baseline, targetTask, detectedAt));
            currentFingerprints.add(fingerprint);
        }
        int copied = batchWriter.insertSast(sastCopies);

        if (!plan.isDependencyManifestChanged()
                && plan.canReuseComponentBaseline()
                && isComponentScanEnabled(targetTask, projectId)) {
            copied += copyComponentBaseline(baselineTaskId, targetTask, detectedAt);
        }
        log.info("增量结果合并完成 projectId={} baselineTaskId={} targetTaskId={} carriedForward={} removedCount={}",
                projectId, baselineTaskId, targetTask.getId(), copied, removedCount);
        return new MergeStats(copied, removedCount);
    }

    private int copySastRows(Long baselineTaskId,
                             AuditTask targetTask,
                             IncrementalScanPlan plan,
                             LocalDateTime detectedAt) {
        List<Vulnerability> copies = new ArrayList<Vulnerability>();
        for (Vulnerability baseline : vulnerabilityRepository.findByAuditTaskId(baselineTaskId)) {
            if (plan != null && incrementalSastFilter.vulnerabilityInImpactZone(baseline.getFile(), plan)) {
                continue;
            }
            copies.add(cloneSastRow(baseline, targetTask, detectedAt));
        }
        return batchWriter.insertSast(copies);
    }

    private int copyComponentBaseline(Long baselineTaskId,
                                      AuditTask targetTask,
                                      LocalDateTime detectedAt) {
        componentVulnerabilityRepository.deleteByAuditTaskId(targetTask.getId());
        projectComponentRepository.deleteByAuditTaskId(targetTask.getId());
        Map<Long, ProjectComponent> componentMapping =
                copyComponentSnapshot(baselineTaskId, targetTask, detectedAt);
        int copied = componentMapping.size();
        copied += copyScaRows(baselineTaskId, targetTask, detectedAt, componentMapping);
        return copied;
    }

    private Map<Long, ProjectComponent> copyComponentSnapshot(Long baselineTaskId,
                                                              AuditTask targetTask,
                                                              LocalDateTime detectedAt) {
        List<ProjectComponent> baselineComponents = projectComponentRepository.findByAuditTaskId(baselineTaskId);
        if (baselineComponents == null || baselineComponents.isEmpty()) {
            return Collections.emptyMap();
        }
        List<ProjectComponent> copies = new ArrayList<ProjectComponent>();
        for (ProjectComponent baseline : baselineComponents) {
            copies.add(cloneComponentRow(baseline, targetTask, detectedAt));
        }
        List<ProjectComponent> savedComponents = projectComponentRepository.saveAll(copies);
        if (savedComponents == null || savedComponents.size() != baselineComponents.size()) {
            throw new IllegalStateException("组件基线复制失败: baselineTaskId="
                    + baselineTaskId + " targetTaskId=" + targetTask.getId());
        }
        Map<Long, ProjectComponent> mapping = new HashMap<Long, ProjectComponent>();
        for (int i = 0; i < baselineComponents.size(); i++) {
            ProjectComponent baseline = baselineComponents.get(i);
            ProjectComponent saved = savedComponents.get(i);
            if (baseline.getId() == null || saved.getId() == null) {
                throw new IllegalStateException("组件基线复制缺少组件ID: baselineTaskId="
                        + baselineTaskId + " targetTaskId=" + targetTask.getId());
            }
            mapping.put(baseline.getId(), saved);
        }
        return mapping;
    }

    private ProjectComponent cloneComponentRow(ProjectComponent baseline,
                                               AuditTask targetTask,
                                               LocalDateTime detectedAt) {
        ProjectComponent copy = new ProjectComponent();
        copy.setProject(baseline.getProject());
        copy.setAuditTask(targetTask);
        copy.setEcosystem(baseline.getEcosystem());
        copy.setPackageName(baseline.getPackageName());
        copy.setVersion(baseline.getVersion());
        copy.setScope(baseline.getScope());
        copy.setSourcePath(baseline.getSourcePath());
        copy.setDirect(baseline.getDirect());
        copy.setVersionResolved(baseline.getVersionResolved());
        copy.setResolutionConfidence(baseline.getResolutionConfidence());
        copy.setResolutionSource(baseline.getResolutionSource());
        copy.setDetectedTime(detectedAt);
        return copy;
    }

    private int copyScaRows(Long baselineTaskId,
                            AuditTask targetTask,
                            LocalDateTime detectedAt,
                            Map<Long, ProjectComponent> componentMapping) {
        List<ComponentVulnerability> copies = new ArrayList<ComponentVulnerability>();
        for (ComponentVulnerability baseline : componentVulnerabilityRepository.findByAuditTaskId(baselineTaskId)) {
            copies.add(cloneScaRow(baseline, targetTask, detectedAt, componentMapping));
        }
        return batchWriter.insertSca(copies);
    }

    private Set<String> loadSastFingerprints(Long projectId, Long taskId) {
        Set<String> fingerprints = new HashSet<String>();
        for (Vulnerability row : vulnerabilityRepository.findByAuditTaskId(taskId)) {
            fingerprints.add(fingerprintService.sastFingerprintV3(projectId, row));
        }
        return fingerprints;
    }

    private Vulnerability cloneSastRow(Vulnerability baseline,
                                       AuditTask targetTask,
                                       LocalDateTime detectedAt) {
        Vulnerability copy = new Vulnerability();
        copy.setProject(baseline.getProject());
        copy.setAuditTask(targetTask);
        copy.setFile(baseline.getFile());
        copy.setLine(baseline.getLine());
        copy.setMethodName(baseline.getMethodName());
        copy.setColumnNumber(baseline.getColumnNumber());
        copy.setType(baseline.getType());
        copy.setSeverity(baseline.getSeverity());
        copy.setName(baseline.getName());
        copy.setDescription(baseline.getDescription());
        copy.setRecommendation(baseline.getRecommendation());
        copy.setStatus(baseline.getStatus());
        copy.setDetectedTime(detectedAt);
        copy.setSourceLink(baseline.getSourceLink());
        copy.setCallGraph(baseline.getCallGraph());
        copy.setHit(baseline.getHit());
        copy.setProofStatus(baseline.getProofStatus());
        copy.setConfidenceScore(baseline.getConfidenceScore());
        copy.setFindingFingerprint(baseline.getFindingFingerprint());
        copy.setSlink(baseline.getSlink());
        copy.setAiAuditResult(baseline.getAiAuditResult());
        copy.setAiAuditConclusion(baseline.getAiAuditConclusion());
        copy.setAiAuditModelAudit(baseline.getAiAuditModelAudit());
        copy.setAiAuditModelAuditProvider(baseline.getAiAuditModelAuditProvider());
        copy.setAiAuditModelRag(baseline.getAiAuditModelRag());
        copy.setAiAuditModelRagProvider(baseline.getAiAuditModelRagProvider());
        copy.setFindingId(baseline.getFindingId());
        copy.setDiffStatus("unchanged");
        return copy;
    }

    private ComponentVulnerability cloneScaRow(ComponentVulnerability baseline,
                                               AuditTask targetTask,
                                               LocalDateTime detectedAt,
                                               Map<Long, ProjectComponent> componentMapping) {
        ProjectComponent targetComponent = resolveTargetComponent(
                baseline, targetTask, componentMapping);
        ComponentVulnerability copy = new ComponentVulnerability();
        copy.setProject(baseline.getProject());
        copy.setAuditTask(targetTask);
        copy.setComponent(targetComponent);
        copy.setVulnId(baseline.getVulnId());
        copy.setSeverity(baseline.getSeverity());
        copy.setSummary(baseline.getSummary());
        copy.setCvssScore(baseline.getCvssScore());
        copy.setAffectedVersions(baseline.getAffectedVersions());
        copy.setDetailsUrl(baseline.getDetailsUrl());
        copy.setIntelEntryId(baseline.getIntelEntryId());
        copy.setDataSource(baseline.getDataSource());
        copy.setMatchConfidence(baseline.getMatchConfidence());
        copy.setMatchStatus(baseline.getMatchStatus());
        copy.setStatus(baseline.getStatus());
        copy.setReachable(baseline.getReachable());
        copy.setVulnerabilityId(null);
        copy.setAiAuditResult(baseline.getAiAuditResult());
        copy.setAiAuditConclusion(baseline.getAiAuditConclusion());
        copy.setDetectedTime(detectedAt);
        copy.setFindingId(baseline.getFindingId());
        copy.setDiffStatus("unchanged");
        return copy;
    }

    private ProjectComponent resolveTargetComponent(ComponentVulnerability baseline,
                                                    AuditTask targetTask,
                                                    Map<Long, ProjectComponent> componentMapping) {
        ProjectComponent baselineComponent = baseline != null ? baseline.getComponent() : null;
        Long baselineComponentId = baselineComponent != null ? baselineComponent.getId() : null;
        ProjectComponent targetComponent = baselineComponentId != null && componentMapping != null
                ? componentMapping.get(baselineComponentId)
                : null;
        if (targetComponent == null) {
            throw new IllegalStateException("SCA基线复制缺少目标组件映射: baselineComponentId="
                    + baselineComponentId + " targetTaskId=" + targetTask.getId());
        }
        return targetComponent;
    }

    private boolean isComponentScanEnabled(AuditTask targetTask, Long projectId) {
        ScanOptions scanOptions = targetTask == null
                ? null
                : scanOptionsCodec.decode(targetTask.getScanOptionsJson());
        if (scanOptions != null && scanOptions.getScanComponentVulnerabilities() != null) {
            return Boolean.TRUE.equals(scanOptions.getScanComponentVulnerabilities());
        }
        if (projectId == null) {
            return false;
        }
        ProjectConfig projectConfig = projectConfigRepository.findByProjectId(projectId);
        return projectConfig != null && Boolean.TRUE.equals(projectConfig.getScanComponentVulnerabilities());
    }
}
