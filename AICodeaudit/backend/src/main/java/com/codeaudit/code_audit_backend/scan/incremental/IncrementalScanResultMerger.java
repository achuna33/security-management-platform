package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
@RequiredArgsConstructor
@Slf4j
public class IncrementalScanResultMerger {

    private final VulnerabilityRepository vulnerabilityRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final ProjectConfigRepository projectConfigRepository;
    private final FindingFingerprintService fingerprintService;
    private final IncrementalSastFilter incrementalSastFilter;

    @Transactional
    public int mergeBaselineResults(Long projectId, Long targetTaskId, IncrementalScanPlan plan) {
        if (plan == null || plan.getBaselineTaskId() == null || targetTaskId == null) {
            return 0;
        }
        if (plan.isIdenticalReplay()) {
            return copyAllBaselineResults(projectId, plan.getBaselineTaskId(), targetTaskId);
        }
        if (!plan.isIncremental()) {
            return 0;
        }
        return mergeUnchangedZone(projectId, plan.getBaselineTaskId(), targetTaskId, plan);
    }

    private int copyAllBaselineResults(Long projectId, Long baselineTaskId, Long targetTaskId) {
        vulnerabilityRepository.deleteByAuditTaskId(targetTaskId);
        componentVulnerabilityRepository.deleteByAuditTaskId(targetTaskId);

        int copied = copySastRows(projectId, baselineTaskId, targetTaskId, null);
        if (isComponentScanEnabled(projectId)) {
            copied += copyScaRows(baselineTaskId, targetTaskId);
        }
        log.info("制品一致快路径：复用基线结果 projectId={} baselineTaskId={} targetTaskId={} copied={}",
                projectId, baselineTaskId, targetTaskId, copied);
        return copied;
    }

    private int mergeUnchangedZone(Long projectId,
                                   Long baselineTaskId,
                                   Long targetTaskId,
                                   IncrementalScanPlan plan) {
        Set<String> currentFingerprints = loadSastFingerprints(projectId, targetTaskId);
        int copied = 0;
        for (Vulnerability baseline : vulnerabilityRepository.findByAuditTaskId(baselineTaskId)) {
            if (incrementalSastFilter.vulnerabilityInImpactZone(baseline.getFile(), plan)) {
                continue;
            }
            String fingerprint = fingerprintService.sastFingerprint(projectId, baseline);
            if (currentFingerprints.contains(fingerprint)) {
                continue;
            }
            vulnerabilityRepository.save(cloneSastRow(baseline, targetTaskId));
            currentFingerprints.add(fingerprint);
            copied++;
        }

        if (!plan.isDependencyManifestChanged() && isComponentScanEnabled(projectId)) {
            for (ComponentVulnerability baseline : componentVulnerabilityRepository.findByAuditTaskId(baselineTaskId)) {
                componentVulnerabilityRepository.save(cloneScaRow(baseline, targetTaskId));
                copied++;
            }
        }
        log.info("增量结果合并完成 projectId={} baselineTaskId={} targetTaskId={} carriedForward={}",
                projectId, baselineTaskId, targetTaskId, copied);
        return copied;
    }

    private int copySastRows(Long projectId,
                             Long baselineTaskId,
                             Long targetTaskId,
                             IncrementalScanPlan plan) {
        int copied = 0;
        for (Vulnerability baseline : vulnerabilityRepository.findByAuditTaskId(baselineTaskId)) {
            if (plan != null && incrementalSastFilter.vulnerabilityInImpactZone(baseline.getFile(), plan)) {
                continue;
            }
            vulnerabilityRepository.save(cloneSastRow(baseline, targetTaskId));
            copied++;
        }
        return copied;
    }

    private int copyScaRows(Long baselineTaskId, Long targetTaskId) {
        int copied = 0;
        for (ComponentVulnerability baseline : componentVulnerabilityRepository.findByAuditTaskId(baselineTaskId)) {
            componentVulnerabilityRepository.save(cloneScaRow(baseline, targetTaskId));
            copied++;
        }
        return copied;
    }

    private Set<String> loadSastFingerprints(Long projectId, Long taskId) {
        Set<String> fingerprints = new HashSet<String>();
        for (Vulnerability row : vulnerabilityRepository.findByAuditTaskId(taskId)) {
            fingerprints.add(fingerprintService.sastFingerprint(projectId, row));
        }
        return fingerprints;
    }

    private Vulnerability cloneSastRow(Vulnerability baseline, Long targetTaskId) {
        Vulnerability copy = new Vulnerability();
        copy.setProject(baseline.getProject());
        copy.setAuditTask(auditTaskRepository.findById(targetTaskId)
                .orElseThrow(() -> new IllegalStateException("任务不存在: " + targetTaskId)));
        copy.setFile(baseline.getFile());
        copy.setType(baseline.getType());
        copy.setSeverity(baseline.getSeverity());
        copy.setName(baseline.getName());
        copy.setLine(baseline.getLine());
        copy.setDescription(baseline.getDescription());
        copy.setRecommendation(baseline.getRecommendation());
        copy.setStatus(baseline.getStatus());
        copy.setDetectedTime(LocalDateTime.now());
        copy.setSourceLink(baseline.getSourceLink());
        copy.setCallGraph(baseline.getCallGraph());
        copy.setHit(baseline.getHit());
        copy.setSlink(baseline.getSlink());
        copy.setAiAuditResult(baseline.getAiAuditResult());
        copy.setAiAuditConclusion(baseline.getAiAuditConclusion());
        copy.setFindingId(baseline.getFindingId());
        copy.setDiffStatus("unchanged");
        return copy;
    }

    private ComponentVulnerability cloneScaRow(ComponentVulnerability baseline, Long targetTaskId) {
        ComponentVulnerability copy = new ComponentVulnerability();
        copy.setProject(baseline.getProject());
        copy.setAuditTask(auditTaskRepository.findById(targetTaskId)
                .orElseThrow(() -> new IllegalStateException("任务不存在: " + targetTaskId)));
        copy.setComponent(baseline.getComponent());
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
        copy.setDetectedTime(LocalDateTime.now());
        copy.setFindingId(baseline.getFindingId());
        copy.setDiffStatus("unchanged");
        return copy;
    }

    private boolean isComponentScanEnabled(Long projectId) {
        if (projectId == null) {
            return false;
        }
        ProjectConfig projectConfig = projectConfigRepository.findByProjectId(projectId);
        return projectConfig != null && Boolean.TRUE.equals(projectConfig.getScanComponentVulnerabilities());
    }
}
