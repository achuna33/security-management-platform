package com.codeaudit.code_audit_backend.gate;

import com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateRequest;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 新增代码审计策略：基于扫描 diff 与可选变更文件列表，过滤出「本次应审计/应阻断」的漏洞子集。
 */
@Service
@RequiredArgsConstructor
public class NewCodeAuditService {

    public static final String MODE_FULL = "full";
    public static final String MODE_DIFF_ADDED = "diff_added";
    public static final String MODE_DIFF_ADDED_REGRESSED = "diff_added_regressed";

    private final AuditTaskRepository auditTaskRepository;
    private final FindingDiffService findingDiffService;
    private final FindingTriageService findingTriageService;

    public boolean isNewCodeMode(GatePolicyConfig policy) {
        String mode = normalizeMode(policy != null ? policy.getBaselineMode() : null);
        return !MODE_FULL.equals(mode);
    }

    public Long resolveBaselineTaskId(Long projectId, Long targetTaskId, GatePolicyConfig policy,
                                      GateEvaluateRequest request) {
        if (request != null && request.getBaseTaskId() != null) {
            return request.getBaseTaskId();
        }
        AuditTask target = targetTaskId != null ? auditTaskRepository.findById(targetTaskId).orElse(null) : null;
        String engine = target != null && StringUtils.hasText(target.getEngine())
                ? AnalysisEngineCodes.normalize(target.getEngine())
                : null;
        if (policy != null && StringUtils.hasText(policy.getBaselineRevision())) {
            // 同一 revision 的最新成功任务，限同引擎；对话 SCA 快照只有组件数据，不能作基线
            java.util.Optional<AuditTask> baseline = StringUtils.hasText(engine)
                    ? auditTaskRepository.findTopByProjectIdAndRevisionAndEngineAndStatusOrderByIdDesc(
                            projectId, policy.getBaselineRevision().trim(), engine, AuditTask.TaskStatus.success)
                    : auditTaskRepository.findTopByProjectIdAndRevisionAndStatusOrderByIdDesc(
                            projectId, policy.getBaselineRevision().trim(), AuditTask.TaskStatus.success);
            return baseline
                    .filter(task -> task.getTaskKind() != AuditTask.TaskKind.CHAT_SNAPSHOT)
                    .map(AuditTask::getId)
                    .orElse(null);
        }
        if (isNewCodeMode(policy)) {
            // 上一个可比任务 = 同引擎的正式扫描。此前这里既不过滤引擎也不过滤任务类型：
            // 引擎不一致时 FindingDiffService.diff 抛 400 被静默吞掉，门禁悄悄退回只看快照
            // diffStatus 的口径；对话快照作基线则把全部 SAST 发现算成新增
            return previousFormalScan(projectId, engine, targetTaskId)
                    .map(AuditTask::getId)
                    .orElse(null);
        }
        return null;
    }

    private java.util.Optional<AuditTask> previousFormalScan(Long projectId, String engine, Long targetTaskId) {
        if (StringUtils.hasText(engine)) {
            try {
                return auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                        projectId, engine, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, targetTaskId);
            } catch (Exception ex) {
                // 该查询 FORCE INDEX：索引缺失的环境回退到不限引擎的正式扫描口径
                return auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                        projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, targetTaskId);
            }
        }
        return auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                projectId, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN, targetTaskId);
    }

    public List<VulnerabilityDTO> filterSastCandidates(Long projectId,
                                                     Long targetTaskId,
                                                     List<VulnerabilityDTO> candidates,
                                                     GatePolicyConfig policy,
                                                     GateEvaluateRequest request) {
        if (candidates == null || candidates.isEmpty()) {
            return candidates;
        }
        String mode = normalizeMode(policy != null ? policy.getBaselineMode() : null);
        if (MODE_FULL.equals(mode)) {
            return filterByChangedFiles(candidates, request);
        }

        Long baselineTaskId = resolveBaselineTaskId(projectId, targetTaskId, policy, request);
        Set<String> allowedDiffStatuses = allowedDiffStatuses(mode);
        Set<String> addedFingerprints = loadAddedFingerprints(projectId, baselineTaskId, targetTaskId, mode);

        List<VulnerabilityDTO> filtered = new ArrayList<VulnerabilityDTO>();
        for (VulnerabilityDTO vuln : candidates) {
            if (!matchesDiffScope(vuln.getDiffStatus(), vuln.getFingerprint(), allowedDiffStatuses, addedFingerprints)) {
                continue;
            }
            if (isSuppressedFromBaseline(vuln.getFindingId(), vuln.getStatus(), vuln.getDiffStatus(), policy)) {
                continue;
            }
            if (!matchesChangedFile(vuln.getFile(), request)) {
                continue;
            }
            filtered.add(vuln);
        }
        return filtered;
    }

    public List<ComponentVulnerability> filterScaCandidates(Long projectId,
                                                          Long targetTaskId,
                                                          List<ComponentVulnerability> candidates,
                                                          GatePolicyConfig policy,
                                                          GateEvaluateRequest request) {
        if (candidates == null || candidates.isEmpty()) {
            return candidates;
        }
        String mode = normalizeMode(policy != null ? policy.getBaselineMode() : null);
        if (MODE_FULL.equals(mode)) {
            return candidates;
        }

        Long baselineTaskId = resolveBaselineTaskId(projectId, targetTaskId, policy, request);
        Set<String> allowedDiffStatuses = allowedDiffStatuses(mode);
        Set<String> addedFingerprints = loadAddedFingerprints(projectId, baselineTaskId, targetTaskId, mode);

        List<ComponentVulnerability> filtered = new ArrayList<ComponentVulnerability>();
        for (ComponentVulnerability vuln : candidates) {
            if (!matchesDiffScope(vuln.getDiffStatus(), null, allowedDiffStatuses, addedFingerprints)) {
                continue;
            }
            if (isSuppressedFromBaseline(vuln.getFindingId(), vuln.getStatus(), vuln.getDiffStatus(), policy)) {
                continue;
            }
            filtered.add(vuln);
        }
        return filtered;
    }

    private List<VulnerabilityDTO> filterByChangedFiles(List<VulnerabilityDTO> candidates,
                                                        GateEvaluateRequest request) {
        if (request == null || request.getChangedFiles() == null || request.getChangedFiles().isEmpty()) {
            return candidates;
        }
        List<VulnerabilityDTO> filtered = new ArrayList<VulnerabilityDTO>();
        for (VulnerabilityDTO vuln : candidates) {
            if (matchesChangedFile(vuln.getFile(), request)) {
                filtered.add(vuln);
            }
        }
        return filtered;
    }

    private boolean matchesDiffScope(String diffStatus,
                                     String fingerprint,
                                     Set<String> allowedDiffStatuses,
                                     Set<String> addedFingerprints) {
        String normalized = normalizeDiffStatus(diffStatus);
        if (StringUtils.hasText(normalized) && allowedDiffStatuses.contains(normalized)) {
            return true;
        }
        return StringUtils.hasText(fingerprint) && addedFingerprints.contains(fingerprint);
    }

    private Set<String> allowedDiffStatuses(String mode) {
        Set<String> statuses = new HashSet<String>();
        statuses.add("added");
        if (MODE_DIFF_ADDED_REGRESSED.equals(mode)) {
            statuses.add("regressed");
        }
        return statuses;
    }

    private Set<String> loadAddedFingerprints(Long projectId, Long baselineTaskId, Long targetTaskId,
                                              String mode) {
        Set<String> fingerprints = new HashSet<String>();
        if (baselineTaskId == null || targetTaskId == null) {
            return fingerprints;
        }
        try {
            Map<String, Object> diff = findingDiffService.diff(projectId, baselineTaskId, targetTaskId);
            if (collectStructuredFingerprints(diff.get("changes"), fingerprints, mode)) {
                return fingerprints;
            }
            collectFingerprints(diff.get("added"), fingerprints);
            if (MODE_DIFF_ADDED_REGRESSED.equals(mode)) {
                collectFingerprints(diff.get("regressed"), fingerprints);
            }
        } catch (Exception ignored) {
            // diffStatus on snapshot rows is authoritative when diff API unavailable
        }
        return fingerprints;
    }

    @SuppressWarnings("unchecked")
    private boolean collectStructuredFingerprints(Object rows,
                                                  Set<String> fingerprints,
                                                  String mode) {
        if (!(rows instanceof List)) {
            return false;
        }
        for (Object row : (List<?>) rows) {
            if (!(row instanceof Map)) {
                continue;
            }
            Map<String, Object> change = (Map<String, Object>) row;
            String comparisonStatus = normalizeDiffStatus(stringValue(change.get("comparisonStatus")));
            String lifecycleStatus = normalizeDiffStatus(stringValue(change.get("lifecycleStatus")));
            boolean comparisonAdded = "added".equals(comparisonStatus);
            boolean regressed = "regressed".equals(lifecycleStatus);
            boolean included = MODE_DIFF_ADDED_REGRESSED.equals(mode)
                    ? comparisonAdded || regressed
                    : comparisonAdded && !regressed;
            if (included) {
                collectFingerprint(change, fingerprints);
            }
        }
        return true;
    }

    @SuppressWarnings("unchecked")
    private void collectFingerprints(Object rows, Set<String> fingerprints) {
        if (!(rows instanceof List)) {
            return;
        }
        for (Object row : (List<?>) rows) {
            if (row instanceof Map) {
                Object fp = ((Map<String, Object>) row).get("fingerprint");
                if (fp != null && StringUtils.hasText(fp.toString())) {
                    fingerprints.add(fp.toString().trim());
                }
            }
        }
    }

    private void collectFingerprint(Map<String, Object> row, Set<String> fingerprints) {
        Object fp = row.get("fingerprint");
        if (fp != null && StringUtils.hasText(fp.toString())) {
            fingerprints.add(fp.toString().trim());
        }
    }

    private boolean isSuppressedFromBaseline(Long findingId,
                                             String snapshotStatus,
                                             String diffStatus,
                                             GatePolicyConfig policy) {
        if (policy == null || !Boolean.TRUE.equals(policy.getExcludeSuppressedFromBaseline())) {
            return false;
        }
        if ("regressed".equalsIgnoreCase(normalizeDiffStatus(diffStatus))) {
            return false;
        }
        String effective = findingTriageService.resolveEffectiveStatus(findingId, snapshotStatus);
        if (!StringUtils.hasText(effective)) {
            return false;
        }
        String normalized = effective.trim().toLowerCase(Locale.ROOT);
        return FindingStatus.FALSE_POSITIVE.getValue().equals(normalized)
                || FindingStatus.RISK_ACCEPTED.getValue().equals(normalized)
                || FindingStatus.IGNORED.getValue().equals(normalized);
    }

    private boolean matchesChangedFile(String vulnFile, GateEvaluateRequest request) {
        if (request == null || request.getChangedFiles() == null || request.getChangedFiles().isEmpty()) {
            return true;
        }
        String normalizedVulnFile = normalizePath(vulnFile);
        if (!StringUtils.hasText(normalizedVulnFile)) {
            return false;
        }
        for (String changed : request.getChangedFiles()) {
            String normalizedChanged = normalizePath(changed);
            if (!StringUtils.hasText(normalizedChanged)) {
                continue;
            }
            if (normalizedVulnFile.equals(normalizedChanged)
                    || normalizedVulnFile.endsWith("/" + normalizedChanged)
                    || normalizedChanged.endsWith("/" + normalizedVulnFile)) {
                return true;
            }
        }
        return false;
    }

    private String normalizePath(String file) {
        if (!StringUtils.hasText(file)) {
            return "";
        }
        String path = file.trim().replace('\\', '/');
        if (path.startsWith("BOOT-INF/classes/")) {
            path = path.substring("BOOT-INF/classes/".length());
        }
        if (path.startsWith("WEB-INF/classes/")) {
            path = path.substring("WEB-INF/classes/".length());
        }
        while (path.startsWith("./")) {
            path = path.substring(2);
        }
        return path;
    }

    private String normalizeMode(String mode) {
        if (!StringUtils.hasText(mode)) {
            return MODE_FULL;
        }
        String normalized = mode.trim().toLowerCase(Locale.ROOT);
        if (MODE_DIFF_ADDED.equals(normalized) || MODE_DIFF_ADDED_REGRESSED.equals(normalized)) {
            return normalized;
        }
        return MODE_FULL;
    }

    private String normalizeDiffStatus(String diffStatus) {
        return diffStatus == null ? "" : diffStatus.trim().toLowerCase(Locale.ROOT);
    }

    private String stringValue(Object value) {
        return value == null ? "" : String.valueOf(value);
    }
}
