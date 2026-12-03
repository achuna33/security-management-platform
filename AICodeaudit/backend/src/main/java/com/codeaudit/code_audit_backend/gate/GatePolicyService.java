package com.codeaudit.code_audit_backend.gate;

import com.codeaudit.code_audit_backend.analysis.FindingVerdict;
import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.gate.dto.GateBlockingComponentVulnerability;
import com.codeaudit.code_audit_backend.gate.dto.GateBlockingVulnerability;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateRequest;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateResponse;
import com.codeaudit.code_audit_backend.gate.dto.GateSummary;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.webhook.ScanTaskWebhookNotifier;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Lazy;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class GatePolicyService {

    private final GatePolicyRepository gatePolicyRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final VulnerabilityService vulnerabilityService;
    private final ComponentGateEvaluator componentGateEvaluator;
    private final FindingTriageService findingTriageService;
    private final NewCodeAuditService newCodeAuditService;
    private final ObjectMapper objectMapper;
    @Lazy
    private final ScanTaskWebhookNotifier scanTaskWebhookNotifier;

    public GatePolicyConfig getProjectPolicy(Long projectId) {
        return gatePolicyRepository.findByProjectId(projectId)
                .map(row -> parsePolicy(row.getConfigJson()))
                .orElse(GatePolicyConfig.defaultPolicy());
    }

    @Transactional
    public GatePolicyConfig saveProjectPolicy(Long projectId, GatePolicyConfig config) {
        GatePolicyConfig normalized = normalizePolicy(config);
        GatePolicy row = gatePolicyRepository.findByProjectId(projectId).orElse(new GatePolicy());
        row.setProjectId(projectId);
        try {
            row.setConfigJson(objectMapper.writeValueAsString(normalized));
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("保存门禁策略失败", e);
        }
        gatePolicyRepository.save(row);
        return normalized;
    }

    public GateEvaluateResponse evaluate(Long projectId, GateEvaluateRequest request) {
        if (request == null) {
            throw new GateEvaluationException(400, "请求体不能为空");
        }
        if (request.getTaskId() == null && !StringUtils.hasText(request.getRevision())) {
            throw new GateEvaluationException(400, "taskId 与 revision 至少提供一个");
        }

        AuditTask task = resolveTask(projectId, request.getTaskId(), request.getRevision());
        if (task.getStatus() != AuditTask.TaskStatus.success) {
            throw new GateEvaluationException(409, "任务尚未成功完成，当前状态: " + task.getStatus());
        }

        GatePolicyConfig policy = request.getPolicy() != null
                ? normalizePolicy(request.getPolicy())
                : getProjectPolicy(projectId);

        List<VulnerabilityDTO> vulnerabilities = vulnerabilityService.getVulnerabilitiesByFilter(
                projectId, task.getId(), null, null);
        List<VulnerabilityDTO> candidates = filterCandidates(vulnerabilities, policy);
        candidates = newCodeAuditService.filterSastCandidates(
                projectId, task.getId(), candidates, policy, request);

        int critical = countSeverity(candidates, "CRITICAL");
        int high = countSeverity(candidates, "HIGH");
        int medium = countSeverity(candidates, "MEDIUM");
        int low = countSeverity(candidates, "LOW");

        List<GateBlockingVulnerability> blocking = collectBlocking(candidates, policy);

        List<ComponentVulnerability> componentCandidates = componentGateEvaluator.loadGateCandidates(
                task.getId(), policy);
        componentCandidates = newCodeAuditService.filterScaCandidates(
                projectId, task.getId(), componentCandidates, policy, request);
        int componentCritical = countComponentSeverity(componentCandidates, "CRITICAL");
        int componentHigh = countComponentSeverity(componentCandidates, "HIGH");
        int componentMedium = countComponentSeverity(componentCandidates, "MEDIUM");
        int componentLow = countComponentSeverity(componentCandidates, "LOW");
        List<GateBlockingComponentVulnerability> componentBlocking = collectComponentBlocking(
                componentCandidates, policy);

        boolean passed = blocking.isEmpty()
                && componentBlocking.isEmpty()
                && !exceedsThreshold(critical, policy.getMaxCritical())
                && !exceedsThreshold(high, policy.getMaxHigh())
                && !exceedsThreshold(medium, policy.getMaxMedium())
                && !exceedsThreshold(low, policy.getMaxLow())
                && !exceedsThreshold(componentCritical, policy.getMaxComponentCritical())
                && !exceedsThreshold(componentHigh, policy.getMaxComponentHigh())
                && !exceedsThreshold(componentMedium, policy.getMaxComponentMedium())
                && !exceedsThreshold(componentLow, policy.getMaxComponentLow());

        GateSummary summary = GateSummary.builder()
                .critical(critical)
                .high(high)
                .medium(medium)
                .low(low)
                .blocking(blocking.size())
                .componentCritical(componentCritical)
                .componentHigh(componentHigh)
                .componentMedium(componentMedium)
                .componentLow(componentLow)
                .componentBlocking(componentBlocking.size())
                .build();

        GateEvaluateResponse response = GateEvaluateResponse.builder()
                .passed(passed)
                .taskId(task.getId())
                .revision(task.getRevision())
                .summary(summary)
                .blocking(passed ? new ArrayList<GateBlockingVulnerability>() : blocking)
                .componentBlocking(passed ? new ArrayList<GateBlockingComponentVulnerability>() : componentBlocking)
                .reportUrl("/defect-audit?projectId=" + projectId + "&taskId=" + task.getId())
                .evaluatedAt(Instant.now())
                .build();

        if (!passed) {
            scanTaskWebhookNotifier.onGateThresholdExceeded(task, response);
        }
        return response;
    }

    private AuditTask resolveTask(Long projectId, Long taskId, String revision) {
        if (taskId != null) {
            AuditTask task = auditTaskRepository.findById(taskId)
                    .orElseThrow(() -> new GateEvaluationException(404, "任务不存在: " + taskId));
            if (task.getProject() == null || !projectId.equals(task.getProject().getId())) {
                throw new GateEvaluationException(404, "任务不属于该项目");
            }
            return task;
        }
        String normalizedRevision = revision.trim();
        return auditTaskRepository
                .findTopByProjectIdAndRevisionAndStatusOrderByIdDesc(
                        projectId, normalizedRevision, AuditTask.TaskStatus.success)
                .orElseThrow(() -> new GateEvaluationException(
                        404, "未找到 revision=" + normalizedRevision + " 的成功扫描任务"));
    }

    private List<VulnerabilityDTO> filterCandidates(List<VulnerabilityDTO> vulnerabilities, GatePolicyConfig policy) {
        Set<String> allowedStatuses = toUpperSet(policy.getAllowedStatuses());
        Set<String> ignoreTypes = toUpperSet(policy.getIgnoreTypes());
        List<VulnerabilityDTO> filtered = new ArrayList<VulnerabilityDTO>();
        for (VulnerabilityDTO vuln : vulnerabilities) {
            if (!allowedStatuses.isEmpty()) {
                String status = policy.gateStatusOf(normalize(findingTriageService.resolveEffectiveStatus(
                        vuln.getFindingId(), vuln.getStatus())));
                if (!allowedStatuses.contains(status)) {
                    continue;
                }
            }
            if (!ignoreTypes.isEmpty()) {
                String type = normalize(vuln.getType());
                if (ignoreTypes.contains(type)) {
                    continue;
                }
            }
            if (FindingVerdict.resolve(vuln.getProofStatus(), vuln.getHit()) != FindingVerdict.PROVEN) {
                continue;
            }
            filtered.add(vuln);
        }
        return filtered;
    }

    private List<GateBlockingVulnerability> collectBlocking(
            List<VulnerabilityDTO> candidates, GatePolicyConfig policy) {
        Set<String> blockSeverities = toUpperSet(policy.getBlockSeverities());
        List<GateBlockingVulnerability> blocking = new ArrayList<GateBlockingVulnerability>();
        for (VulnerabilityDTO vuln : candidates) {
            String severity = normalize(vuln.getSeverity());
            if (blockSeverities.contains(severity)) {
                blocking.add(GateBlockingVulnerability.builder()
                        .id(vuln.getId())
                        .severity(vuln.getSeverity())
                        .type(vuln.getType())
                        .file(vuln.getFile())
                        .line(vuln.getLine())
                        .name(vuln.getName())
                        .hit(vuln.getHit())
                        .proofStatus(vuln.getProofStatus())
                        .build());
            }
        }
        return blocking;
    }

    private List<GateBlockingComponentVulnerability> collectComponentBlocking(
            List<ComponentVulnerability> candidates, GatePolicyConfig policy) {
        Set<String> blockSeverities = toUpperSet(policy.getComponentBlockSeverities());
        List<GateBlockingComponentVulnerability> blocking = new ArrayList<GateBlockingComponentVulnerability>();
        for (ComponentVulnerability vuln : candidates) {
            String severity = normalize(vuln.getSeverity());
            if (!blockSeverities.contains(severity)) {
                continue;
            }
            ProjectComponent component = vuln.getComponent();
            blocking.add(GateBlockingComponentVulnerability.builder()
                    .id(vuln.getId())
                    .vulnId(vuln.getVulnId())
                    .severity(vuln.getSeverity())
                    .packageName(component != null ? component.getPackageName() : null)
                    .version(component != null ? component.getVersion() : null)
                    .ecosystem(component != null ? component.getEcosystem() : null)
                    .matchConfidence(vuln.getMatchConfidence())
                    .status(vuln.getStatus())
                    .build());
        }
        return blocking;
    }

    private int countComponentSeverity(List<ComponentVulnerability> candidates, String severity) {
        String target = normalize(severity);
        int count = 0;
        for (ComponentVulnerability vuln : candidates) {
            if (target.equals(normalize(vuln.getSeverity()))) {
                count++;
            }
        }
        return count;
    }

    private boolean exceedsThreshold(int count, Integer maxAllowed) {
        return maxAllowed != null && count > maxAllowed;
    }

    private int countSeverity(List<VulnerabilityDTO> candidates, String severity) {
        String target = normalize(severity);
        int count = 0;
        for (VulnerabilityDTO vuln : candidates) {
            if (target.equals(normalize(vuln.getSeverity()))) {
                count++;
            }
        }
        return count;
    }

    private GatePolicyConfig normalizePolicy(GatePolicyConfig config) {
        GatePolicyConfig normalized = config != null ? config : GatePolicyConfig.defaultPolicy();
        if (normalized.getBlockSeverities() == null) {
            normalized.setBlockSeverities(GatePolicyConfig.defaultPolicy().getBlockSeverities());
        }
        if (normalized.getAllowedStatuses() == null) {
            normalized.setAllowedStatuses(GatePolicyConfig.defaultPolicy().getAllowedStatuses());
        }
        if (normalized.getIgnoreTypes() == null) {
            normalized.setIgnoreTypes(new ArrayList<String>());
        }
        if (normalized.getRequireHit() == null) {
            normalized.setRequireHit(Boolean.FALSE);
        }
        if (normalized.getIncludeComponentVulns() == null) {
            normalized.setIncludeComponentVulns(GatePolicyConfig.defaultPolicy().getIncludeComponentVulns());
        }
        if (normalized.getComponentBlockSeverities() == null) {
            normalized.setComponentBlockSeverities(GatePolicyConfig.defaultPolicy().getComponentBlockSeverities());
        }
        if (normalized.getComponentAllowedStatuses() == null) {
            normalized.setComponentAllowedStatuses(GatePolicyConfig.defaultPolicy().getComponentAllowedStatuses());
        }
        if (normalized.getComponentMatchConfidences() == null) {
            normalized.setComponentMatchConfidences(GatePolicyConfig.defaultPolicy().getComponentMatchConfidences());
        }
        if (normalized.getExcludeLowResolutionConfidence() == null) {
            normalized.setExcludeLowResolutionConfidence(
                    GatePolicyConfig.defaultPolicy().getExcludeLowResolutionConfidence());
        }
        if (normalized.getRequireComponentReachable() == null) {
            normalized.setRequireComponentReachable(Boolean.FALSE);
        }
        if (!StringUtils.hasText(normalized.getBaselineMode())) {
            normalized.setBaselineMode(NewCodeAuditService.MODE_FULL);
        }
        if (normalized.getExcludeSuppressedFromBaseline() == null) {
            normalized.setExcludeSuppressedFromBaseline(Boolean.TRUE);
        }
        if (normalized.getBlockUnverifiedFixed() == null) {
            normalized.setBlockUnverifiedFixed(Boolean.FALSE);
        }
        return normalized;
    }

    private GatePolicyConfig parsePolicy(String json) {
        try {
            return normalizePolicy(objectMapper.readValue(json, GatePolicyConfig.class));
        } catch (Exception e) {
            return GatePolicyConfig.defaultPolicy();
        }
    }

    private Set<String> toUpperSet(List<String> values) {
        if (values == null || values.isEmpty()) {
            return new HashSet<String>();
        }
        return values.stream()
                .filter(StringUtils::hasText)
                .map(this::normalize)
                .collect(Collectors.toSet());
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toUpperCase(Locale.ROOT);
    }
}
