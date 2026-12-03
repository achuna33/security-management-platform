package com.codeaudit.code_audit_backend.gate;

import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class ComponentGateEvaluator {

    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final FindingTriageService findingTriageService;

    public List<ComponentVulnerability> loadGateCandidates(Long taskId, GatePolicyConfig policy) {
        if (taskId == null || !Boolean.TRUE.equals(policy.getIncludeComponentVulns())) {
            return new ArrayList<ComponentVulnerability>();
        }
        List<ComponentVulnerability> all = componentVulnerabilityRepository.findByAuditTaskId(taskId);
        Set<String> allowedStatuses = toUpperSet(policy.getComponentAllowedStatuses());
        Set<String> allowedMatchConfidence = toUpperSet(
                policy.getComponentMatchConfidences() != null
                        ? policy.getComponentMatchConfidences()
                        : Arrays.asList("HIGH", "MEDIUM"));
        boolean excludeLowResolution = policy.getExcludeLowResolutionConfidence() == null
                || Boolean.TRUE.equals(policy.getExcludeLowResolutionConfidence());

        List<ComponentVulnerability> filtered = new ArrayList<ComponentVulnerability>();
        for (ComponentVulnerability vuln : all) {
            if (!allowedStatuses.isEmpty()) {
                String status = policy.gateStatusOf(normalize(findingTriageService.resolveEffectiveStatus(
                        vuln.getFindingId(), vuln.getStatus())));
                if (!allowedStatuses.contains(status)) {
                    continue;
                }
            }
            String matchConfidence = normalize(vuln.getMatchConfidence());
            if (!allowedMatchConfidence.isEmpty() && !allowedMatchConfidence.contains(matchConfidence)) {
                continue;
            }
            if (excludeLowResolution && vuln.getComponent() != null) {
                String resolution = normalize(vuln.getComponent().getResolutionConfidence());
                if ("LOW".equals(resolution) || "UNRESOLVED".equals(resolution)) {
                    continue;
                }
            }
            if (Boolean.TRUE.equals(policy.getRequireComponentReachable())
                    && !Boolean.TRUE.equals(vuln.getReachable())) {
                continue;
            }
            filtered.add(vuln);
        }
        return filtered;
    }

    private Set<String> toUpperSet(List<String> values) {
        Set<String> set = new HashSet<String>();
        if (values == null) {
            return set;
        }
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                set.add(normalize(value));
            }
        }
        return set;
    }

    private String normalize(String value) {
        return value == null ? "" : value.trim().toUpperCase(Locale.ROOT);
    }
}
