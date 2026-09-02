package com.codeaudit.code_audit_backend.gate;

import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ComponentGateEvaluatorTest {

    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private FindingTriageService findingTriageService;

    private ComponentGateEvaluator evaluator;

    @BeforeEach
    void setUp() {
        evaluator = new ComponentGateEvaluator(componentVulnerabilityRepository, findingTriageService);
        lenient().when(findingTriageService.resolveEffectiveStatus(any(), any())).thenAnswer(inv -> {
            Object snapshot = inv.getArgument(1);
            return snapshot != null ? snapshot.toString() : "open";
        });
    }

    @Test
    void loadGateCandidates_filtersLowMatchConfidenceAndResolution() {
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setIncludeComponentVulns(true);

        ComponentVulnerability high = componentVuln("CRITICAL", "high", "high", "open");
        ComponentVulnerability lowMatch = componentVuln("HIGH", "low", "high", "open");
        ComponentVulnerability lowResolution = componentVuln("HIGH", "high", "low", "open");
        ComponentVulnerability ignored = componentVuln("HIGH", "high", "high", "ignored");

        when(componentVulnerabilityRepository.findByAuditTaskId(9L))
                .thenReturn(Arrays.asList(high, lowMatch, lowResolution, ignored));

        List<ComponentVulnerability> result = evaluator.loadGateCandidates(9L, policy);
        assertEquals(1, result.size());
        assertEquals(high.getId(), result.get(0).getId());
    }

    @Test
    void loadGateCandidates_returnsEmptyWhenDisabled() {
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setIncludeComponentVulns(false);
        List<ComponentVulnerability> result = evaluator.loadGateCandidates(9L, policy);
        assertEquals(0, result.size());
    }

    private ComponentVulnerability componentVuln(
            String severity, String matchConfidence, String resolutionConfidence, String status) {
        ProjectComponent component = new ProjectComponent();
        component.setPackageName("org.example:demo");
        component.setVersion("1.0.0");
        component.setResolutionConfidence(resolutionConfidence);

        ComponentVulnerability vuln = new ComponentVulnerability();
        vuln.setId((long) (severity + matchConfidence + status).hashCode());
        vuln.setSeverity(severity);
        vuln.setMatchConfidence(matchConfidence);
        vuln.setStatus(status);
        vuln.setComponent(component);
        vuln.setVulnId("CVE-TEST");
        return vuln;
    }
}
