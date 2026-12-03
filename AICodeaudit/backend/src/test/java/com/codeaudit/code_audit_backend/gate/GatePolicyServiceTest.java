package com.codeaudit.code_audit_backend.gate;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateRequest;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateResponse;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.codeaudit.code_audit_backend.webhook.ScanTaskWebhookNotifier;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class GatePolicyServiceTest {

    @Mock
    private GatePolicyRepository gatePolicyRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private ComponentGateEvaluator componentGateEvaluator;
    @Mock
    private FindingTriageService findingTriageService;
    @Mock
    private NewCodeAuditService newCodeAuditService;
    @Mock
    private ScanTaskWebhookNotifier scanTaskWebhookNotifier;

    private GatePolicyService gatePolicyService;

    @BeforeEach
    void setUp() {
        gatePolicyService = new GatePolicyService(
                gatePolicyRepository,
                auditTaskRepository,
                vulnerabilityService,
                componentGateEvaluator,
                findingTriageService,
                newCodeAuditService,
                new ObjectMapper(),
                scanTaskWebhookNotifier);
        lenient().when(findingTriageService.resolveEffectiveStatus(any(), any())).thenAnswer(inv -> {
            Object snapshot = inv.getArgument(1);
            return snapshot != null ? snapshot.toString() : "open";
        });
        lenient().when(newCodeAuditService.filterSastCandidates(any(), any(), any(), any(), any()))
                .thenAnswer(inv -> inv.getArgument(2));
        lenient().when(newCodeAuditService.filterScaCandidates(any(), any(), any(), any(), any()))
                .thenAnswer(inv -> inv.getArgument(2));
    }

    @Test
    void evaluate_shouldPassWhenNoBlockingVulnerabilities() {
        AuditTask task = successTask(1001L, 42L, "abc123");
        when(auditTaskRepository.findById(1001L)).thenReturn(Optional.of(task));
        when(vulnerabilityService.getVulnerabilitiesByFilter(42L, 1001L, null, null))
                .thenReturn(Collections.singletonList(mediumOpenVuln()));
        when(componentGateEvaluator.loadGateCandidates(1001L, GatePolicyConfig.defaultPolicy()))
                .thenReturn(Collections.emptyList());

        GateEvaluateRequest request = new GateEvaluateRequest();
        request.setTaskId(1001L);

        GateEvaluateResponse response = gatePolicyService.evaluate(42L, request);
        assertTrue(response.isPassed());
        verifyNoInteractions(scanTaskWebhookNotifier);
    }

    @Test
    void evaluate_shouldFailWhenHighVulnerabilityExists() {
        AuditTask task = successTask(1002L, 42L, "def456");
        when(auditTaskRepository.findById(1002L)).thenReturn(Optional.of(task));
        when(vulnerabilityService.getVulnerabilitiesByFilter(42L, 1002L, null, null))
                .thenReturn(Arrays.asList(highOpenVuln(), mediumOpenVuln()));
        when(componentGateEvaluator.loadGateCandidates(1002L, GatePolicyConfig.defaultPolicy()))
                .thenReturn(Collections.emptyList());

        GateEvaluateRequest request = new GateEvaluateRequest();
        request.setTaskId(1002L);

        GateEvaluateResponse response = gatePolicyService.evaluate(42L, request);
        assertFalse(response.isPassed());
    }

    @Test
    void evaluate_shouldIgnoreHighCandidateAndOnlyGateProvenFindings() {
        AuditTask task = successTask(1005L, 42L, "candidate-sha");
        when(auditTaskRepository.findById(1005L)).thenReturn(Optional.of(task));
        VulnerabilityDTO candidate = highOpenVuln();
        candidate.setProofStatus("CANDIDATE");
        candidate.setHit(null);
        when(vulnerabilityService.getVulnerabilitiesByFilter(42L, 1005L, null, null))
                .thenReturn(Collections.singletonList(candidate));
        when(componentGateEvaluator.loadGateCandidates(1005L, GatePolicyConfig.defaultPolicy()))
                .thenReturn(Collections.emptyList());

        GateEvaluateRequest request = new GateEvaluateRequest();
        request.setTaskId(1005L);

        GateEvaluateResponse response = gatePolicyService.evaluate(42L, request);
        assertTrue(response.isPassed());
        assertEquals(0, response.getSummary().getHigh());
    }

    @Test
    void evaluate_shouldFailWhenComponentHighExists() {
        AuditTask task = successTask(1003L, 42L, "ghi789");
        when(auditTaskRepository.findById(1003L)).thenReturn(Optional.of(task));
        when(vulnerabilityService.getVulnerabilitiesByFilter(42L, 1003L, null, null))
                .thenReturn(Collections.emptyList());

        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setIncludeComponentVulns(true);
        policy.setMaxComponentHigh(0);

        ComponentVulnerability componentHigh = new ComponentVulnerability();
        componentHigh.setId(99L);
        componentHigh.setVulnId("CVE-2021-44228");
        componentHigh.setSeverity("HIGH");
        componentHigh.setStatus("open");
        componentHigh.setMatchConfidence("high");
        when(componentGateEvaluator.loadGateCandidates(1003L, policy))
                .thenReturn(Collections.singletonList(componentHigh));

        GateEvaluateRequest request = new GateEvaluateRequest();
        request.setTaskId(1003L);
        request.setPolicy(policy);

        GateEvaluateResponse response = gatePolicyService.evaluate(42L, request);
        assertFalse(response.isPassed());
        assertEquals(1, response.getSummary().getComponentHigh().intValue());
    }

    @Test
    void evaluate_diffAddedMode_shouldOnlyBlockNewHigh() {
        AuditTask task = successTask(1004L, 42L, "new-sha");
        when(auditTaskRepository.findById(1004L)).thenReturn(Optional.of(task));

        VulnerabilityDTO legacyHigh = highOpenVuln();
        legacyHigh.setDiffStatus("unchanged");
        VulnerabilityDTO newHigh = highOpenVuln();
        newHigh.setId(3L);
        newHigh.setDiffStatus("added");
        newHigh.setFile("NewFeature.java");

        when(vulnerabilityService.getVulnerabilitiesByFilter(42L, 1004L, null, null))
                .thenReturn(Arrays.asList(legacyHigh, newHigh));
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setBaselineMode(NewCodeAuditService.MODE_DIFF_ADDED);
        when(componentGateEvaluator.loadGateCandidates(1004L, policy))
                .thenReturn(Collections.emptyList());

        GateEvaluateRequest request = new GateEvaluateRequest();
        request.setTaskId(1004L);
        request.setPolicy(policy);

        when(newCodeAuditService.filterSastCandidates(eq(42L), eq(1004L), any(), eq(policy), eq(request)))
                .thenReturn(Collections.singletonList(newHigh));
        when(newCodeAuditService.filterScaCandidates(eq(42L), eq(1004L), any(), eq(policy), eq(request)))
                .thenReturn(Collections.emptyList());

        GateEvaluateResponse response = gatePolicyService.evaluate(42L, request);
        assertFalse(response.isPassed());
        assertEquals(1, response.getSummary().getHigh());
    }

    @Test
    void evaluate_unverifiedFixedCountsOnlyWhenPolicyOptsIn() {
        // 疑似已修复 = 修复未经确认。默认保持既有口径（不阻断）；打开开关后按 open 计入
        AuditTask task = successTask(1010L, 42L, "unverified-sha");
        when(auditTaskRepository.findById(1010L)).thenReturn(Optional.of(task));
        when(vulnerabilityService.getVulnerabilitiesByFilter(42L, 1010L, null, null))
                .thenReturn(Collections.singletonList(highOpenVuln()));
        when(findingTriageService.resolveEffectiveStatus(any(), any())).thenReturn("fixed_candidate");

        GateEvaluateRequest byDefault = new GateEvaluateRequest();
        byDefault.setTaskId(1010L);
        assertTrue(gatePolicyService.evaluate(42L, byDefault).isPassed(), "默认不改变现有门禁行为");

        GatePolicyConfig optIn = GatePolicyConfig.defaultPolicy();
        optIn.setBlockUnverifiedFixed(true);
        GateEvaluateRequest request = new GateEvaluateRequest();
        request.setTaskId(1010L);
        request.setPolicy(optIn);

        GateEvaluateResponse response = gatePolicyService.evaluate(42L, request);

        assertFalse(response.isPassed(), "未确认的修复不能让漏洞从门禁里消失");
        assertEquals(1, response.getSummary().getHigh());
    }

    private AuditTask successTask(Long id, Long projectId, String revision) {
        Project project = new Project();
        project.setId(projectId);
        project.setName("demo");

        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project);
        task.setRevision(revision);
        task.setStatus(AuditTask.TaskStatus.success);
        return task;
    }

    private VulnerabilityDTO highOpenVuln() {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setId(1L);
        dto.setSeverity("HIGH");
        dto.setStatus("open");
        dto.setType("injection");
        dto.setFile("Main.java");
        dto.setLine("10");
        dto.setName("SQL Injection");
        dto.setHit(Boolean.TRUE);
        dto.setProofStatus("PROVEN");
        return dto;
    }

    private VulnerabilityDTO mediumOpenVuln() {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setId(2L);
        dto.setSeverity("MEDIUM");
        dto.setStatus("open");
        dto.setType("xss");
        dto.setFile("View.java");
        dto.setLine("20");
        dto.setName("XSS");
        dto.setHit(Boolean.TRUE);
        dto.setProofStatus("PROVEN");
        return dto;
    }
}
