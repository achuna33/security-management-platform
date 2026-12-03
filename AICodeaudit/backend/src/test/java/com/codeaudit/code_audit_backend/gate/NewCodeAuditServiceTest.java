package com.codeaudit.code_audit_backend.gate;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.finding.FindingDiffService;
import com.codeaudit.code_audit_backend.finding.FindingTriageService;
import com.codeaudit.code_audit_backend.gate.dto.GateEvaluateRequest;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class NewCodeAuditServiceTest {

    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private FindingDiffService findingDiffService;
    @Mock
    private FindingTriageService findingTriageService;

    private NewCodeAuditService service;

    @BeforeEach
    void setUp() {
        service = new NewCodeAuditService(auditTaskRepository, findingDiffService, findingTriageService);
        lenient().when(findingTriageService.resolveEffectiveStatus(any(), any())).thenAnswer(inv -> {
            Object snapshot = inv.getArgument(1);
            return snapshot != null ? snapshot.toString() : "open";
        });
    }

    @Test
    void filterSastCandidates_fullMode_returnsAll() {
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setBaselineMode(NewCodeAuditService.MODE_FULL);

        VulnerabilityDTO added = vuln("added", "HIGH", "src/Main.java");
        VulnerabilityDTO unchanged = vuln("unchanged", "HIGH", "src/Old.java");

        List<VulnerabilityDTO> result = service.filterSastCandidates(
                42L, 100L, Arrays.asList(added, unchanged), policy, new GateEvaluateRequest());

        assertEquals(2, result.size());
    }

    @Test
    void filterSastCandidates_diffAdded_onlyReturnsAdded() {
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setBaselineMode(NewCodeAuditService.MODE_DIFF_ADDED);

        AuditTask baseline = task(90L, 42L);
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                eq(42L), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN), eq(100L)))
                .thenReturn(Optional.of(baseline));

        VulnerabilityDTO added = vuln("added", "HIGH", "src/New.java");
        VulnerabilityDTO unchanged = vuln("unchanged", "HIGH", "src/Old.java");

        List<VulnerabilityDTO> result = service.filterSastCandidates(
                42L, 100L, Arrays.asList(added, unchanged), policy, new GateEvaluateRequest());

        assertEquals(1, result.size());
        assertEquals("added", result.get(0).getDiffStatus());
    }

    @Test
    void filterSastCandidates_changedFiles_onlyMatchesChangedPaths() {
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setBaselineMode(NewCodeAuditService.MODE_FULL);

        GateEvaluateRequest request = new GateEvaluateRequest();
        request.setChangedFiles(Collections.singletonList("src/New.java"));

        VulnerabilityDTO inScope = vuln("added", "HIGH", "BOOT-INF/classes/src/New.java");
        VulnerabilityDTO outOfScope = vuln("added", "HIGH", "src/Other.java");

        List<VulnerabilityDTO> result = service.filterSastCandidates(
                42L, 100L, Arrays.asList(inScope, outOfScope), policy, request);

        assertEquals(1, result.size());
        assertTrue(result.get(0).getFile().contains("New.java"));
    }

    @Test
    void filterSastCandidates_excludesSuppressedFromBaseline() {
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setBaselineMode(NewCodeAuditService.MODE_DIFF_ADDED);
        policy.setExcludeSuppressedFromBaseline(true);

        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                eq(42L), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN), eq(100L)))
                .thenReturn(Optional.of(task(90L, 42L)));

        VulnerabilityDTO suppressed = vuln("added", "HIGH", "src/New.java");
        suppressed.setFindingId(1L);
        suppressed.setStatus("false_positive");
        when(findingTriageService.resolveEffectiveStatus(1L, "false_positive"))
                .thenReturn("false_positive");

        List<VulnerabilityDTO> result = service.filterSastCandidates(
                42L, 100L, Collections.singletonList(suppressed), policy, new GateEvaluateRequest());

        assertTrue(result.isEmpty());
    }

    @Test
    void filterSastCandidates_structuredDiffSeparatesComparisonAndLifecycle() {
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                eq(42L), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN), eq(100L)))
                .thenReturn(Optional.of(task(90L, 42L)));

        Map<String, Object> regression = new HashMap<String, Object>();
        regression.put("fingerprint", "fp-regression");
        regression.put("comparisonStatus", "added");
        regression.put("lifecycleStatus", "regressed");
        Map<String, Object> diff = new HashMap<String, Object>();
        diff.put("changes", Collections.singletonList(regression));
        when(findingDiffService.diff(42L, 90L, 100L)).thenReturn(diff);

        VulnerabilityDTO candidate = vuln("unchanged", "HIGH", "src/New.java");
        candidate.setFingerprint("fp-regression");

        GatePolicyConfig addedOnly = GatePolicyConfig.defaultPolicy();
        addedOnly.setBaselineMode(NewCodeAuditService.MODE_DIFF_ADDED);
        List<VulnerabilityDTO> addedOnlyResult = service.filterSastCandidates(
                42L, 100L, Collections.singletonList(candidate), addedOnly, new GateEvaluateRequest());

        GatePolicyConfig addedAndRegressed = GatePolicyConfig.defaultPolicy();
        addedAndRegressed.setBaselineMode(NewCodeAuditService.MODE_DIFF_ADDED_REGRESSED);
        List<VulnerabilityDTO> addedAndRegressedResult = service.filterSastCandidates(
                42L, 100L, Collections.singletonList(candidate), addedAndRegressed, new GateEvaluateRequest());

        assertTrue(addedOnlyResult.isEmpty());
        assertEquals(1, addedAndRegressedResult.size());
    }

    @Test
    void baseline_resolvesToPreviousFormalScanOfSameEngine() {
        // 对话 SCA 快照的 engine 就是项目引擎：不过滤任务类型时会把它选为基线，
        // 目标任务的全部 SAST 行都会被算成新增
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setBaselineMode(NewCodeAuditService.MODE_DIFF_ADDED);
        AuditTask target = task(100L, 42L);
        target.setEngine("java-deep");
        when(auditTaskRepository.findById(100L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                eq(42L), any(), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN), eq(100L)))
                .thenReturn(Optional.of(task(90L, 42L)));

        Long baseline = service.resolveBaselineTaskId(42L, 100L, policy, new GateEvaluateRequest());

        assertEquals(Long.valueOf(90L), baseline);
        verify(auditTaskRepository, never()).findTopByProjectIdAndStatusAndTaskKindAndIdLessThanOrderByIdDesc(
                any(), any(), any(), any());
    }

    @Test
    void baselineByRevision_skipsChatSnapshot() {
        GatePolicyConfig policy = GatePolicyConfig.defaultPolicy();
        policy.setBaselineRevision("abc123");
        AuditTask target = task(100L, 42L);
        target.setEngine("java-deep");
        AuditTask snapshot = task(95L, 42L);
        snapshot.setTaskKind(AuditTask.TaskKind.CHAT_SNAPSHOT);
        when(auditTaskRepository.findById(100L)).thenReturn(Optional.of(target));
        when(auditTaskRepository.findTopByProjectIdAndRevisionAndEngineAndStatusOrderByIdDesc(
                eq(42L), eq("abc123"), any(), eq(AuditTask.TaskStatus.success)))
                .thenReturn(Optional.of(snapshot));

        assertNull(service.resolveBaselineTaskId(42L, 100L, policy, new GateEvaluateRequest()));
    }

    private VulnerabilityDTO vuln(String diffStatus, String severity, String file) {
        VulnerabilityDTO dto = new VulnerabilityDTO();
        dto.setDiffStatus(diffStatus);
        dto.setSeverity(severity);
        dto.setFile(file);
        dto.setStatus("open");
        return dto;
    }

    private AuditTask task(Long id, Long projectId) {
        Project project = new Project();
        project.setId(projectId);
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project);
        task.setStatus(AuditTask.TaskStatus.success);
        return task;
    }
}
