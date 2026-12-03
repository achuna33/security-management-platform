package com.codeaudit.code_audit_backend.finding;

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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 缺席推断前的可比性守卫（TODO-235）：「这次没报出」只有在这次扫描本来能报出时才是修复的线索。
 */
@ExtendWith(MockitoExtension.class)
class FindingLifecycleGuardTest {

    @Mock
    private AuditTaskRepository auditTaskRepository;

    private FindingRegistryProperties properties;
    private FindingLifecycleGuard guard;

    @BeforeEach
    void setUp() {
        properties = new FindingRegistryProperties();
        guard = new FindingLifecycleGuard(properties, auditTaskRepository);
    }

    @Test
    void allowsWhenScanIsNewestWithSameScopeAndDifferentArtifact() {
        FindingLifecycleGuard.Verdict verdict = guard.evaluate(
                task(100L, "sha-b", "scope-1"), task(90L, "sha-a", "scope-1"), null);

        assertTrue(verdict.isAbsenceInferenceAllowed());
        assertTrue(verdict.getReasons().isEmpty());
    }

    @Test
    void blocksWhenScopeChangedSincePreviousComparableScan() {
        // 规则停用、黑名单调整后的第一轮：不报出不等于修复
        FindingLifecycleGuard.Verdict verdict = guard.evaluate(
                task(100L, "sha-b", "scope-2"), task(90L, "sha-a", "scope-1"), null);

        assertFalse(verdict.isAbsenceInferenceAllowed());
        assertEquals(Collections.singletonList(FindingLifecycleGuard.REASON_SCOPE_CHANGED), verdict.getReasons());
    }

    @Test
    void runtimeScopeFingerprintWinsOverPersistedOne() {
        // 任务入队后规则热更新：以运行时实际生效的为准
        FindingLifecycleGuard.Verdict verdict = guard.evaluate(
                task(100L, "sha-b", "scope-2"), task(90L, "sha-a", "scope-1"), "scope-1");

        assertTrue(verdict.isAbsenceInferenceAllowed());
    }

    @Test
    void blocksWhenArtifactIsIdentical() {
        // 同一份制品前后结果不一致 = 检测不稳定，不是修复
        FindingLifecycleGuard.Verdict verdict = guard.evaluate(
                task(100L, "SHA-A", "scope-1"), task(90L, "sha-a", "scope-1"), null);

        assertFalse(verdict.isAbsenceInferenceAllowed());
        assertEquals(Collections.singletonList(FindingLifecycleGuard.REASON_ARTIFACT_IDENTICAL), verdict.getReasons());
    }

    @Test
    void blocksWhenANewerSuccessfulScanExistsInSameBranchAndEngineFamily() {
        // 迟到的旧任务不得覆盖新版本的结论；内置引擎快慢档视为同族
        AuditTask current = task(100L, "sha-b", "scope-1");
        current.setEngine("INTERNAL_FAST");
        when(auditTaskRepository.existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameAndEngineIn(
                eq(7L), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN), eq(100L), eq("main"),
                eq(Arrays.asList(com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes.INTERNAL,
                        com.codeaudit.code_audit_backend.analysis.AnalysisEngineCodes.INTERNAL_FAST))))
                .thenReturn(true);

        FindingLifecycleGuard.Verdict verdict = guard.evaluate(current, task(90L, "sha-a", "scope-1"), null);

        assertFalse(verdict.isAbsenceInferenceAllowed());
        assertEquals(Collections.singletonList(FindingLifecycleGuard.REASON_NEWER_SCAN_EXISTS), verdict.getReasons());
    }

    @Test
    void tasksWithoutBranchUseTheirOwnTrack() {
        AuditTask current = task(100L, "sha-b", "scope-1");
        current.setBranchName(null);

        guard.evaluate(current, null, null);

        verify(auditTaskRepository).existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameIsNullAndEngineIn(
                eq(7L), eq(AuditTask.TaskStatus.success), eq(AuditTask.TaskKind.SCAN), eq(100L), anyCollection());
        verify(auditTaskRepository, never())
                .existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameAndEngineIn(
                        any(), any(), any(), any(), any(), anyCollection());
    }

    @Test
    void missingScopeFingerprintOnLegacyTasksDoesNotBlock() {
        FindingLifecycleGuard.Verdict verdict = guard.evaluate(
                task(100L, null, null), task(90L, "sha-a", null), null);

        assertTrue(verdict.isAbsenceInferenceAllowed());
    }

    @Test
    void blocksChatSnapshotAndFailsClosedWhenCheckThrows() {
        AuditTask snapshot = task(100L, "sha-b", "scope-1");
        snapshot.setTaskKind(AuditTask.TaskKind.CHAT_SNAPSHOT);
        assertEquals(Collections.singletonList(FindingLifecycleGuard.REASON_NOT_FORMAL_SCAN),
                guard.evaluate(snapshot, null, null).getReasons());

        when(auditTaskRepository.existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameAndEngineIn(
                any(), any(), any(), any(), any(), anyCollection()))
                .thenThrow(new RuntimeException("index gone"));
        FindingLifecycleGuard.Verdict failed = guard.evaluate(task(100L, "sha-b", "scope-1"), null, null);

        assertFalse(failed.isAbsenceInferenceAllowed());
        assertEquals(Collections.singletonList(FindingLifecycleGuard.REASON_GUARD_CHECK_FAILED), failed.getReasons());
    }

    @Test
    void killSwitchRestoresUnguardedBehaviour() {
        properties.setLifecycleGuardsEnabled(false);

        FindingLifecycleGuard.Verdict verdict = guard.evaluate(
                task(100L, "sha-a", "scope-2"), task(90L, "sha-a", "scope-1"), null);

        assertTrue(verdict.isAbsenceInferenceAllowed());
        verify(auditTaskRepository, never()).existsByProject_IdAndStatusAndTaskKindAndIdGreaterThanAndBranchNameAndEngineIn(
                any(), any(), any(), any(), any(), anyCollection());
    }

    private AuditTask task(Long id, String artifactSha256, String scopeFingerprint) {
        Project project = new Project();
        project.setId(7L);
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project);
        task.setEngine("INTERNAL");
        task.setBranchName("main");
        task.setStatus(AuditTask.TaskStatus.success);
        task.setTaskKind(AuditTask.TaskKind.SCAN);
        task.setArtifactSha256(artifactSha256);
        task.setScopeFingerprint(scopeFingerprint);
        return task;
    }
}
