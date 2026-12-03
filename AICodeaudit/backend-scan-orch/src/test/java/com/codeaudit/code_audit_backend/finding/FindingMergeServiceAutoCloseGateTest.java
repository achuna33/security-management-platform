package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 采样截断闸门回归（2026-10 修复链路的消费端锁定）：
 * 本轮 SAST 覆盖不完整（completeness.sastComplete=false，来源：调用链查询截断/
 * per-sink 采样）时，不得把本轮未出现的 open 漏洞自动关闭——截断代表"没看到"，
 * 不是"已修复"。否则丢链 + 误关闭：被 cap 采样的 Sink 一旦本轮未命中，
 * 历史漏洞立即被标记疑似已修复。
 */
@ExtendWith(MockitoExtension.class)
class FindingMergeServiceAutoCloseGateTest {

    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectService projectService;

    private FindingMergeService service;
    private ProjectFinding openSastFinding;

    @BeforeEach
    void setUp() {
        FindingRegistryProperties properties = new FindingRegistryProperties();
        service = new FindingMergeService(
                properties,
                mock(FindingFingerprintService.class),
                projectFindingRepository,
                vulnerabilityRepository,
                componentVulnerabilityRepository,
                projectService,
                auditTaskRepository,
                mock(FindingEventPublisher.class),
                mock(FindingActivityService.class),
                mock(FindingSnapshotSyncService.class),
                mock(VulnNumberAssignService.class),
                mock(FindingDiffResultCache.class),
                mock(CrossStreamMergeService.class),
                mock(FindingTaskPresenceService.class),
                new FindingLifecycleGuard(properties, auditTaskRepository),
                mock(FindingAbsenceEvidenceService.class));

        AuditTask current = new AuditTask();
        current.setId(2L);
        current.setStatus(AuditTask.TaskStatus.success);
        AuditTask previous = new AuditTask();
        previous.setId(1L);
        previous.setStatus(AuditTask.TaskStatus.success);

        openSastFinding = new ProjectFinding();
        openSastFinding.setId(11L);
        openSastFinding.setKind("sast");
        openSastFinding.setStatus(FindingStatus.OPEN.getValue());
        openSastFinding.setFingerprint("fp-stale-sqli");

        lenient().when(projectService.getProjectEntityById(anyLong())).thenReturn(mock(Project.class));
        lenient().when(auditTaskRepository.findById(2L)).thenReturn(Optional.of(current));
        // AuditTask.engine 有默认值（INTERNAL），resolvePreviousComparableTask 走 engine 分支
        lenient().when(auditTaskRepository.findTopByProjectIdAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                anyLong(), anyString(), any(AuditTask.TaskStatus.class), anyLong()))
                .thenReturn(Optional.of(previous));
        lenient().when(auditTaskRepository.findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                anyLong(), any(AuditTask.TaskStatus.class), anyLong()))
                .thenReturn(Optional.of(previous));
        // 本轮任务未产出任何 SAST/SCA 行（模拟：候选链全部被截断/采样丢弃）
        lenient().when(vulnerabilityRepository.findByAuditTaskId(2L))
                .thenReturn(Collections.emptyList());
        lenient().when(componentVulnerabilityRepository.findByAuditTaskId(2L))
                .thenReturn(Collections.emptyList());
        lenient().when(projectFindingRepository.findByProject_Id(1L))
                .thenReturn(Collections.singletonList(openSastFinding));
    }

    @Test
    void incompleteSastCoverageMustNotAutoCloseAbsentFindings() {
        service.mergeTask(1L, 2L, new FindingMergeCompleteness(false, true));

        assertEquals(FindingStatus.OPEN.getValue(), openSastFinding.getStatus(),
                "SAST 覆盖不完整（截断/采样）时不得自动关闭旧漏洞");
        assertEquals(0, openSastFinding.getAbsentCount(), "缺席计数不得累计");
        verify(projectFindingRepository, never()).save(any(ProjectFinding.class));
    }

    @Test
    void completeCoverageStillAutoClosesAbsentFindings() {
        service.mergeTask(1L, 2L, FindingMergeCompleteness.complete());

        assertNotEquals(FindingStatus.OPEN.getValue(), openSastFinding.getStatus(),
                "覆盖完整时缺席漏洞应正常进入疑似已修复/已修复");
        assertEquals(1, openSastFinding.getAbsentCount());
        verify(projectFindingRepository).save(any(ProjectFinding.class));
    }
}
