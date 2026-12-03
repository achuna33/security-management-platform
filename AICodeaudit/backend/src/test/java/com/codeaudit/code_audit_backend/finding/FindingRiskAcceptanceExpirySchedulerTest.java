package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.dto.UpdateFindingStatusRequest;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 风险接受到期重开（结果体验重做 §8.1 Q4）：到期条目经标准状态流转重开为 open、
 * 备注写「风险接受已到期」；查询之后被人工改过状态的不再重开；单条失败不拖累其余。
 */
@ExtendWith(MockitoExtension.class)
class FindingRiskAcceptanceExpirySchedulerTest {

    private static final Long PROJECT_ID = 7L;
    private static final LocalDateTime NOW = LocalDateTime.of(2026, 12, 2, 3, 30);

    @Mock
    private FindingRegistryProperties properties;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private FindingTriageService findingTriageService;

    private FindingRiskAcceptanceExpiryScheduler scheduler;

    @BeforeEach
    void setUp() {
        scheduler = new FindingRiskAcceptanceExpiryScheduler(properties, projectFindingRepository,
                findingTriageService);
    }

    @Test
    void reopenExpired_reopensExpiredRiskAcceptancesThroughTheStandardStatusFlow() {
        ProjectFinding expired = finding(21L, FindingStatus.RISK_ACCEPTED.getValue(), NOW.minusSeconds(1));
        when(projectFindingRepository.findByStatusAndStatusExpiresAtBefore(
                FindingStatus.RISK_ACCEPTED.getValue(), NOW)).thenReturn(Collections.singletonList(expired));
        when(projectFindingRepository.findById(21L)).thenReturn(Optional.of(expired));

        int reopened = scheduler.reopenExpired(NOW);

        assertEquals(1, reopened);
        // 流水、备注、清空归因、事件发布都走 FindingTriageService.updateFindingStatus 这一条既有路径
        ArgumentCaptor<UpdateFindingStatusRequest> request = ArgumentCaptor.forClass(UpdateFindingStatusRequest.class);
        verify(findingTriageService).updateFindingStatus(eq(PROJECT_ID), eq(21L), request.capture(), eq("system"));
        assertEquals(FindingStatus.OPEN.getValue(), request.getValue().getStatus());
        assertEquals(FindingRiskAcceptanceExpiryScheduler.REOPEN_REMARK, request.getValue().getRemark());
        assertNull(request.getValue().getStatusExpiresAt());
        assertNull(request.getValue().getResolutionType());
    }

    @Test
    void reopenExpired_skipsEntriesChangedBetweenQueryAndReopen() {
        ProjectFinding stale = finding(22L, FindingStatus.RISK_ACCEPTED.getValue(), NOW.minusDays(1));
        ProjectFinding nowConfirmed = finding(22L, FindingStatus.CONFIRMED.getValue(), NOW.minusDays(1));
        ProjectFinding extended = finding(23L, FindingStatus.RISK_ACCEPTED.getValue(), NOW.plusDays(30));
        ProjectFinding stillExpired = finding(24L, FindingStatus.RISK_ACCEPTED.getValue(), NOW.minusDays(2));
        when(projectFindingRepository.findByStatusAndStatusExpiresAtBefore(
                eq(FindingStatus.RISK_ACCEPTED.getValue()), any(LocalDateTime.class)))
                .thenReturn(Arrays.asList(stale, extended, stillExpired));
        when(projectFindingRepository.findById(22L)).thenReturn(Optional.of(nowConfirmed));
        when(projectFindingRepository.findById(23L)).thenReturn(Optional.of(extended));
        when(projectFindingRepository.findById(24L)).thenReturn(Optional.of(stillExpired));

        assertEquals(1, scheduler.reopenExpired(NOW));

        verify(findingTriageService, times(1)).updateFindingStatus(anyLong(), anyLong(), any(), any());
        verify(findingTriageService).updateFindingStatus(eq(PROJECT_ID), eq(24L), any(), eq("system"));
    }

    @Test
    void reopenExpired_oneFailureDoesNotStopTheRest() {
        ProjectFinding broken = finding(31L, FindingStatus.RISK_ACCEPTED.getValue(), NOW.minusDays(1));
        ProjectFinding fine = finding(32L, FindingStatus.RISK_ACCEPTED.getValue(), NOW.minusDays(1));
        when(projectFindingRepository.findByStatusAndStatusExpiresAtBefore(
                eq(FindingStatus.RISK_ACCEPTED.getValue()), any(LocalDateTime.class)))
                .thenReturn(Arrays.asList(broken, fine));
        when(projectFindingRepository.findById(31L)).thenReturn(Optional.of(broken));
        when(projectFindingRepository.findById(32L)).thenReturn(Optional.of(fine));
        org.mockito.Mockito.doThrow(new IllegalStateException("db down"))
                .when(findingTriageService).updateFindingStatus(eq(PROJECT_ID), eq(31L), any(), any());

        assertEquals(1, scheduler.reopenExpired(NOW));

        verify(findingTriageService).updateFindingStatus(eq(PROJECT_ID), eq(32L), any(), eq("system"));
    }

    @Test
    void scheduledRunQueriesOnceADayWorthOfExpiryAndHonoursTheRegistrySwitch() {
        when(properties.isRegistryEnabled()).thenReturn(true);
        when(projectFindingRepository.findByStatusAndStatusExpiresAtBefore(
                eq(FindingStatus.RISK_ACCEPTED.getValue()), any(LocalDateTime.class)))
                .thenReturn(Collections.<ProjectFinding>emptyList());

        scheduler.reopenExpiredRiskAcceptances();

        verify(projectFindingRepository).findByStatusAndStatusExpiresAtBefore(
                eq(FindingStatus.RISK_ACCEPTED.getValue()), any(LocalDateTime.class));
        verify(findingTriageService, never()).updateFindingStatus(anyLong(), anyLong(), any(), any());

        org.mockito.Mockito.reset(properties, projectFindingRepository);
        when(properties.isRegistryEnabled()).thenReturn(false);
        scheduler.reopenExpiredRiskAcceptances();
        verify(projectFindingRepository, never()).findByStatusAndStatusExpiresAtBefore(any(), any());
    }

    private static ProjectFinding finding(Long id, String status, LocalDateTime expiresAt) {
        Project project = new Project();
        project.setId(PROJECT_ID);
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setProject(project);
        finding.setStatus(status);
        finding.setStatusExpiresAt(expiresAt);
        finding.setResolutionType(FindingResolutionTypes.RISK_ACCEPTED);
        return finding;
    }
}
