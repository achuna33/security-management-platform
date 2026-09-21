package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.AuditTaskStageEvent;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.AuditTaskStageEventRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 时间线与终态守卫的单元测试。
 * 不变量：终态后 progress_* 三列不变（迟到写丢弃）；事件阶段序号单次尝试内单调。
 */
class AuditTaskStageTimelineTest {

    private final AuditTaskRepository taskRepository = mock(AuditTaskRepository.class);
    private final AuditTaskStageEventRepository eventRepository = mock(AuditTaskStageEventRepository.class);
    private final VulnerabilityRepository vulnerabilityRepository = mock(VulnerabilityRepository.class);

    private AuditTaskServiceImpl newService() {
        return new AuditTaskServiceImpl(
                taskRepository, eventRepository, vulnerabilityRepository, null, null, null, null, null);
    }

    private AuditTaskStageEvent event(String stage, int ordinal, boolean terminal) {
        AuditTaskStageEvent event = new AuditTaskStageEvent();
        event.setAuditTaskId(1L);
        event.setStage(stage);
        event.setStageOrdinal(ordinal);
        event.setTerminal(terminal);
        return event;
    }

    @Test
    void progressUpdateRecordsNewStageEvent() {
        when(taskRepository.updateProgressById(eq(1L), anyInt(), anyString(), any(), anyCollection()))
                .thenReturn(1);
        when(eventRepository.findTopByAuditTaskIdOrderByIdDesc(1L)).thenReturn(Optional.empty());

        newService().updateTaskProgress(1L, 30, "PARSE_CALLGRAPH", "batch 1");

        ArgumentCaptor<AuditTaskStageEvent> captor = ArgumentCaptor.forClass(AuditTaskStageEvent.class);
        verify(eventRepository).save(captor.capture());
        assertEquals("PARSE_CALLGRAPH", captor.getValue().getStage());
        assertEquals(30, captor.getValue().getPercent());
        assertFalse(captor.getValue().isTerminal());
    }

    @Test
    void sameStageContinuationUpdatesExistingRowWithoutInsert() {
        when(taskRepository.updateProgressById(eq(1L), anyInt(), anyString(), any(), anyCollection()))
                .thenReturn(1);
        AuditTaskStageEvent latest = event("SAST_SCAN", 3, false);
        when(eventRepository.findTopByAuditTaskIdOrderByIdDesc(1L)).thenReturn(Optional.of(latest));

        newService().updateTaskProgress(1L, 55, "SAST_SCAN", "rule 12/20");

        verify(eventRepository).save(latest);
        assertEquals("SAST_SCAN", latest.getStage());
        assertEquals(55, latest.getPercent());
    }

    @Test
    void stageRegressionIsDroppedWithoutInsert() {
        when(taskRepository.updateProgressById(eq(1L), anyInt(), anyString(), any(), anyCollection()))
                .thenReturn(1);
        when(eventRepository.findTopByAuditTaskIdOrderByIdDesc(1L))
                .thenReturn(Optional.of(event("COMPONENT_SCAN", 5, false)));

        newService().updateTaskProgress(1L, 40, "SAST_SCAN", "late write");

        verify(eventRepository, never()).save(any(AuditTaskStageEvent.class));
    }

    @Test
    void staleProgressAfterTerminalIsDroppedSilently() {
        when(taskRepository.updateProgressById(eq(1L), anyInt(), anyString(), any(), anyCollection()))
                .thenReturn(0);
        when(taskRepository.existsById(1L)).thenReturn(true);

        newService().updateTaskProgress(1L, 40, "SAST_SCAN", "after timeout");

        verify(eventRepository, never()).save(any(AuditTaskStageEvent.class));
    }

    @Test
    void progressUpdateOnMissingTaskStillThrows() {
        when(taskRepository.updateProgressById(eq(1L), anyInt(), anyString(), any(), anyCollection()))
                .thenReturn(0);
        when(taskRepository.existsById(1L)).thenReturn(false);

        assertThrows(RuntimeException.class,
                () -> newService().updateTaskProgress(1L, 40, "SAST_SCAN", null));
    }

    @Test
    void nonTerminalAfterTerminalDroppedOnProgressPathButAllowedOnNewAttempt() throws Exception {
        AuditTaskServiceImpl service = newService();
        when(eventRepository.findTopByAuditTaskIdOrderByIdDesc(1L))
                .thenReturn(Optional.of(event("TIMEOUT", 9, true)));

        // 进度路径（allowNewAttempt=false）：终态后的迟到写丢弃
        when(taskRepository.updateProgressById(eq(1L), anyInt(), anyString(), any(), anyCollection()))
                .thenReturn(1);
        service.updateTaskProgress(1L, 5, "PREPARE", null);
        verify(eventRepository, never()).save(any(AuditTaskStageEvent.class));

        // 新尝试入口 startAuditTask（allowNewAttempt=true）：开启新一轮时间线
        AuditTask task = mock(AuditTask.class);
        Project project = mock(Project.class);
        when(project.getId()).thenReturn(9L);
        when(task.getProject()).thenReturn(project);
        when(task.getCancelRequested()).thenReturn(false);
        when(task.getStatus()).thenReturn(AuditTask.TaskStatus.pending);
        when(task.getScanType()).thenReturn(AuditTask.ScanType.STATIC);
        when(taskRepository.findById(1L)).thenReturn(Optional.of(task));
        when(taskRepository.save(task)).thenReturn(task);
        service.startAuditTask(1L);

        ArgumentCaptor<AuditTaskStageEvent> captor = ArgumentCaptor.forClass(AuditTaskStageEvent.class);
        verify(eventRepository, times(1)).save(captor.capture());
        assertEquals("INITIALIZING", captor.getValue().getStage());
    }

    @Test
    void deleteTaskCleansUpStageEvents() {
        AuditTask task = new AuditTask();
        when(taskRepository.findById(1L)).thenReturn(Optional.of(task));

        newService().deleteAuditTask(1L);

        verify(vulnerabilityRepository).deleteByAuditTaskId(1L);
        verify(eventRepository).deleteByAuditTaskId(1L);
        verify(taskRepository).delete(task);
    }
}
