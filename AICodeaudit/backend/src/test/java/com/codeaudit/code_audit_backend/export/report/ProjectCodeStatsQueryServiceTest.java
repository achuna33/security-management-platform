package com.codeaudit.code_audit_backend.export.report;

import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 漏洞审计页代码规模查询的取数口径：镜像 VulnerabilityReportService.collectFacts——
 * 指定任务须属于本项目且是扫描任务才采用，否则回退最近一次成功扫描任务；代码包取扫描任务、
 * 其次项目配置；统计不可用时原因原样透出。
 */
@ExtendWith(MockitoExtension.class)
class ProjectCodeStatsQueryServiceTest {

    private static final Long PROJECT_ID = 7L;
    private static final Long OTHER_PROJECT_ID = 8L;

    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private ProjectConfigService projectConfigService;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectCodeStatsService codeStatsService;

    private ProjectCodeStatsQueryService service;
    private Project project;

    @BeforeEach
    void setUp() {
        service = new ProjectCodeStatsQueryService(
                projectRepository, projectConfigService, auditTaskRepository, codeStatsService);
        project = new Project();
        project.setId(PROJECT_ID);
        project.setLanguage("java");
    }

    @Test
    void measure_usesTheRequestedScanTaskOfThisProject() {
        givenProject();
        AuditTask requested = task(300L, PROJECT_ID, AuditTask.TaskKind.SCAN, "uuid-300");
        when(auditTaskRepository.findById(300L)).thenReturn(Optional.of(requested));
        when(codeStatsService.measure("java", "uuid-300"))
                .thenReturn(new ProjectCodeStats(true, null, 12L, 345L, 280L, 4096L, false));

        ProjectCodeStatsQueryService.CodeStatsView view = service.measure(PROJECT_ID, 300L);

        assertTrue(view.isAvailable());
        assertNull(view.getReason());
        assertEquals("java", view.getLanguage());
        assertEquals("uuid-300", view.getFileUuid());
        assertEquals(12L, view.getSourceFiles());
        assertEquals(345L, view.getTotalLines());
        assertEquals(280L, view.getNonBlankLines());
        assertFalse(view.isTruncated());
        verify(auditTaskRepository, never()).findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                anyLong(), any(), any());
    }

    @Test
    void measure_rejectsTaskBelongingToAnotherProject() {
        givenProject();
        when(auditTaskRepository.findById(301L)).thenReturn(
                Optional.of(task(301L, OTHER_PROJECT_ID, AuditTask.TaskKind.SCAN, "uuid-other")));

        ProjectCodeStatsQueryService.ProjectCodeStatsNotFoundException ex = assertThrows(
                ProjectCodeStatsQueryService.ProjectCodeStatsNotFoundException.class,
                () -> service.measure(PROJECT_ID, 301L));

        assertEquals("任务不存在或不属于该项目", ex.getMessage());
        // A 项目不得读取 B 任务的代码包，也不得因此落到任何统计
        verify(codeStatsService, never()).measure(any(), any());
        verify(auditTaskRepository, never()).findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                anyLong(), any(), any());
    }

    @Test
    void measure_rejectsUnknownTask() {
        givenProject();
        when(auditTaskRepository.findById(302L)).thenReturn(Optional.<AuditTask>empty());

        ProjectCodeStatsQueryService.ProjectCodeStatsNotFoundException ex = assertThrows(
                ProjectCodeStatsQueryService.ProjectCodeStatsNotFoundException.class,
                () -> service.measure(PROJECT_ID, 302L));

        assertEquals("任务不存在或不属于该项目", ex.getMessage());
        verify(codeStatsService, never()).measure(any(), any());
    }

    @Test
    void measure_rejectsUnknownProject() {
        when(projectRepository.findById(99L)).thenReturn(Optional.<Project>empty());

        ProjectCodeStatsQueryService.ProjectCodeStatsNotFoundException ex = assertThrows(
                ProjectCodeStatsQueryService.ProjectCodeStatsNotFoundException.class,
                () -> service.measure(99L, null));

        assertEquals("项目不存在", ex.getMessage());
        verify(auditTaskRepository, never()).findById(any());
        verify(codeStatsService, never()).measure(any(), any());
    }

    @Test
    void measure_fallsBackToLatestSuccessfulScanTaskWhenTaskIdMissing() {
        givenProject();
        // 存量扫描行 taskKind 可能为空，按扫描任务对待
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(Optional.of(task(290L, PROJECT_ID, null, "uuid-290")));
        when(codeStatsService.measure("java", "uuid-290"))
                .thenReturn(new ProjectCodeStats(true, null, 3L, 30L, 20L, 512L, true));

        ProjectCodeStatsQueryService.CodeStatsView view = service.measure(PROJECT_ID, null);

        assertTrue(view.isAvailable());
        assertEquals("uuid-290", view.getFileUuid());
        assertEquals(3L, view.getSourceFiles());
        assertEquals(30L, view.getTotalLines());
        assertEquals(20L, view.getNonBlankLines());
        assertTrue(view.isTruncated());
        verify(auditTaskRepository, never()).findById(any());
    }

    @Test
    void measure_fallsBackToLatestSuccessfulScanTaskWhenTaskIsChatSnapshot() {
        givenProject();
        // 对话快照任务（chat-sca-*）只有组件数据，代码规模取最近一次成功扫描任务的代码包
        when(auditTaskRepository.findById(305L)).thenReturn(Optional.of(
                task(305L, PROJECT_ID, AuditTask.TaskKind.CHAT_SNAPSHOT, "uuid-snapshot")));
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(Optional.of(task(290L, PROJECT_ID, AuditTask.TaskKind.SCAN, "uuid-290")));
        when(codeStatsService.measure("java", "uuid-290"))
                .thenReturn(new ProjectCodeStats(true, null, 3L, 30L, 20L, 512L, false));

        ProjectCodeStatsQueryService.CodeStatsView view = service.measure(PROJECT_ID, 305L);

        assertEquals("uuid-290", view.getFileUuid());
        verify(codeStatsService, never()).measure("java", "uuid-snapshot");
    }

    @Test
    void measure_fallsBackToProjectConfigFileUuidWhenScanTaskHasNone() {
        givenProject();
        when(auditTaskRepository.findById(300L)).thenReturn(
                Optional.of(task(300L, PROJECT_ID, AuditTask.TaskKind.SCAN, "   ")));
        ProjectConfigDTO config = new ProjectConfigDTO();
        config.setFileUuid("uuid-config");
        when(projectConfigService.getProjectConfigByProjectId(PROJECT_ID)).thenReturn(config);
        when(codeStatsService.measure("java", "uuid-config"))
                .thenReturn(new ProjectCodeStats(true, null, 5L, 50L, 40L, 1024L, false));

        ProjectCodeStatsQueryService.CodeStatsView view = service.measure(PROJECT_ID, 300L);

        assertEquals("uuid-config", view.getFileUuid());
        assertEquals(5L, view.getSourceFiles());
        assertEquals(50L, view.getTotalLines());
    }

    @Test
    void measure_passesThroughUnavailableReason() {
        givenProject();
        when(auditTaskRepository.findTopByProjectIdAndStatusAndTaskKindOrderByEndTimeDescIdDesc(
                PROJECT_ID, AuditTask.TaskStatus.success, AuditTask.TaskKind.SCAN))
                .thenReturn(Optional.<AuditTask>empty());
        when(codeStatsService.measure("java", null))
                .thenReturn(ProjectCodeStats.unavailable("未找到项目代码包"));

        ProjectCodeStatsQueryService.CodeStatsView view = service.measure(PROJECT_ID, null);

        assertFalse(view.isAvailable());
        assertEquals("未找到项目代码包", view.getReason());
        assertNull(view.getFileUuid());
        assertEquals(0L, view.getSourceFiles());
        assertEquals(0L, view.getTotalLines());
        assertEquals(0L, view.getNonBlankLines());
        assertFalse(view.isTruncated());
    }

    private void givenProject() {
        when(projectRepository.findById(PROJECT_ID)).thenReturn(Optional.of(project));
    }

    private static AuditTask task(Long id, Long projectId, AuditTask.TaskKind taskKind, String fileUuid) {
        AuditTask task = new AuditTask();
        task.setId(id);
        Project owner = new Project();
        owner.setId(projectId);
        task.setProject(owner);
        task.setStatus(AuditTask.TaskStatus.success);
        task.setTaskKind(taskKind);
        task.setFileUuid(fileUuid);
        return task;
    }
}
