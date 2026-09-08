package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.model.SbomDocument;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SbomComponentRepository;
import com.codeaudit.code_audit_backend.repository.SbomComponentVulnerabilitySummaryRepository;
import com.codeaudit.code_audit_backend.repository.SbomDocumentRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionStatus;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SbomBuildServiceTest {

    @Mock
    private SbomProperties properties;

    @Mock
    private AuditTaskRepository auditTaskRepository;

    @Mock
    private ProjectComponentRepository projectComponentRepository;

    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;

    @Mock
    private SbomDocumentRepository sbomDocumentRepository;

    @Mock
    private SbomComponentRepository sbomComponentRepository;

    @Mock
    private SbomComponentVulnerabilitySummaryRepository summaryRepository;

    @Mock
    private ProjectRepository projectRepository;

    @Mock
    private ProjectConfigRepository projectConfigRepository;

    @Mock
    private SbomOnDemandComponentBackfill onDemandComponentBackfill;

    @Mock
    private PlatformTransactionManager transactionManager;

    @Mock
    private ScaCompletedDualPublisher scaCompletedDualPublisher;

    @Mock
    private TransactionStatus transactionStatus;

    private SbomBuildService service;

    @BeforeEach
    void setUp() {
        service = new SbomBuildService(
                properties,
                auditTaskRepository,
                projectComponentRepository,
                componentVulnerabilityRepository,
                sbomDocumentRepository,
                sbomComponentRepository,
                summaryRepository,
                projectRepository,
                projectConfigRepository,
                onDemandComponentBackfill,
                transactionManager,
                scaCompletedDualPublisher);
    }

    @Test
    void ensureCurrentSbomsSkipsWhenLatestVersionAlreadyCurrent() {
        when(properties.isEnabled()).thenReturn(true);

        Project project = project(10L, 9L, "2.0.0", LocalDateTime.of(2026, 1, 2, 0, 0));
        when(projectRepository.findByOptionalSystemIdOrderByLatest(9L))
                .thenReturn(Collections.singletonList(project));

        SbomDocument current = new SbomDocument();
        current.setSystemId(9L);
        current.setProjectId(10L);
        current.setStatus("READY");
        current.setCurrentSnapshot(Boolean.TRUE);
        when(sbomDocumentRepository.findCurrentReadyDocuments("READY", 9L))
                .thenReturn(Collections.singletonList(current));

        AuditTask task = new AuditTask();
        task.setId(100L);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                10L, AuditTask.TaskStatus.success))
                .thenReturn(Optional.of(task));
        when(projectComponentRepository.countByAuditTaskId(100L)).thenReturn(3L);

        int published = service.ensureCurrentSboms(9L);

        assertEquals(0, published);
        verify(transactionManager, never()).getTransaction(any(TransactionDefinition.class));
        verify(onDemandComponentBackfill, never()).backfillFromTask(any(), any(), any());
    }

    @Test
    void ensureCurrentSbomsRefreshesWhenSearchKeywordMissesExistingInventory() {
        when(properties.isEnabled()).thenReturn(true);
        when(transactionManager.getTransaction(any(TransactionDefinition.class))).thenReturn(transactionStatus);

        Project project = project(10L, 9L, "2.0.0", LocalDateTime.of(2026, 1, 2, 0, 0));
        when(projectRepository.findByOptionalSystemIdOrderByLatest(9L))
                .thenReturn(Collections.singletonList(project));

        SbomDocument current = new SbomDocument();
        current.setSystemId(9L);
        current.setProjectId(10L);
        current.setStatus("READY");
        current.setCurrentSnapshot(Boolean.TRUE);
        when(sbomDocumentRepository.findCurrentReadyDocuments("READY", 9L))
                .thenReturn(Collections.singletonList(current));

        AuditTask task = new AuditTask();
        task.setId(100L);
        task.setProject(project);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                10L, AuditTask.TaskStatus.success))
                .thenReturn(Optional.of(task));
        when(projectComponentRepository.countByAuditTaskId(100L)).thenReturn(88L);
        when(projectComponentRepository.countMatchingKeywordByAuditTaskId(100L, "asm")).thenReturn(0L);
        when(auditTaskRepository.findById(100L)).thenReturn(Optional.of(task));
        when(onDemandComponentBackfill.backfillFromTask(eq(project), eq(task), eq("asm"))).thenReturn(true);
        when(projectConfigRepository.findByProjectId(10L)).thenReturn(null);

        int published = service.ensureCurrentSboms(9L, "asm");

        assertEquals(0, published);
        verify(onDemandComponentBackfill).backfillFromTask(eq(project), eq(task), eq("asm"));
        verify(transactionManager).getTransaction(any(TransactionDefinition.class));
    }

    @Test
    void ensureCurrentSbomsBackfillsScaDisabledProjectDuringSearch() {
        when(properties.isEnabled()).thenReturn(true);
        when(transactionManager.getTransaction(any(TransactionDefinition.class))).thenReturn(transactionStatus);

        Project newer = project(12L, 10L, "2.0.0", LocalDateTime.of(2026, 2, 1, 0, 0));
        when(projectRepository.findByOptionalSystemIdOrderByLatest(10L))
                .thenReturn(Collections.singletonList(newer));
        when(sbomDocumentRepository.findCurrentReadyDocuments("READY", 10L))
                .thenReturn(Collections.<SbomDocument>emptyList());

        ProjectConfig config = new ProjectConfig();
        config.setProjectId(12L);
        config.setScanComponentVulnerabilities(false);
        when(projectConfigRepository.findByProjectId(12L)).thenReturn(config);

        AuditTask latestTask = new AuditTask();
        latestTask.setId(200L);
        latestTask.setProject(newer);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                12L, AuditTask.TaskStatus.success))
                .thenReturn(Optional.of(latestTask));
        when(projectComponentRepository.countByAuditTaskId(200L)).thenReturn(0L);
        when(auditTaskRepository.findById(200L)).thenReturn(Optional.of(latestTask));
        when(onDemandComponentBackfill.backfillFromTask(eq(newer), eq(latestTask), any()))
                .thenReturn(true);

        int published = service.ensureCurrentSboms(10L);

        assertEquals(0, published);
        verify(onDemandComponentBackfill).backfillFromTask(eq(newer), eq(latestTask), any());
        verify(transactionManager).getTransaction(any(TransactionDefinition.class));
    }

    @Test
    void ensureCurrentSbomsDoesNotRunOnDemandBackfillForAllSystemsByDefault() {
        when(properties.isEnabled()).thenReturn(true);
        when(properties.getSearchBackfillMaxSystems()).thenReturn(10);
        when(properties.isSearchBackfillAllSystemsEnabled()).thenReturn(false);

        Project project = project(12L, 10L, "2.0.0", LocalDateTime.of(2026, 2, 1, 0, 0));
        when(projectRepository.findByOptionalSystemIdOrderByLatest(null))
                .thenReturn(Collections.singletonList(project));
        when(sbomDocumentRepository.findCurrentReadyDocuments("READY", null))
                .thenReturn(Collections.<SbomDocument>emptyList());
        when(sbomDocumentRepository.findCurrentReadyDocuments("READY", 10L))
                .thenReturn(Collections.<SbomDocument>emptyList());

        ProjectConfig config = new ProjectConfig();
        config.setProjectId(12L);
        config.setScanComponentVulnerabilities(false);
        when(projectConfigRepository.findByProjectId(12L)).thenReturn(config);

        AuditTask latestTask = new AuditTask();
        latestTask.setId(200L);
        latestTask.setProject(project);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                12L, AuditTask.TaskStatus.success))
                .thenReturn(Optional.of(latestTask));
        when(projectComponentRepository.countByAuditTaskId(200L)).thenReturn(0L);

        int published = service.ensureCurrentSboms(null, "fastjson");

        assertEquals(0, published);
        verify(onDemandComponentBackfill, never()).backfillFromTask(any(), any(), any());
        verify(transactionManager, never()).getTransaction(any(TransactionDefinition.class));
    }

    @Test
    void ensureCurrentSbomsRespectsAllSystemEnsureBudget() {
        when(properties.isEnabled()).thenReturn(true);
        when(properties.getSearchBackfillMaxSystems()).thenReturn(1);
        when(properties.isSearchBackfillAllSystemsEnabled()).thenReturn(true);

        Project first = project(12L, 10L, "2.0.0", LocalDateTime.of(2026, 2, 1, 0, 0));
        Project second = project(22L, 20L, "2.0.0", LocalDateTime.of(2026, 2, 1, 0, 0));
        when(projectRepository.findByOptionalSystemIdOrderByLatest(null))
                .thenReturn(Arrays.asList(first, second));
        when(sbomDocumentRepository.findCurrentReadyDocuments("READY", null))
                .thenReturn(Collections.<SbomDocument>emptyList());
        when(sbomDocumentRepository.findCurrentReadyDocuments("READY", 10L))
                .thenReturn(Collections.<SbomDocument>emptyList());
        when(projectConfigRepository.findByProjectId(12L)).thenReturn(null);
        when(projectConfigRepository.findByProjectId(22L)).thenReturn(null);

        AuditTask firstTask = new AuditTask();
        firstTask.setId(200L);
        firstTask.setProject(first);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                12L, AuditTask.TaskStatus.success))
                .thenReturn(Optional.of(firstTask));
        when(projectComponentRepository.countByAuditTaskId(200L)).thenReturn(0L);
        when(auditTaskRepository.findById(200L)).thenReturn(Optional.of(firstTask));
        when(onDemandComponentBackfill.backfillFromTask(eq(first), eq(firstTask), any()))
                .thenReturn(false);

        AuditTask secondTask = new AuditTask();
        secondTask.setId(300L);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                22L, AuditTask.TaskStatus.success))
                .thenReturn(Optional.of(secondTask));
        when(projectComponentRepository.countByAuditTaskId(300L)).thenReturn(0L);

        int published = service.ensureCurrentSboms(null, "fastjson");

        assertEquals(0, published);
        verify(onDemandComponentBackfill).backfillFromTask(eq(first), eq(firstTask), any());
        verify(onDemandComponentBackfill, never()).backfillFromTask(eq(second), any(), any());
    }

    @Test
    void ensureCurrentSbomsFallsBackWhenLatestHasNoArtifactAndOlderHasComponents() {
        when(properties.isEnabled()).thenReturn(true);
        when(transactionManager.getTransaction(any(TransactionDefinition.class))).thenReturn(transactionStatus);

        Project older = project(21L, 20L, "1.0.0", LocalDateTime.of(2026, 1, 1, 0, 0));
        Project newer = project(22L, 20L, "2.0.0", LocalDateTime.of(2026, 2, 1, 0, 0));
        when(projectRepository.findByOptionalSystemIdOrderByLatest(20L))
                .thenReturn(Arrays.asList(newer, older));
        when(sbomDocumentRepository.findCurrentReadyDocuments("READY", 20L))
                .thenReturn(Collections.<SbomDocument>emptyList());
        when(projectConfigRepository.findByProjectId(22L)).thenReturn(null);

        AuditTask latestTask = new AuditTask();
        latestTask.setId(301L);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                22L, AuditTask.TaskStatus.success))
                .thenReturn(Optional.of(latestTask));
        when(projectComponentRepository.countByAuditTaskId(301L)).thenReturn(0L);
        when(auditTaskRepository.findById(301L)).thenReturn(Optional.of(latestTask));
        when(onDemandComponentBackfill.backfillFromTask(eq(newer), eq(latestTask), any())).thenReturn(false);

        AuditTask olderTask = new AuditTask();
        olderTask.setId(300L);
        when(auditTaskRepository.findTopByProjectIdAndStatusOrderByEndTimeDescIdDesc(
                21L, AuditTask.TaskStatus.success))
                .thenReturn(Optional.of(olderTask));
        when(projectComponentRepository.countByAuditTaskId(300L)).thenReturn(5L);
        when(auditTaskRepository.findById(300L)).thenReturn(Optional.of(olderTask));

        int published = service.ensureCurrentSboms(20L);

        assertEquals(0, published);
        verify(onDemandComponentBackfill).backfillFromTask(eq(newer), eq(latestTask), any());
        verify(transactionManager).getTransaction(any(TransactionDefinition.class));
    }

    private static Project project(Long id, Long systemId, String version, LocalDateTime createTime) {
        Project project = new Project();
        project.setId(id);
        project.setSystemId(systemId);
        project.setVersion(version);
        project.setCreateTime(createTime);
        project.setName("demo-" + version);
        return project;
    }
}
