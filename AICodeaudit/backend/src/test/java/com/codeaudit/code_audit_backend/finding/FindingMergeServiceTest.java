package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FindingMergeServiceTest {

    private static final Long PROJECT_ID = 1L;
    private static final Long TASK_ID = 100L;

    @Mock
    private FindingRegistryProperties properties;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private FindingEventPublisher findingEventPublisher;
    @Mock
    private FindingActivityService findingActivityService;
    @Mock
    private FindingSnapshotSyncService findingSnapshotSyncService;
    @Mock
    private VulnNumberAssignService vulnNumberAssignService;
    @Mock
    private FindingDiffResultCache findingDiffResultCache;
    @Mock
    private CrossStreamMergeService crossStreamMergeService;

    private FindingFingerprintService fingerprintService;
    private FindingMergeService findingMergeService;

    @BeforeEach
    void setUp() {
        fingerprintService = new FindingFingerprintService();
        findingMergeService = new FindingMergeService(
                properties,
                fingerprintService,
                projectFindingRepository,
                vulnerabilityRepository,
                componentVulnerabilityRepository,
                projectService,
                auditTaskRepository,
                findingEventPublisher,
                findingActivityService,
                findingSnapshotSyncService,
                vulnNumberAssignService,
                findingDiffResultCache,
                crossStreamMergeService,
                org.mockito.Mockito.mock(FindingTaskPresenceService.class),
                // properties 是 mock：lifecycleGuardsEnabled=false，守卫不介入，保持原有口径
                new FindingLifecycleGuard(properties, auditTaskRepository),
                org.mockito.Mockito.mock(FindingAbsenceEvidenceService.class));
        lenient().when(vulnNumberAssignService.ensureAssigned(any())).thenAnswer(invocation -> invocation.getArgument(0));
        lenient().when(properties.isRegistryEnabled()).thenReturn(true);
        lenient().when(properties.isMergeOnPersist()).thenReturn(true);
        lenient().when(properties.isRegressionReopenOnFixed()).thenReturn(true);
        lenient().when(properties.isAutoCloseEnabled()).thenReturn(false);
    }

    @Test
    void mergeTask_inheritsFalsePositiveOnRescan() {
        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);

        Vulnerability vuln = sastVuln(10L, "Main.java", "42", "INJECTION", "rule-sql");
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.singletonList(vuln));
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());

        String fp = fingerprintService.sastFingerprintV3(PROJECT_ID, vuln);
        ProjectFinding existing = new ProjectFinding();
        existing.setId(501L);
        existing.setProject(project);
        existing.setKind("sast");
        existing.setFingerprint(fp);
        existing.setStatus(FindingStatus.FALSE_POSITIVE.getValue());
        existing.setFirstSeenTaskId(90L);
        existing.setOccurrenceCount(1);
        when(projectFindingRepository.findByProject_IdAndFingerprint(PROJECT_ID, fp))
                .thenReturn(Optional.of(existing));
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> inv.getArgument(0));
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(inv -> inv.getArgument(0));

        FindingMergeResult result = findingMergeService.mergeTask(PROJECT_ID, TASK_ID);

        assertEquals(0, result.getCreated());
        assertEquals(1, result.getLinked());
        ArgumentCaptor<Vulnerability> captor = ArgumentCaptor.forClass(Vulnerability.class);
        verify(vulnerabilityRepository).save(captor.capture());
        assertEquals(FindingStatus.FALSE_POSITIVE.getValue(), captor.getValue().getStatus());
        assertEquals(501L, captor.getValue().getFindingId());
    }

    @Test
    void mergeTask_reopensFixedWhenRegressionEnabled() {
        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);

        Vulnerability vuln = sastVuln(11L, "Util.java", "8", "XSS", "rule-xss");
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.singletonList(vuln));
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());

        String fp = fingerprintService.sastFingerprintV3(PROJECT_ID, vuln);
        ProjectFinding existing = new ProjectFinding();
        existing.setId(502L);
        existing.setProject(project);
        existing.setKind("sast");
        existing.setFingerprint(fp);
        existing.setStatus(FindingStatus.FIXED.getValue());
        existing.setResolutionType("code_fixed");
        existing.setFirstSeenTaskId(90L);
        existing.setOccurrenceCount(2);
        when(projectFindingRepository.findByProject_IdAndFingerprint(PROJECT_ID, fp))
                .thenReturn(Optional.of(existing));
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> inv.getArgument(0));
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(inv -> inv.getArgument(0));

        FindingMergeResult result = findingMergeService.mergeTask(PROJECT_ID, TASK_ID);

        assertEquals(1, result.getRegressed());
        ArgumentCaptor<ProjectFinding> findingCaptor = ArgumentCaptor.forClass(ProjectFinding.class);
        verify(projectFindingRepository).save(findingCaptor.capture());
        assertEquals(FindingStatus.OPEN.getValue(), findingCaptor.getValue().getStatus());
        assertEquals(1, findingCaptor.getValue().getRegressionCount());
    }

    @Test
    void mergeTask_createsNewFindingForSca() {
        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());

        ComponentVulnerability sca = scaVuln(20L, "maven", "log4j", "CVE-2021-44228");
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.singletonList(sca));

        String fp = fingerprintService.scaFingerprint(PROJECT_ID, sca);
        when(projectFindingRepository.findByProject_IdAndFingerprint(PROJECT_ID, fp))
                .thenReturn(Optional.empty());
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> {
            ProjectFinding saved = inv.getArgument(0);
            if (saved.getId() == null) {
                saved.setId(600L);
            }
            return saved;
        });
        when(componentVulnerabilityRepository.save(any(ComponentVulnerability.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        FindingMergeResult result = findingMergeService.mergeTask(PROJECT_ID, TASK_ID);

        assertEquals(1, result.getCreated());
        assertEquals(0, result.getLinked());
        assertFalse(result.getRegressed() > 0);
        verify(componentVulnerabilityRepository).save(any(ComponentVulnerability.class));
    }

    @Test
    void mergeTask_skipsScaMirrorWhenThinkPhpSignaturePresent() {
        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);

        Vulnerability signature = sastVuln(13L, "thinkphp/library/think/App.php", "311",
                "FRAMEWORK_RCE", "php-thinkphp-invokefunction-rce");
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID))
                .thenReturn(Collections.singletonList(signature));

        ComponentVulnerability sca = scaVuln(21L, "Packagist", "topthink/framework", "CVE-2018-20062");
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID))
                .thenReturn(Collections.singletonList(sca));

        when(projectFindingRepository.findByProject_IdAndFingerprint(eq(PROJECT_ID), any()))
                .thenReturn(Optional.empty());
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> {
            ProjectFinding saved = inv.getArgument(0);
            if (saved.getId() == null) {
                saved.setId(610L);
            }
            return saved;
        });
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(inv -> inv.getArgument(0));
        when(componentVulnerabilityRepository.save(any(ComponentVulnerability.class)))
                .thenAnswer(inv -> inv.getArgument(0));

        FindingMergeResult result = findingMergeService.mergeTask(PROJECT_ID, TASK_ID);

        assertEquals(1, result.getCreated());
        ArgumentCaptor<ProjectFinding> findingCaptor = ArgumentCaptor.forClass(ProjectFinding.class);
        verify(projectFindingRepository).save(findingCaptor.capture());
        assertEquals("sast", findingCaptor.getValue().getKind());
        ArgumentCaptor<ComponentVulnerability> scaCaptor = ArgumentCaptor.forClass(ComponentVulnerability.class);
        verify(componentVulnerabilityRepository).save(scaCaptor.capture());
        assertTrue(scaCaptor.getValue().getSummary().contains("correlatedRule=php-thinkphp-invokefunction-rce"));
        assertEquals(null, scaCaptor.getValue().getFindingId());
    }

    @Test
    void mergeTask_autoClosesAbsentScaWhenEnabled() {
        when(properties.isAutoCloseEnabled()).thenReturn(true);

        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);
        AuditTask currentTask = task(TASK_ID, "INTERNAL", "main");
        when(auditTaskRepository.findById(TASK_ID)).thenReturn(Optional.of(currentTask));
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());

        AuditTask previousTask = task(90L, "INTERNAL", "main");
        when(auditTaskRepository.findTopByProjectIdAndBranchNameAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "main", "INTERNAL", AuditTask.TaskStatus.success, TASK_ID))
                .thenReturn(Optional.of(previousTask));

        ProjectFinding staleSca = new ProjectFinding();
        staleSca.setId(700L);
        staleSca.setProject(project);
        staleSca.setKind("sca");
        staleSca.setFingerprint("sca:stale");
        staleSca.setStatus(FindingStatus.OPEN.getValue());
        staleSca.setLastSeenEngine("INTERNAL");
        staleSca.setLastSeenBranch("main");
        when(projectFindingRepository.findByProject_Id(PROJECT_ID))
                .thenReturn(Collections.singletonList(staleSca));
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> inv.getArgument(0));

        findingMergeService.mergeTask(PROJECT_ID, TASK_ID);

        ArgumentCaptor<ProjectFinding> captor = ArgumentCaptor.forClass(ProjectFinding.class);
        verify(projectFindingRepository).save(captor.capture());
        assertEquals(FindingStatus.FIXED_CANDIDATE.getValue(), captor.getValue().getStatus());
        assertEquals(FindingResolutionTypes.PENDING_CODE_FIXED, captor.getValue().getResolutionType());
        assertEquals(1, captor.getValue().getAbsentCount());
    }

    @Test
    void mergeTask_doesNotAutoCloseScaWhenScaSnapshotIncomplete() {
        when(properties.isAutoCloseEnabled()).thenReturn(true);

        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);
        AuditTask currentTask = task(TASK_ID, "INTERNAL", "main");
        when(auditTaskRepository.findById(TASK_ID)).thenReturn(Optional.of(currentTask));
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());

        AuditTask previousTask = task(90L, "INTERNAL", "main");
        when(auditTaskRepository.findTopByProjectIdAndBranchNameAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "main", "INTERNAL", AuditTask.TaskStatus.success, TASK_ID))
                .thenReturn(Optional.of(previousTask));

        ProjectFinding staleSca = new ProjectFinding();
        staleSca.setId(701L);
        staleSca.setProject(project);
        staleSca.setKind("sca");
        staleSca.setFingerprint("sca:stale");
        staleSca.setStatus(FindingStatus.OPEN.getValue());
        staleSca.setLastSeenEngine("INTERNAL");
        staleSca.setLastSeenBranch("main");
        when(projectFindingRepository.findByProject_Id(PROJECT_ID))
                .thenReturn(Collections.singletonList(staleSca));

        findingMergeService.mergeTask(
                PROJECT_ID,
                TASK_ID,
                new FindingMergeCompleteness(true, false));

        verify(projectFindingRepository, never()).save(staleSca);
    }

    @Test
    void mergeTask_doesNotMarkAbsentFindingWhenEngineChanged() {
        when(properties.isAutoCloseEnabled()).thenReturn(true);

        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);
        AuditTask currentTask = task(TASK_ID, "JAVA_DEEP", "main");
        when(auditTaskRepository.findById(TASK_ID)).thenReturn(Optional.of(currentTask));
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());

        AuditTask previousTask = task(90L, "JAVA_DEEP", "main");
        when(auditTaskRepository.findTopByProjectIdAndBranchNameAndEngineAndStatusAndIdLessThanOrderByIdDesc(
                PROJECT_ID, "main", "JAVA_DEEP", AuditTask.TaskStatus.success, TASK_ID))
                .thenReturn(Optional.of(previousTask));

        ProjectFinding defaultEngineFinding = new ProjectFinding();
        defaultEngineFinding.setId(702L);
        defaultEngineFinding.setProject(project);
        defaultEngineFinding.setKind("sast");
        defaultEngineFinding.setFingerprint("sast:internal-only");
        defaultEngineFinding.setStatus(FindingStatus.OPEN.getValue());
        defaultEngineFinding.setLastSeenEngine("INTERNAL");
        defaultEngineFinding.setLastSeenBranch("main");
        when(projectFindingRepository.findByProject_Id(PROJECT_ID))
                .thenReturn(Collections.singletonList(defaultEngineFinding));

        findingMergeService.mergeTask(PROJECT_ID, TASK_ID);

        verify(projectFindingRepository, never()).save(defaultEngineFinding);
    }

    @Test
    void mergeTask_linksSastFindingWhenOnlyLineChanged() {
        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);

        Vulnerability current = sastVuln(12L, "Main.java", "88", "INJECTION", "rule-sql");
        current.setMethodName("query");
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.singletonList(current));
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());

        String currentFp = fingerprintService.sastFingerprintV3(PROJECT_ID, current);
        when(projectFindingRepository.findByProject_IdAndFingerprint(PROJECT_ID, currentFp))
                .thenReturn(Optional.empty());
        String v2Fp = fingerprintService.sastFingerprint(PROJECT_ID, current);
        when(projectFindingRepository.findByProject_IdAndFingerprint(PROJECT_ID, v2Fp))
                .thenReturn(Optional.empty());
        String legacyFp = fingerprintService.legacySastFingerprint(PROJECT_ID, current);
        when(projectFindingRepository.findByProject_IdAndFingerprint(PROJECT_ID, legacyFp))
                .thenReturn(Optional.empty());

        ProjectFinding existing = new ProjectFinding();
        existing.setId(801L);
        existing.setProject(project);
        existing.setKind("sast");
        existing.setFingerprint("sast|1|Main.java|42|INJECTION|rule-sql");
        existing.setStatus(FindingStatus.OPEN.getValue());
        existing.setOccurrenceCount(1);

        Vulnerability previous = sastVuln(9L, "Main.java", "42", "INJECTION", "rule-sql");
        previous.setMethodName("query");
        previous.setFindingId(801L);
        when(vulnerabilityRepository.findSastIdentityHistory(
                PROJECT_ID, "Main.java", "query", "INJECTION", "rule-sql"))
                .thenReturn(Collections.singletonList(previous));
        when(projectFindingRepository.findById(801L)).thenReturn(Optional.of(existing));
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> inv.getArgument(0));
        when(vulnerabilityRepository.save(any(Vulnerability.class))).thenAnswer(inv -> inv.getArgument(0));

        FindingMergeResult result = findingMergeService.mergeTask(PROJECT_ID, TASK_ID);

        assertEquals(0, result.getCreated());
        assertEquals(1, result.getLinked());
        ArgumentCaptor<Vulnerability> captor = ArgumentCaptor.forClass(Vulnerability.class);
        verify(vulnerabilityRepository).save(captor.capture());
        assertEquals(801L, captor.getValue().getFindingId());
        assertEquals("unchanged", captor.getValue().getDiffStatus());
    }

    @Test
    void retireEngineFindings_convertsOldEngineOpenSastToEngineSwitchFixedCandidate() {
        ProjectFinding stale = ledgerFinding(901L, "sast", FindingStatus.OPEN.getValue(), "INTERNAL");
        when(projectFindingRepository.findByProject_Id(PROJECT_ID))
                .thenReturn(Collections.singletonList(stale));
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> inv.getArgument(0));
        lenient().when(findingActivityService.snapshotFinding(any(ProjectFinding.class)))
                .thenAnswer(inv -> new HashMap<String, Object>());

        EngineRetireResult result = findingMergeService.retireEngineFindings(
                PROJECT_ID, "INTERNAL", "GO_DEEP", null);

        assertEquals(1, result.getRetired());
        assertEquals(FindingStatus.FIXED_CANDIDATE.getValue(), stale.getStatus());
        assertEquals(FindingResolutionTypes.ENGINE_SWITCH, stale.getResolutionType());
        assertEquals("engine_switch", stale.getLastStatusChangedBy());
        assertNotNull(stale.getFixedCandidateAt());
        verify(findingActivityService).log(eq(stale), eq("engine_switch"), any(), any(),
                eq("engine_switch"), any());
        verify(findingSnapshotSyncService).syncFindingStatusToLatestSnapshots(
                eq(PROJECT_ID), eq(901L), eq(FindingStatus.FIXED_CANDIDATE.getValue()));
        verify(findingDiffResultCache).invalidateProjectAfterCommit(PROJECT_ID);
    }

    @Test
    void retireEngineFindings_skipsCurrentEngineClosedAndScaFindings() {
        ProjectFinding currentEngine = ledgerFinding(911L, "sast", FindingStatus.OPEN.getValue(), "GO_DEEP");
        ProjectFinding closed = ledgerFinding(912L, "sast", FindingStatus.FIXED.getValue(), "INTERNAL");
        ProjectFinding sca = ledgerFinding(913L, "sca", FindingStatus.OPEN.getValue(), "INTERNAL");
        ProjectFinding noEngine = ledgerFinding(914L, "sast", FindingStatus.OPEN.getValue(), null);
        when(projectFindingRepository.findByProject_Id(PROJECT_ID))
                .thenReturn(Arrays.asList(currentEngine, closed, sca, noEngine));

        EngineRetireResult result = findingMergeService.retireEngineFindings(
                PROJECT_ID, "INTERNAL", "GO_DEEP", null);

        assertEquals(0, result.getRetired());
        verify(projectFindingRepository, never()).save(any(ProjectFinding.class));
        verify(findingActivityService, never()).log(any(), anyString(), any(), any(), anyString(), any());
        verify(findingDiffResultCache, never()).invalidateProjectAfterCommit(anyLong());
    }

    @Test
    void retireEngineFindings_isNoopWhenRegistryDisabled() {
        when(properties.isRegistryEnabled()).thenReturn(false);

        EngineRetireResult result = findingMergeService.retireEngineFindings(
                PROJECT_ID, "INTERNAL", "GO_DEEP", null);

        assertEquals(0, result.getRetired());
        verify(projectFindingRepository, never()).findByProject_Id(anyLong());
    }

    private ProjectFinding ledgerFinding(Long id, String kind, String status, String lastSeenEngine) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setProject(project(PROJECT_ID));
        finding.setKind(kind);
        finding.setStatus(status);
        finding.setLastSeenEngine(lastSeenEngine);
        return finding;
    }

    private Project project(Long id) {
        Project project = new Project();
        project.setId(id);
        project.setName("demo");
        return project;
    }

    private AuditTask task(Long id, String engine, String branch) {
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project(PROJECT_ID));
        task.setEngine(engine);
        task.setBranchName(branch);
        task.setStatus(AuditTask.TaskStatus.success);
        return task;
    }

    private Vulnerability sastVuln(Long id, String file, String line, String type, String slink) {
        Vulnerability vuln = new Vulnerability();
        vuln.setId(id);
        vuln.setProject(project(PROJECT_ID));
        vuln.setFile(file);
        vuln.setLine(line);
        vuln.setType(type);
        vuln.setSlink(slink);
        vuln.setSeverity("HIGH");
        vuln.setStatus("open");
        return vuln;
    }

    private ComponentVulnerability scaVuln(Long id, String ecosystem, String pkg, String vulnId) {
        ProjectComponent component = new ProjectComponent();
        component.setEcosystem(ecosystem);
        component.setPackageName(pkg);
        component.setVersion("1.0.0");

        ComponentVulnerability cv = new ComponentVulnerability();
        cv.setId(id);
        cv.setProject(project(PROJECT_ID));
        cv.setComponent(component);
        cv.setVulnId(vulnId);
        cv.setSeverity("HIGH");
        cv.setStatus("open");
        return cv;
    }
}
