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

import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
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
                vulnNumberAssignService);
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

        String fp = fingerprintService.sastFingerprint(PROJECT_ID, vuln);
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

        String fp = fingerprintService.sastFingerprint(PROJECT_ID, vuln);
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
    void mergeTask_autoClosesAbsentScaWhenEnabled() {
        when(properties.isAutoCloseEnabled()).thenReturn(true);
        when(properties.isAutoCloseReviewRequired()).thenReturn(true);

        Project project = project(PROJECT_ID);
        when(projectService.getProjectEntityById(PROJECT_ID)).thenReturn(project);
        when(vulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());
        when(componentVulnerabilityRepository.findByAuditTaskId(TASK_ID)).thenReturn(Collections.emptyList());

        AuditTask previousTask = new AuditTask();
        previousTask.setId(90L);
        when(auditTaskRepository.findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                PROJECT_ID, AuditTask.TaskStatus.success, TASK_ID))
                .thenReturn(Optional.of(previousTask));

        ProjectFinding staleSca = new ProjectFinding();
        staleSca.setId(700L);
        staleSca.setProject(project);
        staleSca.setKind("sca");
        staleSca.setFingerprint("sca:stale");
        staleSca.setStatus(FindingStatus.OPEN.getValue());
        when(projectFindingRepository.findByProject_Id(PROJECT_ID))
                .thenReturn(Collections.singletonList(staleSca));
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(inv -> inv.getArgument(0));

        findingMergeService.mergeTask(PROJECT_ID, TASK_ID);

        ArgumentCaptor<ProjectFinding> captor = ArgumentCaptor.forClass(ProjectFinding.class);
        verify(projectFindingRepository).save(captor.capture());
        assertEquals(FindingStatus.FIXED.getValue(), captor.getValue().getStatus());
        assertEquals(FindingResolutionTypes.PENDING_CODE_FIXED, captor.getValue().getResolutionType());
    }

    private Project project(Long id) {
        Project project = new Project();
        project.setId(id);
        project.setName("demo");
        return project;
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
