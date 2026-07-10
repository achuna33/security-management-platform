package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.finding.VulnNumberAssignService;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.ProjectFindingSyncResultDto;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsFindingBatchSyncRequest;
import com.codeaudit.code_audit_backend.integration.vulnops.dto.VulnOpsFindingBatchSyncResult;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMapping;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingRepository;
import com.codeaudit.code_audit_backend.integration.vulnops.SystemMappingStatus;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;

import java.time.LocalDateTime;
import java.util.Collections;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VulnOpsFindingSyncServiceTest {

    private static final Long PROJECT_ID = 10L;
    private static final Long SYSTEM_ID = 20L;
    private static final Long TASK_ID = 100L;

    @Mock
    private VulnOpsIntegrationProperties properties;
    @Mock
    private VulnOpsApiClient apiClient;
    @Mock
    private SystemMappingRepository systemMappingRepository;
    @Mock
    private ProjectRepository projectRepository;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private SystemRepository systemRepository;
    @Mock
    private VulnNumberAssignService vulnNumberAssignService;
    @Mock
    private ObjectProvider<VulnOpsSystemSyncService> systemSyncServiceProvider;

    private VulnOpsFindingSyncService service;

    @BeforeEach
    void setUp() {
        service = new VulnOpsFindingSyncService(
                properties,
                apiClient,
                systemMappingRepository,
                projectRepository,
                projectFindingRepository,
                componentVulnerabilityRepository,
                vulnerabilityRepository,
                systemRepository,
                vulnNumberAssignService,
                systemSyncServiceProvider);

        lenient().when(apiClient.isConfigured()).thenReturn(true);
        lenient().when(systemSyncServiceProvider.getIfAvailable()).thenReturn(null);
        lenient().when(properties.getSyncFindingStatusSet())
                .thenReturn(FindingSyncEligibility.DEFAULT_SYNC_STATUSES);
        lenient().when(properties.getFindingBatchSize()).thenReturn(200);
        lenient().when(vulnNumberAssignService.ensureAssigned(any())).thenAnswer(inv -> inv.getArgument(0));
    }

    @Test
    void syncProjectIncludesConfirmedScaFindings() {
        Project project = project(PROJECT_ID, SYSTEM_ID);
        System system = system(SYSTEM_ID);
        SystemMapping mapping = mapping(SYSTEM_ID);

        ProjectFinding scaFinding = finding(17L, "sca", FindingStatus.CONFIRMED.getValue(), "sca|1|100|log4j|CVE-2021-44228");
        scaFinding.setVulnNo("AVUL-SCA-00000017");
        scaFinding.setTitle("log4j · CVE-2021-44228");

        ComponentVulnerability cv = scaSnapshot(scaFinding.getId(), TASK_ID);

        when(projectRepository.findById(PROJECT_ID)).thenReturn(Optional.of(project));
        when(systemMappingRepository.findBySastSystemId(SYSTEM_ID)).thenReturn(Optional.of(mapping));
        when(systemRepository.findById(SYSTEM_ID)).thenReturn(Optional.of(system));
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "sast"))
                .thenReturn(Collections.emptyList());
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "sca"))
                .thenReturn(Collections.singletonList(scaFinding));
        when(componentVulnerabilityRepository.findFirstByFindingIdAndAuditTaskId(17L, TASK_ID))
                .thenReturn(Optional.of(cv));
        when(apiClient.upsertFindingsBatch(any())).thenReturn(
                VulnOpsFindingBatchSyncResult.builder().total(1).created(1).build());

        service.syncProject(PROJECT_ID, TASK_ID);

        ArgumentCaptor<VulnOpsFindingBatchSyncRequest> captor =
                ArgumentCaptor.forClass(VulnOpsFindingBatchSyncRequest.class);
        verify(apiClient).upsertFindingsBatch(captor.capture());
        assertEquals(1, captor.getValue().getFindings().size());
        assertEquals("AICodeaudit-SCA", captor.getValue().getFindings().get(0).getSourceScanner());
        assertEquals("SCA组件漏洞", captor.getValue().getFindings().get(0).getType());
        assertEquals("CVE-2021-44228", captor.getValue().getFindings().get(0).getCveId());
        assertEquals("AVUL-SCA-00000017", captor.getValue().getFindings().get(0).getVulnNo());
        assertTrue(captor.getValue().getFindings().get(0).getDescription().contains("log4j"));
    }

    @Test
    void syncProjectSkipsOpenScaFindings() {
        Project project = project(PROJECT_ID, SYSTEM_ID);
        System system = system(SYSTEM_ID);
        SystemMapping mapping = mapping(SYSTEM_ID);

        ProjectFinding openSca = finding(18L, "sca", FindingStatus.OPEN.getValue(), "sca|fp");

        when(projectRepository.findById(PROJECT_ID)).thenReturn(Optional.of(project));
        when(systemMappingRepository.findBySastSystemId(SYSTEM_ID)).thenReturn(Optional.of(mapping));
        when(systemRepository.findById(SYSTEM_ID)).thenReturn(Optional.of(system));
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "sast"))
                .thenReturn(Collections.emptyList());
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "sca"))
                .thenReturn(Collections.singletonList(openSca));

        ProjectFindingSyncResultDto result = service.syncProject(PROJECT_ID, TASK_ID);

        assertEquals(0, result.getFindingCount());
        assertEquals(1, result.getSkipped());
    }

    private Project project(Long id, Long systemId) {
        Project project = new Project();
        project.setId(id);
        project.setSystemId(systemId);
        project.setVersion("1.0.0");
        return project;
    }

    private System system(Long id) {
        System system = new System();
        system.setId(id);
        system.setSystemName("测试系统");
        system.setSystemOwner("owner");
        return system;
    }

    private SystemMapping mapping(Long sastSystemId) {
        SystemMapping mapping = new SystemMapping();
        mapping.setSastSystemId(sastSystemId);
        mapping.setStatus(SystemMappingStatus.CONFIRMED.getCode());
        return mapping;
    }

    private ProjectFinding finding(Long id, String kind, String status, String fingerprint) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(id);
        finding.setKind(kind);
        finding.setStatus(status);
        finding.setFingerprint(fingerprint);
        finding.setFirstSeenAt(LocalDateTime.now());
        return finding;
    }

    private ComponentVulnerability scaSnapshot(Long findingId, Long taskId) {
        ProjectComponent component = new ProjectComponent();
        component.setEcosystem("maven");
        component.setPackageName("org.apache.logging.log4j:log4j-core");
        component.setVersion("2.14.1");
        component.setSourcePath("pom.xml");

        ComponentVulnerability cv = new ComponentVulnerability();
        cv.setFindingId(findingId);
        cv.setVulnId("CVE-2021-44228");
        cv.setSeverity("严重");
        cv.setSummary("Apache Log4j2 JNDI 注入漏洞");
        cv.setCvssScore(10.0);
        cv.setAffectedVersions("< 2.15.0");
        cv.setDetailsUrl("https://nvd.nist.gov/vuln/detail/CVE-2021-44228");
        cv.setReachable(true);
        cv.setComponent(component);
        return cv;
    }
}
