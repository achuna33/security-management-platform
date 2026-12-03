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
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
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
    private SecurityAgentFindingRepository securityAgentFindingRepository;
    @Mock
    private SystemRepository systemRepository;
    @Mock
    private VulnNumberAssignService vulnNumberAssignService;
    @Mock
    private ObjectProvider<VulnOpsSystemSyncService> systemSyncServiceProvider;
    @Mock
    private ObjectProvider<com.codeaudit.code_audit_backend.integration.vulnops.SastRuleNameSupplier> ruleNameSupplierProvider;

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
                securityAgentFindingRepository,
                systemRepository,
                vulnNumberAssignService,
                systemSyncServiceProvider,
                ruleNameSupplierProvider);

        lenient().when(apiClient.isConfigured()).thenReturn(true);
        lenient().when(systemSyncServiceProvider.getIfAvailable()).thenReturn(null);
        lenient().when(ruleNameSupplierProvider.getIfAvailable()).thenReturn(null);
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
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "agent"))
                .thenReturn(Collections.emptyList());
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
        assertTrue(captor.getValue().getFindings().get(0).getDescription().contains("Log4j2"));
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
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "agent"))
                .thenReturn(Collections.emptyList());

        ProjectFindingSyncResultDto result = service.syncProject(PROJECT_ID, TASK_ID);

        assertEquals(0, result.getFindingCount());
        assertEquals(1, result.getSkipped());
    }

    @Test
    void syncProjectMapsConfirmedSecurityAgentFinding() {
        Project project = project(PROJECT_ID, SYSTEM_ID);
        System system = system(SYSTEM_ID);
        SystemMapping mapping = mapping(SYSTEM_ID);
        ProjectFinding agentFinding = finding(
                19L, "agent", FindingStatus.CONFIRMED.getValue(), "agent|fp");
        agentFinding.setTitle("配置中存在明文敏感凭据");

        SecurityAgentFinding snapshot = new SecurityAgentFinding();
        snapshot.setFindingId(19L);
        snapshot.setAuditTaskId(TASK_ID);
        snapshot.setModule("CONFIG");
        snapshot.setRuleKey("CONFIG_PLAINTEXT_SECRET");
        snapshot.setTitle(agentFinding.getTitle());
        snapshot.setSeverity("高危");
        snapshot.setFilePath("application.yml");
        snapshot.setLineNumber(3);
        snapshot.setConfidence(0.95D);
        snapshot.setVerificationStatus("STATIC_EVIDENCE");
        snapshot.setDescription("配置项使用了字面量敏感值");
        snapshot.setRecommendation("改用 Secret");
        snapshot.setEvidenceJson("{\"value\":\"[REDACTED]\"}");

        when(projectRepository.findById(PROJECT_ID)).thenReturn(Optional.of(project));
        when(systemMappingRepository.findBySastSystemId(SYSTEM_ID)).thenReturn(Optional.of(mapping));
        when(systemRepository.findById(SYSTEM_ID)).thenReturn(Optional.of(system));
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "sast"))
                .thenReturn(Collections.emptyList());
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "sca"))
                .thenReturn(Collections.emptyList());
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "agent"))
                .thenReturn(Collections.singletonList(agentFinding));
        when(securityAgentFindingRepository
                .findFirstByFindingIdAndAuditTaskIdOrderByIdDesc(19L, TASK_ID))
                .thenReturn(Optional.of(snapshot));
        when(apiClient.upsertFindingsBatch(any())).thenReturn(
                VulnOpsFindingBatchSyncResult.builder().total(1).created(1).build());

        service.syncProject(PROJECT_ID, TASK_ID);

        ArgumentCaptor<VulnOpsFindingBatchSyncRequest> captor =
                ArgumentCaptor.forClass(VulnOpsFindingBatchSyncRequest.class);
        verify(apiClient).upsertFindingsBatch(captor.capture());
        assertEquals("AICodeaudit-Security-Agent",
                captor.getValue().getFindings().get(0).getSourceScanner());
        assertEquals("Security Agent-CONFIG",
                captor.getValue().getFindings().get(0).getType());
        assertTrue(captor.getValue().getFindings().get(0).getVulContent()
                .contains("CONFIG_PLAINTEXT_SECRET"));
    }

    @Test
    void syncProjectIncludesDetailedSastContext() {
        Project project = project(PROJECT_ID, SYSTEM_ID);
        System system = system(SYSTEM_ID);
        SystemMapping mapping = mapping(SYSTEM_ID);

        ProjectFinding sastFinding = finding(
                22L, "sast", FindingStatus.CONFIRMED.getValue(),
                "sast|v2|42|com.demo.UserController|method:download|任意文件读取|java.io.FileReader.<init>");
        sastFinding.setTitle("FileReader-任意文件读取漏洞");
        sastFinding.setSeverity("高危");
        sastFinding.setVulnNo("AVUL-SAST-00000022");
        sastFinding.setAiAuditConclusion("存在漏洞！");
        sastFinding.setOccurrenceCount(3);
        sastFinding.setLastSeenEngine("codeql");
        sastFinding.setLastSeenBranch("main");
        sastFinding.setLastSeenAt(LocalDateTime.of(2026, 8, 3, 10, 0));

        Vulnerability snapshot = new Vulnerability();
        snapshot.setFindingId(22L);
        snapshot.setName("FileReader-任意文件读取漏洞");
        snapshot.setType("FileReader-任意文件读取漏洞");
        snapshot.setSeverity("高危");
        snapshot.setFile("src/main/java/com/demo/UserController.java");
        snapshot.setLine("88");
        snapshot.setColumnNumber(17);
        snapshot.setMethodName("download");
        snapshot.setHit(true);
        snapshot.setSlink("sast|path-traversal|FileReader");
        snapshot.setSourceLink("https://git.example.com/demo/UserController.java#L88");
        snapshot.setDescription("用户输入的文件名未经规范化校验直接传入 FileReader，攻击者可读取任意文件。");
        snapshot.setCallGraph("UserController.download -> FileService.read -> java.io.FileReader.<init>");
        snapshot.setAiAuditResult("source_ok: 是\nsink_ok: 是\npath_ok: 是\n结论: 存在漏洞！");
        snapshot.setRecommendation("限制读取目录，使用 Path.normalize 后校验仍位于允许的根目录内。");

        when(projectRepository.findById(PROJECT_ID)).thenReturn(Optional.of(project));
        when(systemMappingRepository.findBySastSystemId(SYSTEM_ID)).thenReturn(Optional.of(mapping));
        when(systemRepository.findById(SYSTEM_ID)).thenReturn(Optional.of(system));
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "sast"))
                .thenReturn(Collections.singletonList(sastFinding));
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "sca"))
                .thenReturn(Collections.emptyList());
        when(projectFindingRepository.findByProject_IdAndKind(PROJECT_ID, "agent"))
                .thenReturn(Collections.emptyList());
        when(vulnerabilityRepository.findFirstByFindingIdAndAuditTaskId(22L, TASK_ID))
                .thenReturn(Optional.of(snapshot));
        when(apiClient.upsertFindingsBatch(any())).thenReturn(
                VulnOpsFindingBatchSyncResult.builder().total(1).created(1).build());

        service.syncProject(PROJECT_ID, TASK_ID);

        ArgumentCaptor<VulnOpsFindingBatchSyncRequest> captor =
                ArgumentCaptor.forClass(VulnOpsFindingBatchSyncRequest.class);
        verify(apiClient).upsertFindingsBatch(captor.capture());

        String description = captor.getValue().getFindings().get(0).getDescription();
        String detail = captor.getValue().getFindings().get(0).getVulContent();
        assertTrue(description.contains("## 漏洞概述"));
        assertTrue(description.contains("用户输入的文件名未经规范化校验"));
        assertTrue(description.contains("src/main/java/com/demo/UserController.java"));
        assertTrue(detail.contains("## 漏洞全貌"));
        assertTrue(detail.contains("UserController.download -> FileService.read"));
        assertTrue(detail.contains("source_ok: 是"));
        assertTrue(detail.contains("AVUL-SAST-00000022"));
        assertTrue(detail.contains("sast|v2|42"));
    }

    @Test
    void syncProjectIfEnabledSkipsWhenMappingSyncDisabled() {
        Project project = project(PROJECT_ID, SYSTEM_ID);
        SystemMapping mapping = mapping(SYSTEM_ID);
        mapping.setSyncEnabled(Boolean.FALSE);

        when(properties.isAutoSyncFindingsOnScan()).thenReturn(true);
        when(projectRepository.findById(PROJECT_ID)).thenReturn(Optional.of(project));
        when(systemMappingRepository.findBySastSystemId(SYSTEM_ID)).thenReturn(Optional.of(mapping));

        service.syncProjectIfEnabled(PROJECT_ID, TASK_ID);

        verify(apiClient, never()).upsertFindingsBatch(any());
    }

    @Test
    void syncFindingOnChangeIfNeededSkipsWhenMappingSyncDisabled() {
        Project project = project(PROJECT_ID, SYSTEM_ID);
        ProjectFinding finding = finding(21L, "sast", FindingStatus.CONFIRMED.getValue(), "sast|fp");
        finding.setProject(project);
        SystemMapping mapping = mapping(SYSTEM_ID);
        mapping.setSyncEnabled(Boolean.FALSE);

        when(projectFindingRepository.findById(21L)).thenReturn(Optional.of(finding));
        when(systemMappingRepository.findBySastSystemId(SYSTEM_ID)).thenReturn(Optional.of(mapping));

        assertFalse(service.syncFindingOnChangeIfNeeded(21L));
        verify(apiClient, never()).upsertFindingsBatch(any());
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
