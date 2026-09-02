package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.FindingCommentRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import com.codeaudit.code_audit_backend.service.ProjectService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;

import java.util.Optional;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FindingTriageServiceTest {

    @Mock
    private FindingRegistryProperties properties;
    @Mock
    private FindingFingerprintService fingerprintService;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private FindingCommentRepository findingCommentRepository;
    @Mock
    private ProjectService projectService;
    @Mock
    private FindingActivityService findingActivityService;
    @Mock
    private FindingSnapshotSyncService findingSnapshotSyncService;
    @Mock
    private FindingEventPublisher findingEventPublisher;
    @Mock
    private FindingQueryService findingQueryService;
    @Mock
    private FindingDiffResultCache findingDiffResultCache;
    @Mock
    private ObjectProvider<VulnOpsFindingSyncService> vulnOpsFindingSyncServiceProvider;

    @InjectMocks
    private FindingTriageService findingTriageService;

    @Test
    void updateSastStatus_registryDisabledInvalidatesProjectDiffCache() {
        Project project = new Project();
        project.setId(7L);
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setId(11L);
        vulnerability.setProject(project);
        vulnerability.setStatus(FindingStatus.OPEN.getValue());

        when(properties.isRegistryEnabled()).thenReturn(false);
        when(vulnerabilityRepository.findById(11L)).thenReturn(Optional.of(vulnerability));
        when(vulnerabilityRepository.save(any(Vulnerability.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        findingTriageService.updateSastStatus(
                11L, FindingStatus.CONFIRMED.getValue(), "tester");

        verify(findingDiffResultCache).invalidateProjectAfterCommit(7L);
    }
}
