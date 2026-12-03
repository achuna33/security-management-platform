package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.integration.vulnops.VulnOpsFindingSyncService;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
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

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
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
    @Mock
    private FindingTaskPresenceService presenceService;

    @InjectMocks
    private FindingTriageService findingTriageService;

    @Test
    void rejectAutoClose_remembersDismissedEvidenceAndReason() {
        Project project = new Project();
        project.setId(7L);
        ProjectFinding candidate = new ProjectFinding();
        candidate.setId(21L);
        candidate.setProject(project);
        candidate.setStatus(FindingStatus.FIXED_CANDIDATE.getValue());
        candidate.setResolutionType(FindingResolutionTypes.PENDING_CODE_FIXED);
        candidate.setLastAbsentTaskId(300L);
        candidate.setAbsentCount(1);
        Map<String, Object> evidence = new HashMap<String, Object>();
        evidence.put("code", "FILE_MODIFIED");
        when(findingQueryService.loadFinding(7L, 21L)).thenReturn(candidate);
        when(presenceService.readMap(any())).thenReturn(evidence);
        when(projectFindingRepository.save(candidate)).thenReturn(candidate);

        findingTriageService.rejectAutoClose(7L, 21L, "alice", "扫描器对该模式存在盲区");

        assertEquals(FindingStatus.OPEN.getValue(), candidate.getStatus());
        assertEquals("扫描器对该模式存在盲区", candidate.getRemark());
        assertNull(candidate.getResolutionType());
        assertNull(candidate.getLastAbsentTaskId());
        assertEquals(0, candidate.getAbsentCount());
        assertNotNull(candidate.getAbsenceDismissedAt());
        assertEquals("alice", candidate.getAbsenceDismissedBy());
        // 驳回时的证据等级被记下：之后的扫描里证据没有升级就不再重提
        assertEquals("FILE_MODIFIED", candidate.getAbsenceDismissedEvidence());
        verify(findingActivityService).log(eq(candidate), eq("auto_close_reject"), any(), any(),
                eq("alice"), eq(300L));
    }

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
