package com.codeaudit.code_audit_backend.agent;

import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.finding.FindingDiffResultCache;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentFinding;
import com.codeaudit.code_audit_backend.model.SecurityAgentRun;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentFindingRepository;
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
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class SecurityAgentFindingPersistenceServiceTest {

    @Mock
    private ProjectService projectService;
    @Mock
    private ProjectFindingRepository projectFindingRepository;
    @Mock
    private SecurityAgentFindingRepository securityAgentFindingRepository;
    @Mock
    private FindingDiffResultCache findingDiffResultCache;

    private SecurityAgentFindingPersistenceService service;

    @BeforeEach
    void setUp() {
        service = new SecurityAgentFindingPersistenceService(
                projectService, projectFindingRepository, securityAgentFindingRepository,
                findingDiffResultCache);
    }

    @Test
    void persistsAgentSnapshotAndLinksProjectLedger() {
        Project project = new Project();
        project.setId(7L);
        when(projectService.getProjectEntityById(7L)).thenReturn(project);
        when(projectFindingRepository.findByProject_IdAndFingerprint(7L, "agent|fp"))
                .thenReturn(Optional.empty());
        when(projectFindingRepository.save(any(ProjectFinding.class))).thenAnswer(invocation -> {
            ProjectFinding finding = invocation.getArgument(0);
            finding.setId(88L);
            return finding;
        });
        when(securityAgentFindingRepository.save(any(SecurityAgentFinding.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        SecurityAgentRun run = new SecurityAgentRun();
        run.setId(5L);
        run.setProjectId(7L);
        run.setAuditTaskId(9L);
        SecurityAgentCandidate candidate = SecurityAgentCandidate.builder()
                .module("CONFIG")
                .ruleKey("CONFIG_PLAINTEXT_SECRET")
                .ruleVersion("2026.07.1")
                .fingerprint("agent|fp")
                .title("明文凭据")
                .severity("高危")
                .filePath("application.yml")
                .lineNumber(3)
                .confidence(0.95D)
                .evidenceLevel("E1")
                .verificationStatus("STATIC_EVIDENCE")
                .description("description")
                .recommendation("recommendation")
                .evidenceJson("{\"value\":\"[REDACTED]\"}")
                .build();

        service.persist(run, Collections.singletonList(candidate));

        ArgumentCaptor<ProjectFinding> ledgerCaptor = ArgumentCaptor.forClass(ProjectFinding.class);
        verify(projectFindingRepository).save(ledgerCaptor.capture());
        assertEquals("agent", ledgerCaptor.getValue().getKind());
        assertEquals(Long.valueOf(9L), ledgerCaptor.getValue().getLastSeenTaskId());

        ArgumentCaptor<SecurityAgentFinding> snapshotCaptor =
                ArgumentCaptor.forClass(SecurityAgentFinding.class);
        verify(securityAgentFindingRepository).save(snapshotCaptor.capture());
        assertEquals(Long.valueOf(88L), snapshotCaptor.getValue().getFindingId());
        assertEquals("CONFIG", snapshotCaptor.getValue().getModule());
        assertEquals("2026.07.1", snapshotCaptor.getValue().getRuleVersion());
        assertEquals("E1", snapshotCaptor.getValue().getEvidenceLevel());
        assertEquals(SecurityAgentReviewStatus.UNREVIEWED.value(),
                snapshotCaptor.getValue().getReviewStatus());
        assertEquals(SecurityAgentVerificationStatus.STATIC_DETECTED.value(),
                snapshotCaptor.getValue().getVerificationStatus());
        assertNotNull(snapshotCaptor.getValue().getEvidenceJson());
    }

    @Test
    void persistsRejectedCandidateWithoutMaterializingProjectFinding() {
        Project project = new Project();
        project.setId(7L);
        when(projectService.getProjectEntityById(7L)).thenReturn(project);
        when(securityAgentFindingRepository.save(any(SecurityAgentFinding.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        SecurityAgentRun run = new SecurityAgentRun();
        run.setId(5L);
        run.setProjectId(7L);
        run.setAuditTaskId(9L);
        SecurityAgentCandidate candidate = SecurityAgentCandidate.builder()
                .module("AUTHZ")
                .ruleKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED")
                .ruleVersion("2026.07.1")
                .fingerprint("agent|rejected")
                .title("对象级授权候选")
                .severity("HIGH")
                .confidence(0.9D)
                .evidenceLevel("E1")
                .verificationStatus("STATIC_DETECTED")
                .evidenceJson("{}")
                .build();
        SecurityAgentReviewDecision decision = SecurityAgentReviewDecision.builder()
                .fingerprint("agent|rejected")
                .status(SecurityAgentReviewStatus.REJECTED.value())
                .reasonCode("INSUFFICIENT_EVIDENCE")
                .reason("未证明资源操作路径")
                .build();

        service.persist(run, Collections.singletonList(candidate),
                Collections.singletonList(decision));

        verify(projectFindingRepository, never()).save(any(ProjectFinding.class));
        ArgumentCaptor<SecurityAgentFinding> snapshotCaptor =
                ArgumentCaptor.forClass(SecurityAgentFinding.class);
        verify(securityAgentFindingRepository).save(snapshotCaptor.capture());
        assertEquals(null, snapshotCaptor.getValue().getFindingId());
        assertEquals(SecurityAgentReviewStatus.REJECTED.value(),
                snapshotCaptor.getValue().getReviewStatus());
        assertEquals(SecurityAgentVerificationStatus.AI_REJECTED.value(),
                snapshotCaptor.getValue().getVerificationStatus());
        assertTrue(snapshotCaptor.getValue().getReviewReason().contains("INSUFFICIENT_EVIDENCE"));
    }

    @Test
    void persistsDisprovedCandidateWithoutMaterializingProjectFinding() {
        Project project = new Project();
        project.setId(7L);
        when(projectService.getProjectEntityById(7L)).thenReturn(project);
        when(securityAgentFindingRepository.save(any(SecurityAgentFinding.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));

        SecurityAgentRun run = new SecurityAgentRun();
        run.setId(5L);
        run.setProjectId(7L);
        run.setAuditTaskId(9L);
        SecurityAgentCandidate candidate = SecurityAgentCandidate.builder()
                .module("AUTHZ")
                .ruleKey("AUTHZ_OBJECT_SCOPE_NOT_ENFORCED")
                .ruleVersion("2026.07.1")
                .fingerprint("agent|disproved")
                .title("对象级授权候选")
                .severity("HIGH")
                .confidence(0.9D)
                .evidenceLevel("E3")
                .verificationStatus(SecurityAgentVerificationStatus.DISPROVED.value())
                .evidenceJson("{}")
                .build();

        service.persist(run, Collections.singletonList(candidate));

        verify(projectFindingRepository, never()).save(any(ProjectFinding.class));
        ArgumentCaptor<SecurityAgentFinding> snapshotCaptor =
                ArgumentCaptor.forClass(SecurityAgentFinding.class);
        verify(securityAgentFindingRepository).save(snapshotCaptor.capture());
        assertEquals(null, snapshotCaptor.getValue().getFindingId());
        assertEquals(SecurityAgentVerificationStatus.DISPROVED.value(),
                snapshotCaptor.getValue().getVerificationStatus());
    }
}
