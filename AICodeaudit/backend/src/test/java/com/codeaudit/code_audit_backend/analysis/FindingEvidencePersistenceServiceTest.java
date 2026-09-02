package com.codeaudit.code_audit_backend.analysis;

import com.codeaudit.code_audit_backend.dto.VulnerabilityDTO;
import com.codeaudit.code_audit_backend.model.FindingEvidence;
import com.codeaudit.code_audit_backend.repository.FindingEvidenceRepository;
import com.codeaudit.code_audit_backend.service.VulnerabilityService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class FindingEvidencePersistenceServiceTest {

    @Mock
    private VulnerabilityService vulnerabilityService;
    @Mock
    private FindingEvidenceRepository findingEvidenceRepository;

    private FindingEvidencePersistenceService service;

    @BeforeEach
    void setUp() {
        service = new FindingEvidencePersistenceService(
                vulnerabilityService, findingEvidenceRepository, new ObjectMapper());
    }

    @Test
    void persistsCanonicalVerdictAndEvidenceMetadata() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        when(vulnerabilityService.addVulnerabilityReturnId(any(VulnerabilityDTO.class), eq(42L))).thenReturn(99L);
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        Long vulnerabilityId = service.persist("run-1", finding, "{\"relationship\":\"x->z\"}", true);

        assertEquals(Long.valueOf(99L), vulnerabilityId);
        ArgumentCaptor<VulnerabilityDTO> vulnerability = ArgumentCaptor.forClass(VulnerabilityDTO.class);
        verify(vulnerabilityService).addVulnerabilityReturnId(vulnerability.capture(), eq(42L));
        assertEquals("PROVEN", vulnerability.getValue().getProofStatus());
        assertEquals(Boolean.TRUE, vulnerability.getValue().getHit());
        assertEquals("sink.Type", vulnerability.getValue().getFile());

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertEquals("rule-v2", evidence.getValue().getRuleVersion());
        assertEquals("internal-default/1", evidence.getValue().getEngineVersion());
        assertEquals("taint-v2", evidence.getValue().getAlgorithmVersion());
        assertEquals("PROVEN", evidence.getValue().getProofStatus());
        assertTrue(evidence.getValue().getEvidenceJson().contains("\"schemaVersion\":\"finding-evidence/v1\""));
        assertTrue(evidence.getValue().getEvidenceJson().contains("\"reason\":\"METHOD_PATH_ONLY\""));
        assertTrue(evidence.getValue().getEvidenceJson().contains("SOURCE"));
    }

    @Test
    void keepsFilteredCandidateAsEvidenceWithoutCreatingVulnerability() {
        UnifiedFinding finding = finding(FindingVerdict.CANDIDATE);
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-1", "fp-1", "INTERNAL_FAST")).thenReturn(Optional.empty());

        Long vulnerabilityId = service.persist("run-1", finding, "{}", false);

        assertNull(vulnerabilityId);
        verify(vulnerabilityService, never()).addVulnerabilityReturnId(any(VulnerabilityDTO.class), any());
        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertNull(evidence.getValue().getVulnerabilityId());
        assertEquals("CANDIDATE", evidence.getValue().getProofStatus());
    }

    @Test
    void labelsJavaDeepEvidenceAsPartialValueFlowWithoutClaimingCompleteness() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setEngine("JAVA_DEEP");
        finding.setAlgorithmVersion("java-deep-semantic/1");
        when(findingEvidenceRepository.findFirstByAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                "run-java-deep", "fp-1", "JAVA_DEEP")).thenReturn(Optional.empty());

        service.persist("run-java-deep", finding, "{}", false);

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertTrue(evidence.getValue().getEvidenceJson().contains("\"complete\":false"));
        assertTrue(evidence.getValue().getEvidenceJson().contains("\"reason\":\"VALUE_FLOW_PARTIAL\""));
    }

    private UnifiedFinding finding(FindingVerdict verdict) {
        EvidenceStep source = EvidenceStep.builder()
                .sequence(0).kind("SOURCE").role("SOURCE").logicalId("source.Type.entry()V").build();
        EvidenceStep sink = EvidenceStep.builder()
                .sequence(1).kind("SINK").role("SINK").file("sink.Type").line(88)
                .methodName("execute").logicalId("sink.Type.execute()V").build();
        return UnifiedFinding.builder()
                .findingKey("fp-1")
                .projectId(7L)
                .auditTaskId(42L)
                .engine("INTERNAL_FAST")
                .engineVersion("internal-default/1")
                .algorithmVersion("taint-v2")
                .ruleCode("DEFAULT-11")
                .ruleVersion("rule-v2")
                .rulePattern("sink.*")
                .title("SQL injection")
                .description("description")
                .recommendation("recommendation")
                .type("SQL_INJECTION")
                .severity("HIGH")
                .file("sink.Type")
                .line(88)
                .methodName("execute")
                .proofStatus(verdict)
                .confidenceScore(0.95d)
                .evidence(Arrays.asList(source, sink))
                .build();
    }
}
