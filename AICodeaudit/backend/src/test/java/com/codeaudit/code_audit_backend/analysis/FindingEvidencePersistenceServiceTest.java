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

import com.fasterxml.jackson.databind.JsonNode;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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
    @Mock
    private com.codeaudit.code_audit_backend.analysis.chain.store.AuditChainStoreService auditChainStoreService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.FindingFingerprintService fingerprintService;
    @Mock
    private com.codeaudit.code_audit_backend.finding.VulnerabilityAiConclusionBackupService aiConclusionBackupService;
    @Mock
    private WorkerGraphChainBackfillService workerGraphChainBackfillService;

    private FindingEvidencePersistenceService service;

    @BeforeEach
    void setUp() {
        service = new FindingEvidencePersistenceService(
                vulnerabilityService, findingEvidenceRepository, new ObjectMapper(), auditChainStoreService,
                fingerprintService, aiConclusionBackupService, workerGraphChainBackfillService);
        // L3 回填默认空（lenient：有边链分支不触发调用）
        org.mockito.Mockito.lenient().when(workerGraphChainBackfillService.backfillIfFrameOnly(
                org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                org.mockito.ArgumentMatchers.anyList())).thenReturn(java.util.Collections.emptyList());
    }

    @Test
    void persistsCanonicalVerdictAndEvidenceMetadata() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        when(vulnerabilityService.addVulnerabilityReturnId(any(VulnerabilityDTO.class), eq(42L))).thenReturn(99L);
        when(findingEvidenceRepository.findFirstByProjectIdAndAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                any(), eq("run-1"), eq("fp-1"), eq("INTERNAL_FAST"))).thenReturn(Optional.empty());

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
        when(findingEvidenceRepository.findFirstByProjectIdAndAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                any(), eq("run-1"), eq("fp-1"), eq("INTERNAL_FAST"))).thenReturn(Optional.empty());

        Long vulnerabilityId = service.persist("run-1", finding, "{}", false);

        assertNull(vulnerabilityId);
        verify(vulnerabilityService, never()).addVulnerabilityReturnId(any(VulnerabilityDTO.class), any());
        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertNull(evidence.getValue().getVulnerabilityId());
        assertEquals("CANDIDATE", evidence.getValue().getProofStatus());
    }

    @Test
    void nullScoreAndNullVerdictBecomeCandidate045OnDtoAndEvidence() throws Exception {
        UnifiedFinding finding = finding(null);
        finding.setConfidenceScore(null);
        finding.setProofStatus(null);
        when(vulnerabilityService.addVulnerabilityReturnId(any(VulnerabilityDTO.class), eq(42L))).thenReturn(99L);
        when(findingEvidenceRepository.findFirstByProjectIdAndAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                any(), eq("run-1"), eq("fp-1"), eq("INTERNAL_FAST"))).thenReturn(Optional.empty());

        service.persist("run-1", finding, "{}", true);

        ArgumentCaptor<VulnerabilityDTO> vulnerability = ArgumentCaptor.forClass(VulnerabilityDTO.class);
        verify(vulnerabilityService).addVulnerabilityReturnId(vulnerability.capture(), eq(42L));
        assertEquals("CANDIDATE", vulnerability.getValue().getProofStatus());
        assertEquals(0.45d, vulnerability.getValue().getConfidenceScore(), 0.0001d);

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertEquals("CANDIDATE", evidence.getValue().getProofStatus());
        assertEquals(0.45d, evidence.getValue().getConfidenceScore(), 0.0001d);
        JsonNode envelope = new ObjectMapper().readTree(evidence.getValue().getEvidenceJson());
        assertEquals(0.45d, envelope.path("finding").path("confidenceScore").asDouble(), 0.0001d);
        assertEquals("staticVerdict", envelope.path("finding").path("scoreBreakdown").path("formula").asText());
        assertTrue(envelope.path("finding").path("scoreBreakdown").path("basePercent").isMissingNode());
    }

    @Test
    void presetCandidate09SurvivesPersistCaps() {
        UnifiedFinding finding = finding(FindingVerdict.CANDIDATE);
        finding.setConfidenceScore(0.9d);
        when(findingEvidenceRepository.findFirstByProjectIdAndAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                any(), eq("run-1"), eq("fp-1"), eq("INTERNAL_FAST"))).thenReturn(Optional.empty());

        service.persist("run-1", finding, "{}", false);

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertEquals(0.9d, evidence.getValue().getConfidenceScore(), 0.0001d);
    }

    @Test
    void labelsGoAstTaintAsPartialValueFlow() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setEngine("GO_DEEP");
        finding.setAlgorithmVersion("go-deep-ast-taint/3");
        when(findingEvidenceRepository.findFirstByProjectIdAndAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                any(), eq("run-go"), eq("fp-1"), eq("GO_DEEP"))).thenReturn(Optional.empty());

        service.persist("run-go", finding, "{}", false);

        ArgumentCaptor<FindingEvidence> evidence = ArgumentCaptor.forClass(FindingEvidence.class);
        verify(findingEvidenceRepository).save(evidence.capture());
        assertTrue(evidence.getValue().getEvidenceJson().contains("\"reason\":\"GO_VALUE_FLOW_PARTIAL\""));
    }

    @Test
    void labelsJavaDeepEvidenceAsPartialValueFlowWithoutClaimingCompleteness() {
        UnifiedFinding finding = finding(FindingVerdict.PROVEN);
        finding.setEngine("JAVA_DEEP");
        finding.setAlgorithmVersion("java-deep-semantic/1");
        when(findingEvidenceRepository.findFirstByProjectIdAndAnalysisRunIdAndFindingFingerprintAndEngineOrderByIdAsc(
                any(), eq("run-java-deep"), eq("fp-1"), eq("JAVA_DEEP"))).thenReturn(Optional.empty());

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
