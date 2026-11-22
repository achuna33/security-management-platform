package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.*;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.EvidenceSnapshotBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

class AssessmentPublisherTest {
    private final AuditPlanRepository plans = mock(AuditPlanRepository.class);
    private final AuditPlanUnitRepository units = mock(AuditPlanUnitRepository.class);
    private final AuditUnitAssessmentRepository assessments = mock(AuditUnitAssessmentRepository.class);
    private final ProjectRepository projects = mock(ProjectRepository.class);
    private final VulnerabilityRepository vulnerabilities = mock(VulnerabilityRepository.class);
    private final FindingEvidencePersistenceService writer = mock(FindingEvidencePersistenceService.class);
    private final EvidenceSnapshotBuilder snapshots = mock(EvidenceSnapshotBuilder.class);
    private final ObjectMapper mapper = new ObjectMapper();
    private final AssessmentPublisher publisher = new AssessmentPublisher(plans, units, assessments, projects,
            vulnerabilities, writer, snapshots, mapper);
    private AuditRunContext context;
    private AuditPlanEntity plan;
    private AuditUnitAssessmentEntity record;

    @BeforeEach
    void setup() throws Exception {
        context = new AuditRunContext();
        context.setProjectId(7L); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(1L);
        context.setPlanId(1L); context.setSnapshotId(3L); context.setArtifactRef("artifact");
        context.setArtifactSha256("sha"); context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config");
        context.setModelFingerprint("model"); context.setPromptDigest("prompt"); context.setSkillDigest("skills");
        context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); context.setPublicationMode("ENFORCE_V2");
        plan = new AuditPlanEntity();
        plan.setId(1L); plan.setProjectId(7L); plan.setContractVersion(2); plan.setRunFingerprint(context.fingerprint());
        plan.setSnapshotId(context.getSnapshotId()); plan.setOwnerKind(context.getOwnerKind()); plan.setOwnerId(context.getOwnerId());
        plan.setManifestJson(mapper.writeValueAsString(Collections.singletonMap("runContext", context)));
        when(projects.lockForAuditPublication(7L)).thenReturn(Optional.of(new Project()));
        when(plans.lockById(1L)).thenReturn(Optional.of(plan));
        AuditPlanUnitEntity unit = new AuditPlanUnitEntity();
        unit.setId(11L); unit.setPlanId(1L); unit.setCurrentAssessmentId(21L); unit.setUnitKey("entry-orders-1");
        when(units.lockUnit(1L, 11L)).thenReturn(Optional.of(unit));
        AuditUnitAssessment assessment = new AuditUnitAssessment();
        assessment.setValidatorVersion(AssessmentValidator.VERSION);
        AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
        finding.setFindingKey("audit-v2|stable-key"); finding.setCategory("OBJECT"); finding.setConclusion("Evidence-based result");
        finding.setOperationAnchor("repository.load"); finding.getEvidenceRefs().add("receipt");
        assessment.getFindings().add(finding);
        AuditUnitAssessment.Review review = new AuditUnitAssessment.Review();
        review.setPolicyVersion(AuditReviewPolicy.VERSION);
        review.setState("AGREED");
        review.setSelected(true);
        review.getPublishableFindingKeys().add(finding.getFindingKey());
        assessment.setReview(review);
        SourceEvidenceBundle source = new SourceEvidenceBundle();
        source.setSnapshotId(3L); source.setFile("Orders.java");
        source.setDeliveredRange(new SourceEvidenceBundle.Range(2, 1, 8, 1));
        assessment.getEvidenceMetadata().put("receipt", source);
        record = new AuditUnitAssessmentEntity();
        record.setId(21L); record.setPlanId(1L); record.setProjectId(7L); record.setPlanUnitId(11L);
        record.setRunFingerprint(context.fingerprint()); record.setAssessmentJson(mapper.writeValueAsString(assessment));
        record.setPublicationJson("{\"audit-v2|stable-key\":{\"state\":\"PENDING\"}}");
        when(assessments.lockForPublication(21L, 7L)).thenReturn(Optional.of(record));
        when(writer.persist(anyString(), any(UnifiedFinding.class), isNull(), anyBoolean())).thenReturn(101L);
    }

    @Test
    void repeatedPublicationReusesProjectionAndPreservesSemanticJson() throws Exception {
        String original = record.getAssessmentJson();
        publisher.publish(7L, 1L, 21L);
        publisher.publish(7L, 1L, 21L);
        verify(writer, times(1)).persist(eq("audit-assessment:21"), any(UnifiedFinding.class), isNull(), eq(true));
        assertEquals(original, record.getAssessmentJson());
        assertTrue(record.getPublicationJson().contains("PUBLISHED"));
        assertTrue(record.getPublicationJson().contains("101"));
    }

    @Test
    void sameStableFindingInAnotherSnapshotAddsEvidenceWithoutOverwritingUserLifecycle() throws Exception {
        Vulnerability existing = new Vulnerability(); existing.setId(101L); existing.setStatus("closed");
        when(vulnerabilities.findFirstByProjectIdAndFindingFingerprintOrderByIdAsc(7L, "audit-v2|stable-key"))
                .thenReturn(Optional.of(existing));
        publisher.publish(7L, 1L, 21L);
        ArgumentCaptor<UnifiedFinding> projection = ArgumentCaptor.forClass(UnifiedFinding.class);
        verify(writer).persist(anyString(), projection.capture(), isNull(), eq(false));
        assertEquals(101L, projection.getValue().getVulnerabilityId());
        assertEquals("closed", existing.getStatus());
    }

    @Test
    void shadowCannotReachProductionWriter() throws Exception {
        context.setPublicationMode("SHADOW_V2");
        plan.setManifestJson(mapper.writeValueAsString(Collections.singletonMap("runContext", context)));
        assertThrows(IllegalStateException.class, () -> publisher.publish(7L, 1L, 21L));
        verifyNoInteractions(writer, vulnerabilities);
    }

    @Test
    void writerFailureNeverReportsPublished() {
        when(writer.persist(anyString(), any(UnifiedFinding.class), isNull(), anyBoolean())).thenReturn(null);
        assertThrows(IllegalStateException.class, () -> publisher.publish(7L, 1L, 21L));
        assertFalse(record.getPublicationJson().contains("PUBLISHED"));
        verify(assessments, never()).saveAndFlush(any());
    }

    @Test
    void missingIndependentReviewKeepsFindingButCannotReachWriter() throws Exception {
        AuditUnitAssessment assessment = mapper.readValue(record.getAssessmentJson(), AuditUnitAssessment.class);
        assessment.setReview(null);
        record.setAssessmentJson(mapper.writeValueAsString(assessment));
        publisher.publish(7L, 1L, 21L);
        assertTrue(record.getPublicationJson().contains("BLOCKED_REVIEW"));
        assertEquals(1, mapper.readTree(record.getAssessmentJson()).path("findings").size());
        verifyNoInteractions(writer, vulnerabilities);
    }
}
