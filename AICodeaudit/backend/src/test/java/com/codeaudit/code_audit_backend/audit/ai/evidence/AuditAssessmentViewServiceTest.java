package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.security.SecurityAgentAuthorizationService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.data.domain.PageImpl;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;

class AuditAssessmentViewServiceTest {
    AuditPlanRepository plans = mock(AuditPlanRepository.class);
    AuditPlanUnitRepository units = mock(AuditPlanUnitRepository.class);
    AuditUnitAssessmentRepository assessments = mock(AuditUnitAssessmentRepository.class);
    AuditEvidenceSnapshotRepository snapshots = mock(AuditEvidenceSnapshotRepository.class);
    SecurityAgentAuthorizationService authorization = mock(SecurityAgentAuthorizationService.class);
    AuditAssessmentViewService service = new AuditAssessmentViewService(plans, units, assessments, snapshots,
            authorization, new ObjectMapper());
    AuditPlanEntity plan;

    @BeforeEach
    void setup() {
        plan = new AuditPlanEntity();
        plan.setId(1L);
        plan.setProjectId(7L);
        plan.setSnapshotId(3L);
        plan.setContractVersion(2);
        plan.setRunFingerprint("fingerprint");
        when(plans.findById(1L)).thenReturn(Optional.of(plan));
        when(authorization.canViewExistingProject(7L)).thenReturn(true);
    }

    @Test
    void authorizationRunsBeforeAnyUnitOrAssessmentRead() {
        when(authorization.canViewExistingProject(7L)).thenReturn(false);
        assertEquals(403, assertThrows(ResponseStatusException.class, () -> service.units(1L, 0, 20)).getRawStatusCode());
        assertThrows(ResponseStatusException.class, () -> service.assessment(1L, 8L));
        verifyNoInteractions(units, assessments, snapshots);
    }

    @Test
    void assessmentMustMatchPlanProjectAndFingerprint() {
        AuditUnitAssessmentEntity other = new AuditUnitAssessmentEntity();
        other.setPlanId(9L);
        other.setRunFingerprint("fingerprint");
        when(assessments.findByIdAndProjectId(8L, 7L)).thenReturn(Optional.of(other));
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> service.assessment(1L, 8L)).getRawStatusCode());
        other.setPlanId(1L);
        other.setRunFingerprint("stale");
        assertThrows(ResponseStatusException.class, () -> service.assessment(1L, 8L));
    }

    @Test
    void historicalClosedAssessmentIsReadOnlyAndNoLongerInflatesCurrentClosure() throws Exception {
        AuditPlanUnitEntity unit = unit(11L, "COMPLETED", "CLOSED", 21L);
        AuditUnitAssessmentEntity record = record(21L, 11L, "CLOSED", "[]", "{}");
        AuditUnitAssessment old = AssessmentSourceProofFixture.closed(); old.setValidatorVersion("assessment-validator/2.0");
        String original = new ObjectMapper().writeValueAsString(old); record.setAssessmentJson(original);
        when(assessments.findByIdAndProjectId(21L, 7L)).thenReturn(Optional.of(record));
        when(units.findByPlanIdOrderByIdAsc(1L)).thenReturn(Collections.singletonList(unit));
        when(units.findByPlanIdOrderByIdAsc(eq(1L), any(org.springframework.data.domain.Pageable.class)))
                .thenReturn(new PageImpl<>(Collections.singletonList(unit)));
        snapshot();
        com.fasterxml.jackson.databind.JsonNode projected = (com.fasterxml.jackson.databind.JsonNode) service.assessment(1L, 21L).get("assessment");
        assertEquals("CLOSED", projected.path("recordedSemanticCoverage").asText());
        assertEquals("OPEN", projected.path("semanticCoverage").asText());
        assertEquals("HISTORICAL_VALIDATOR_REASSESSMENT_REQUIRED", projected.path("coverageValidationReason").asText());
        assertEquals(0, service.coverage(1L).get("closedUnits"));
        Map<?, ?> row = (Map<?, ?>) ((List<?>) service.legacyUnits(1L, 0, 20).get("units")).get(0);
        assertEquals("PENDING", row.get("status")); assertEquals("CLOSED", row.get("recordedSemanticCoverage"));
        assertEquals("OPEN", row.get("semanticCoverage")); assertEquals(original, record.getAssessmentJson());
        verify(assessments, never()).save(any(AuditUnitAssessmentEntity.class));
        verify(units, never()).save(any(AuditPlanUnitEntity.class));
    }

    @Test
    void currentValidatorLabelCannotReplaceMissingSourceScopeProof() throws Exception {
        AuditUnitAssessmentEntity record = record(21L, 11L, "CLOSED", "[]", "{}");
        AuditUnitAssessment inconsistent = AssessmentSourceProofFixture.closed(); inconsistent.getSourceRequirements().clear();
        record.setAssessmentJson(new ObjectMapper().writeValueAsString(inconsistent));
        when(assessments.findByIdAndProjectId(21L, 7L)).thenReturn(Optional.of(record));
        com.fasterxml.jackson.databind.JsonNode projected = (com.fasterxml.jackson.databind.JsonNode) service.assessment(1L, 21L).get("assessment");
        assertEquals("OPEN", projected.path("semanticCoverage").asText());
        assertEquals("SOURCE_SCOPE_PROOF_MISSING", projected.path("coverageValidationReason").asText());
    }

    @Test
    void executionDispositionCannotStandInForSemanticClosureOrReview() {
        AuditPlanUnitEntity closed = unit(11L, "COMPLETED", "CLOSED", 21L);
        AuditPlanUnitEntity failed = unit(12L, "FAILED", "OPEN", null);
        AuditPlanUnitEntity review = unit(13L, "COMPLETED", "OPEN", 23L);
        when(units.findByPlanIdOrderByIdAsc(1L)).thenReturn(Arrays.asList(closed, failed, review));
        when(assessments.findByIdAndProjectId(21L, 7L)).thenReturn(Optional.of(record(21L, 11L, "CLOSED", "[]", "{}")));
        when(assessments.findByIdAndProjectId(23L, 7L)).thenReturn(Optional.of(record(23L, 13L, "OPEN",
                "[{\"findingKey\":\"one\"},{\"findingKey\":\"two\"}]",
                "{\"one\":{\"state\":\"PUBLISHED\"},\"two\":{\"state\":\"RETRY\"}}")));
        snapshot();
        Map<String, Object> coverage = service.coverage(1L);
        assertEquals(1.0, coverage.get("executionDispositionRate"));
        assertEquals(1.0 / 3.0, coverage.get("semanticClosureRate"));
        assertEquals(1, coverage.get("unassessedUnits"));
        assertEquals(2, coverage.get("confirmedFindings"));
        assertEquals(1, coverage.get("pendingPublications"));
        assertNull(coverage.get("reviewCompletionRate"));
    }

    @Test
    void noUnitsMeansUndefinedRatesAndInvalidPaginationIsRejected() {
        when(units.findByPlanIdOrderByIdAsc(1L)).thenReturn(Collections.emptyList());
        snapshot();
        assertNull(service.coverage(1L).get("semanticClosureRate"));
        assertThrows(ResponseStatusException.class, () -> service.units(1L, 0, 201));
        when(units.findByPlanIdOrderByIdAsc(eq(1L), any(org.springframework.data.domain.Pageable.class)))
                .thenReturn(new PageImpl<AuditPlanUnitEntity>(Collections.emptyList()));
        assertEquals(0L, service.units(1L, 0, 20).get("total"));
    }

    @Test
    void legacyUnitProjectionCannotCallOpenCompletedUnitAudited() {
        AuditPlanUnitEntity open = unit(11L, "COMPLETED", "OPEN", 21L);
        AuditPlanUnitEntity closed = unit(12L, "COMPLETED", "CLOSED", 22L);
        when(assessments.findByIdAndProjectId(22L, 7L)).thenReturn(Optional.of(record(22L, 12L, "CLOSED", "[]", "{}")));
        when(units.findByPlanIdOrderByIdAsc(eq(1L), any(org.springframework.data.domain.Pageable.class)))
                .thenReturn(new PageImpl<>(Arrays.asList(open, closed)));
        Map<String, Object> body = service.legacyUnits(1L, 0, 20);
        List<?> rows = (List<?>) body.get("units");
        assertEquals("PENDING", ((Map<?, ?>) rows.get(0)).get("status"));
        assertEquals("AUDITED", ((Map<?, ?>) rows.get(1)).get("status"));
        assertEquals(true, body.get("legacyProjectionLossy"));
        assertEquals(true, body.get("unsuitableForMetricsOrScheduling"));
    }

    @Test
    void legacyCoverageUsesSemanticClosureAndCannotReadPastProjectPermission() {
        AuditPlanUnitEntity open = unit(11L, "COMPLETED", "OPEN", 21L);
        when(units.findByPlanIdOrderByIdAsc(1L)).thenReturn(Collections.singletonList(open));
        when(assessments.findByIdAndProjectId(21L, 7L)).thenReturn(Optional.of(record(21L, 11L, "OPEN", "[]", "{}")));
        snapshot();
        Map<String, Object> body = service.legacyCoverage(1L);
        assertEquals(1.0, body.get("executionDispositionRate"));
        assertEquals(0.0, body.get("coverageRate"));
        assertEquals(true, body.get("legacyProjectionLossy"));
        when(authorization.canViewExistingProject(7L)).thenReturn(false);
        assertEquals(403, assertThrows(ResponseStatusException.class, () -> service.legacyCoverage(1L)).getRawStatusCode());
    }

    @Test
    void sampledButUnassessedUnitRemainsInReviewDenominator() {
        AuditPlanUnitEntity unassessed = unit(11L, "BLOCKED", "OPEN", null);
        unassessed.setUnitKey("sampled-entry");
        when(units.findByPlanIdOrderByIdAsc(1L)).thenReturn(Collections.singletonList(unassessed));
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot();
        snapshot.setId(3L); snapshot.setProjectId(7L); snapshot.setState("READY");
        snapshot.setInventoryCompleteness("PARTIAL");
        snapshot.setEntriesJson("[{\"entryKey\":\"sampled-entry\",\"snapshotId\":3,\"language\":\"java\"}]");
        snapshot.setDebtsJson("[]");
        when(snapshots.findByIdAndProjectIdAndState(3L, 7L, "READY")).thenReturn(Optional.of(snapshot));
        Map<String, Object> coverage = service.coverage(1L);
        assertEquals(1, coverage.get("reviewRequired"));
        assertEquals(0, coverage.get("reviewExecuted"));
        assertEquals(0.0, coverage.get("reviewCompletionRate"));
        assertEquals("PARTIAL", coverage.get("reviewCoverageState"));
    }

    @Test
    void entryViewsAndCoverageRejectCrossProjectSnapshotRowsEvenIfRepositoryReturnsThem() {
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot(); snapshot.setId(3L); snapshot.setProjectId(8L); snapshot.setState("READY");
        snapshot.setEntriesJson("[]"); snapshot.setDebtsJson("[]");
        when(snapshots.findByIdAndProjectIdAndState(3L, 7L, "READY")).thenReturn(Optional.of(snapshot));
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.entryVariants(1L)).getRawStatusCode());
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.coverage(1L)).getRawStatusCode());
    }

    @Test
    void entryViewsRetainBothApplicationBindingsAndNeverFallBackToAFileMethodProjection() {
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot(); snapshot.setId(3L); snapshot.setProjectId(7L); snapshot.setState("READY");
        snapshot.setEntriesJson("[{\"entryKey\":\"first\",\"snapshotId\":3,\"handlerRef\":\"shared-handler\",\"transportBinding\":{\"route\":\"/orders\"},\"mountChain\":[{\"application\":\"first\"}]},"
                + "{\"entryKey\":\"second\",\"snapshotId\":3,\"handlerRef\":\"shared-handler\",\"transportBinding\":{\"route\":\"/orders\"},\"mountChain\":[{\"application\":\"second\"}]}]");
        snapshot.setDebtsJson("[]");
        when(snapshots.findByIdAndProjectIdAndState(3L, 7L, "READY")).thenReturn(Optional.of(snapshot));
        List<com.codeaudit.code_audit_backend.scan.inventory.EntryVariant> entries = service.entryVariants(1L);
        assertEquals(2, entries.size()); assertNotEquals(entries.get(0).getEntryKey(), entries.get(1).getEntryKey());
        assertEquals("first", entries.get(0).getMountChain().get(0).get("application")); assertEquals("second", entries.get(1).getMountChain().get(0).get("application"));
        Map<?, ?> inventory = (Map<?, ?>) service.coverage(1L).get("inventory"); assertEquals(2, inventory.get("entryVariants"));
    }

    private void snapshot() {
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot();
        snapshot.setId(3L); snapshot.setProjectId(7L); snapshot.setState("READY");
        snapshot.setInventoryCompleteness("PARTIAL");
        snapshot.setEntriesJson("[]");
        snapshot.setDebtsJson("[\"UNSUPPORTED_ENTRY_ADAPTER:app.rb\"]");
        when(snapshots.findByIdAndProjectIdAndState(3L, 7L, "READY")).thenReturn(Optional.of(snapshot));
    }

    @Test
    void frozenAuthorizationInventoryRemainsVisibleBeforeAssessment() {
        AuditPlanUnitEntity unit = unit(11L, "BLOCKED", "OPEN", null);
        unit.setScopeJson("{\"scopeDefinition\":{\"kind\":\"FLOW_DISCOVERY\",\"observations\":["
                + "{\"kind\":\"AUTHORIZATION_OPERATION_INVENTORY\",\"inventory\":{\"identifiedCount\":10,"
                + "\"processedCount\":8,\"unprocessedCount\":2,\"debts\":[\"AUTHZ_INVENTORY_UNPROCESSED:2\"]}}]}}");
        when(units.findByPlanIdOrderByIdAsc(1L)).thenReturn(Collections.singletonList(unit));
        snapshot();
        Map<String, Object> coverage = service.coverage(1L);
        List<?> inventories = (List<?>) coverage.get("authorizationInventories");
        assertEquals(2, ((Map<?, ?>) inventories.get(0)).get("unprocessedCount"));
        assertEquals(1, ((Map<?, ?>) coverage.get("scopeKindDist")).get("FLOW_DISCOVERY"));
        assertEquals(0, coverage.get("closedUnits"));
    }

    private AuditPlanUnitEntity unit(Long id, String state, String coverage, Long assessment) {
        AuditPlanUnitEntity unit = new AuditPlanUnitEntity();
        unit.setId(id);
        unit.setPlanId(1L);
        unit.setScopeJson("{}");
        unit.setV2ExecutionState(state);
        unit.setSemanticCoverage(coverage);
        unit.setCurrentAssessmentId(assessment);
        return unit;
    }

    private AuditUnitAssessmentEntity record(Long id, Long unit, String coverage, String findings, String publication) {
        AuditUnitAssessmentEntity record = new AuditUnitAssessmentEntity();
        record.setId(id);
        record.setPlanId(1L);
        record.setProjectId(7L);
        record.setPlanUnitId(unit);
        record.setRunFingerprint("fingerprint");
        record.setAssessmentJson("{\"executionState\":\"COMPLETED\",\"semanticCoverage\":\"" + coverage
                + "\",\"findings\":" + findings + ",\"debts\":[]}");
        if ("CLOSED".equals(coverage)) {
            try { record.setAssessmentJson(new ObjectMapper().writeValueAsString(AssessmentSourceProofFixture.closed())); }
            catch (java.io.IOException exception) { throw new IllegalStateException(exception); }
        }
        record.setPublicationJson(publication);
        return record;
    }
}
