package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolV2Coordinator;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.security.SecurityAgentAuthorizationService;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AuditPatrolJobV2ViewServiceTest {
    private final EntryPatrolJobRepository jobs = mock(EntryPatrolJobRepository.class);
    private final AuditPlanRepository plans = mock(AuditPlanRepository.class);
    private final AuditAssessmentViewService views = mock(AuditAssessmentViewService.class);
    private final SecurityAgentAuthorizationService authorization = mock(SecurityAgentAuthorizationService.class);
    private final ObjectMapper mapper = new ObjectMapper();
    private final AuditPatrolJobV2ViewService service = new AuditPatrolJobV2ViewService(jobs, plans, views, authorization, mapper);
    private EntryPatrolJob job;
    private AuditPlanEntity plan;
    private EntryPatrolV2Coordinator.FrozenJob frozen;

    @BeforeEach
    void setup() throws Exception {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(7L); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L);
        context.setPlanId(17L); context.setSnapshotId(3L); context.setArtifactRef("/frozen/artifact.zip");
        context.setArtifactSha256("artifact"); context.setFactsDigest("facts");
        context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setPromptDigest("prompt");
        context.setSkillDigest("skill"); context.setToolsetDigest("tool"); context.setModelFingerprint("mock/model");
        context.setEvaluationMode("mock"); context.setPublicationMode("ENFORCE_V2");
        frozen = new EntryPatrolV2Coordinator.FrozenJob();
        frozen.setMode("ENFORCE_V2"); frozen.setContext(context);
        job = new EntryPatrolJob();
        job.setId(11L); job.setProjectId(7L); job.setStatus(EntryPatrolJob.JobStatus.success);
        writeOptions();
        plan = new AuditPlanEntity();
        plan.setId(17L); plan.setProjectId(7L); plan.setOwnerKind("ENTRY_PATROL"); plan.setOwnerId(11L);
        plan.setSnapshotId(3L); plan.setContractVersion(2); plan.setRunFingerprint(context.fingerprint());
        when(jobs.findById(11L)).thenReturn(Optional.of(job));
        when(plans.findById(17L)).thenReturn(Optional.of(plan));
        when(authorization.canViewExistingProject(7L)).thenReturn(true);
        when(views.units(17L, 2, 10)).thenReturn(Collections.<String, Object>singletonMap("total", 25));
        when(views.coverage(17L)).thenReturn(Collections.<String, Object>singletonMap("semanticClosureRate", 0.2));
    }

    @Test
    void authorizesJobProjectBeforeReadingAnyPlanOrAssessment() {
        when(authorization.canViewExistingProject(7L)).thenReturn(false);
        assertEquals(403, assertThrows(ResponseStatusException.class, () -> service.results(11L, 2, 10)).getRawStatusCode());
        verifyNoInteractions(plans, views);
        assertEquals(404, assertThrows(ResponseStatusException.class, () -> service.results(99L, 2, 10)).getRawStatusCode());
    }

    @Test
    void additiveViewPreservesPaginationAndEnforceAuthority() {
        Map<String, Object> result = service.results(11L, 2, 10);
        assertEquals(25, result.get("total"));
        assertEquals(true, result.get("authoritative"));
        assertEquals(true, result.get("legacyProjectionLossy"));
        assertEquals("ENFORCE_V2", result.get("publicationMode"));
        verify(views).units(17L, 2, 10);
        verify(views).coverage(17L);
    }

    @Test
    void shadowViewNeverBecomesAuthoritative() throws Exception {
        frozen.setMode("SHADOW_V2");
        frozen.getContext().setPublicationMode("SHADOW_V2");
        plan.setRunFingerprint(frozen.getContext().fingerprint());
        writeOptions();
        assertEquals(false, service.results(11L, 2, 10).get("authoritative"));
    }

    @Test
    void crossJobContextAndLegacyOptionsCannotSelectV2() throws Exception {
        frozen.getContext().setOwnerId(12L);
        writeOptions();
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.results(11L, 2, 10)).getRawStatusCode());
        job.setOptionsJson("{\"concurrency\":2}");
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.results(11L, 2, 10)).getRawStatusCode());
        job.setOptionsJson("{broken");
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.results(11L, 2, 10)).getRawStatusCode());
        verifyNoInteractions(plans, views);
    }

    @Test
    void stalePlanAndCrossProjectSnapshotBindingsCannotLeakView() {
        plan.setRunFingerprint("stale");
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.results(11L, 2, 10)).getRawStatusCode());
        plan.setRunFingerprint(frozen.getContext().fingerprint());
        plan.setProjectId(8L);
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.results(11L, 2, 10)).getRawStatusCode());
        plan.setProjectId(7L); plan.setSnapshotId(4L);
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.results(11L, 2, 10)).getRawStatusCode());
        verifyNoInteractions(views);
    }

    private void writeOptions() throws Exception {
        Map<String, Object> options = new LinkedHashMap<>();
        options.put("auditContractState", "READY"); options.put("auditContract", frozen);
        job.setOptionsJson(mapper.writeValueAsString(options));
    }

    @Test
    void flowProjectionRetainsMemberBindingsWithoutInventingSingleHttpEntry() {
        AuditScopeDefinition flow = new AuditScopeDefinition(); flow.setSnapshotId(3L); flow.setKind("FLOW");
        flow.setResourceCandidate("candidate:orders"); flow.setEntryKeys(Arrays.asList("one", "two"));
        Map<String, Object> flowUnit = unit(4L, flow.unitKey(), null);
        flowUnit.put("scope", Collections.singletonMap("scopeDefinition", flow));
        Map<String, Object> page = new LinkedHashMap<>();
        page.put("total", 1L); page.put("planId", 17L); page.put("projectId", 7L); page.put("snapshotId", 3L);
        page.put("runFingerprint", plan.getRunFingerprint()); page.put("units", Collections.singletonList(flowUnit));
        when(views.units(17L, 0, 200)).thenReturn(page);
        when(views.entryVariants(17L)).thenReturn(Arrays.asList(entry("one"), entry("two")));
        Map<?, ?> row = (Map<?, ?>) ((List<?>) service.legacyResults(11L).get("results")).get(0);
        assertEquals("FLOW", row.get("entryKind")); assertEquals("review", row.get("verdict"));
        assertEquals(Arrays.asList("one", "two"), row.get("affectedEntryKeys"));
        assertNull(row.get("route")); assertNull(row.get("filePath"));
        flow.setEntryKeys(Arrays.asList("one", "foreign"));
        flowUnit.put("unitKey", flow.unitKey());
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.legacyResults(11L)).getRawStatusCode());
    }

    @Test
    void lossyProjectionPreservesMultipleFindingsAndUnknownScopesWithoutInventingLegacyRows() {
        List<Map<String, Object>> rows = Arrays.asList(unit(1L, "one", 21L), unit(2L, "two", 22L), unit(3L, "three", null));
        Map<String, Object> page = new LinkedHashMap<>();
        page.put("total", 3L); page.put("planId", 17L); page.put("projectId", 7L); page.put("snapshotId", 3L);
        page.put("runFingerprint", plan.getRunFingerprint()); page.put("units", rows);
        when(views.units(17L, 0, 200)).thenReturn(page);
        AuditUnitAssessment mixed = new AuditUnitAssessment();
        mixed.setExecutionState(AuditUnitAssessment.ExecutionState.COMPLETED);
        for (String category : Arrays.asList("OBJECT", "TENANT")) {
            AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
            finding.setFindingKey(category); finding.setCategory(category); mixed.getFindings().add(finding);
        }
        when(views.assessment(17L, 21L)).thenReturn(Collections.<String, Object>singletonMap("assessment", mixed));
        AuditUnitAssessment clean = AssessmentSourceProofFixture.closed();
        when(views.assessment(17L, 22L)).thenReturn(Collections.<String, Object>singletonMap("assessment", clean));
        when(views.entryVariants(17L)).thenReturn(Arrays.asList(entry("one"), entry("two"), entry("three")));
        Map<String, Object> result = service.legacyResults(11L);
        List<?> projected = (List<?>) result.get("results");
        Map<?, ?> first = (Map<?, ?>) projected.get(0);
        assertEquals("confirmed", first.get("verdict"));
        assertEquals(true, first.get("hasUnclosedScope"));
        assertEquals(2, ((com.fasterxml.jackson.databind.JsonNode) first.get("findings")).size());
        assertEquals("Orders.java", first.get("filePath"));
        assertEquals("load", first.get("methodName"));
        assertNull(first.get("vulnerabilityId"));
        assertEquals("rejected", ((Map<?, ?>) projected.get(1)).get("verdict"));
        assertEquals("NO_ISSUE_IN_SCOPE", ((Map<?, ?>) projected.get(1)).get("scopeConclusion"));
        assertEquals("review", ((Map<?, ?>) projected.get(2)).get("verdict"));
        assertEquals(true, result.get("unsuitableForMetricsOrScheduling"));
        clean.setValidatorVersion("assessment-validator/2.0");
        Map<?, ?> historical = (Map<?, ?>) ((List<?>) service.legacyResults(11L).get("results")).get(1);
        assertEquals("review", historical.get("verdict")); assertEquals("OPEN", historical.get("semanticCoverage"));
        assertEquals(true, historical.get("hasUnclosedScope"));
    }

    @Test
    void shadowCannotBeProjectedOverAuthoritativeV1Results() throws Exception {
        frozen.setMode("SHADOW_V2"); frozen.getContext().setPublicationMode("SHADOW_V2");
        plan.setRunFingerprint(frozen.getContext().fingerprint()); writeOptions();
        when(views.units(17L, 0, 200)).thenReturn(Collections.<String, Object>singletonMap("total", 0L));
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.legacyResults(11L)).getRawStatusCode());
        verify(views, never()).entryVariants(17L);
    }

    @Test
    void projectionCannotConvertAnIncompleteOrChangedPageIntoEmptySuccess() {
        Map<String, Object> first = new LinkedHashMap<>();
        first.put("total", 201L); first.put("runFingerprint", plan.getRunFingerprint()); first.put("units", Collections.emptyList());
        first.put("planId", 17L);
        when(views.units(17L, 0, 200)).thenReturn(first);
        Map<String, Object> next = new LinkedHashMap<>(first);
        next.put("runFingerprint", "changed");
        when(views.units(17L, 1, 200)).thenReturn(next);
        assertEquals(409, assertThrows(ResponseStatusException.class, () -> service.legacyResults(11L)).getRawStatusCode());
    }

    private Map<String, Object> unit(Long id, String key, Long assessmentId) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("id", id); row.put("unitKey", key); row.put("executionState", "COMPLETED");
        row.put("currentAssessmentId", assessmentId); row.put("scope", Collections.emptyMap());
        return row;
    }

    private com.codeaudit.code_audit_backend.scan.inventory.EntryVariant entry(String key) {
        com.codeaudit.code_audit_backend.scan.inventory.EntryVariant entry = new com.codeaudit.code_audit_backend.scan.inventory.EntryVariant();
        entry.setEntryKey(key); entry.setSnapshotId(3L); entry.setSourceFile("Orders.java");
        com.codeaudit.code_audit_backend.scan.inventory.EntryRecord legacy = new com.codeaudit.code_audit_backend.scan.inventory.EntryRecord();
        legacy.setMethodName("load"); entry.setLegacyEntry(legacy);
        return entry;
    }
}
