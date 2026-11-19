package com.codeaudit.code_audit_backend.analysis.plan;

import com.codeaudit.code_audit_backend.audit.ai.evidence.*;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.*;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.SharedEntityManagerCreator;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.support.TransactionTemplate;
import javax.persistence.EntityManager;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Supplier;
import static org.junit.jupiter.api.Assertions.*;

class AuditPlanV2DatabaseTest {
    private SessionFactory factory;
    private EntityManager manager;
    private TransactionTemplate transactions;
    private AuditPlanRepository plans;
    private AuditPlanUnitRepository units;
    private AuditUnitAssessmentRepository assessments;
    private AuditEvidenceSnapshotRepository snapshots;
    private AuditPlanService service;
    private AuditRunContext context;

    @BeforeEach
    void setup() {
        factory = new Configuration()
                .addAnnotatedClass(AuditPlanEntity.class).addAnnotatedClass(AuditPlanUnitEntity.class)
                .addAnnotatedClass(AuditEvidenceSnapshot.class).addAnnotatedClass(AuditUnitAssessmentEntity.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:" + UUID.randomUUID()
                        + ";MODE=MySQL;DB_CLOSE_DELAY=-1;LOCK_TIMEOUT=10000")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop")
                .buildSessionFactory();
        transactions = new TransactionTemplate(new JpaTransactionManager(factory));
        manager = SharedEntityManagerCreator.createSharedEntityManager(factory);
        JpaRepositoryFactory repositories = new JpaRepositoryFactory(manager);
        plans = repositories.getRepository(AuditPlanRepository.class);
        units = repositories.getRepository(AuditPlanUnitRepository.class);
        snapshots = repositories.getRepository(AuditEvidenceSnapshotRepository.class);
        assessments = repositories.getRepository(AuditUnitAssessmentRepository.class);
        service = new AuditPlanService(plans, units, new ObjectMapper(), null, null, null);
        ReflectionTestUtils.setField(service, "snapshotRepository", snapshots);
        ReflectionTestUtils.setField(service, "assessmentRepository", assessments);
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot();
        snapshot.setProjectId(7L);
        snapshot.setArtifactRef("/frozen/artifact.zip");
        snapshot.setArtifactSha256("artifact-sha");
        snapshot.setSnapshotKey("snapshot-key");
        snapshot.setFactsDigest("facts-sha");
        snapshot.setState("READY");
        snapshot.setInventoryCompleteness("PARTIAL");
        snapshot.setEntriesJson("[]");
        snapshot.setManifestJson("[]");
        snapshot.setFactsJson("{}");
        snapshot.setDebtsJson("[]");
        transact(() -> snapshots.saveAndFlush(snapshot));
        context = new AuditRunContext();
        context.setProjectId(7L);
        context.setOwnerKind("ENTRY_PATROL");
        context.setOwnerId(11L);
        context.setSnapshotId(snapshot.getId());
        context.setArtifactRef(snapshot.getArtifactRef());
        context.setArtifactSha256(snapshot.getArtifactSha256());
        context.setInventoryVersion(snapshot.getInventoryVersion());
        context.setExtractorVersion(snapshot.getExtractorVersion());
        context.setFactsDigest(snapshot.getFactsDigest());
        context.setPolicyDigest("policy/2");
        context.setConfigDigest("config/2");
        context.setModelFingerprint("mock/model/1");
        context.setPromptDigest("prompt/2");
        context.setSkillDigest("skill/2");
        context.setToolsetDigest("tools/2");
        context.setEvaluationMode("mock");
        transact(() -> service.beginOrResume(context, "entry_patrol", definitions()));
    }

    @AfterEach
    void teardown() {
        if (factory != null) {
            factory.close();
        }
    }

    @Test
    void reusesOnlySameOwnerFingerprintAndScopeAndLegacyCannotSelectV2() {
        assertEquals(context.getPlanId(), transact(() -> service.beginOrResume(context, "entry_patrol", definitions())));
        assertFalse(transact(() -> plans.findFirstByProjectIdAndSceneAndStatusOrderByIdDesc(
                7L, "entry_patrol", "RUNNING")).isPresent());
        context.setPromptDigest("changed");
        assertThrows(IllegalArgumentException.class,
                () -> transact(() -> service.beginOrResume(context, "entry_patrol", definitions())));
        context.setPromptDigest("prompt/2");
        assertThrows(IllegalArgumentException.class,
                () -> transact(() -> service.beginOrResume(context, "entry_patrol", Collections.emptyList())));
    }

    @Test
    void competingWorkersCannotBothClaimOneUnit() throws Exception {
        Long unitId = unit().getId();
        ExecutorService workers = Executors.newFixedThreadPool(2);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<Boolean>> futures = new ArrayList<Future<Boolean>>();
            for (int index = 0; index < 2; index++) {
                final String owner = "worker-" + index;
                futures.add(workers.submit(() -> {
                    start.await();
                    return transact(() -> service.claim(context, unitId, owner, 60, 120, 3)).isPresent();
                }));
            }
            start.countDown();
            int winners = 0;
            for (Future<Boolean> future : futures) {
                if (future.get(15, TimeUnit.SECONDS)) {
                    winners++;
                }
            }
            assertEquals(1, winners);
            assertEquals(1, unit().getAttemptNo());
            assertEquals(1L, unit().getLeaseEpoch());
        } finally {
            workers.shutdownNow();
        }
    }

    @Test
    void priorFlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.0");
    }

    @Test
    void prior21FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.1");
    }

    @Test
    void prior22FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.2");
    }

    @Test
    void prior23FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.3");
    }

    @Test
    void prior24FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.4");
    }

    @Test
    void prior25FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.5");
    }

    @Test
    void prior26FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.6");
    }

    @Test
    void prior27FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.7");
    }

    @Test
    void prior28FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.8");
    }

    @Test
    void prior29FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.9");
    }

    @Test
    void prior210FlowScopeVersionRemainsReadableWithoutRewritingItsUnitIdentity() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.10");
    }

    private void exerciseHistoricalFlowScope(String version) {
        context.setOwnerId(98L);
        AuditScopeDefinition definition = new AuditScopeDefinition(); definition.setVersion(version);
        definition.setSnapshotId(context.getSnapshotId()); definition.setKind("FLOW");
        definition.setResourceCandidate("orders"); definition.setEntryKeys(Arrays.asList("entry-a", "entry-b"));
        AuditPlanUnit flow = AuditPlanUnit.of(definition.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, definition.getEntryKeys());
        flow.setScopeDefinition(definition);
        transact(() -> service.beginOrResume(context, "entry_patrol", Collections.singletonList(flow)));
        AuditScopeDefinition read = transact(() -> service.frozenScope(context, unit().getId(), flow.getUnitKey()));
        assertEquals(version, read.getVersion());
        assertEquals(flow.getUnitKey(), read.unitKey());
        assertEquals(definition, read);
    }

    @Test
    void prior211ScopeStillRecoversWithoutAddingTheInvariantExtension() {
        exerciseHistoricalFlowScope("snapshot-flow-scope/2.11");
    }

    @Test
    void deletingInvariantExtensionCannotReuseItsFrozenUnitKeyEvenWithAResignedManifest() {
        context.setOwnerId(198L);
        AuditScopeDefinition definition = new AuditScopeDefinition();
        definition.setSnapshotId(context.getSnapshotId()); definition.setKind("FLOW");
        definition.setResourceCandidate("orders"); definition.setEntryKeys(Arrays.asList("entry-a", "entry-b"));
        definition.setBusinessInvariants(AuditBusinessInvariantRelations.derive(definition));
        AuditPlanUnit flow = AuditPlanUnit.of(definition.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, definition.getEntryKeys());
        flow.setScopeDefinition(definition);
        transact(() -> service.beginOrResume(context, "entry_patrol", Collections.singletonList(flow)));
        Long unitId = unit().getId(); ObjectMapper mapper = new ObjectMapper();
        transact(() -> {
            try {
                AuditPlanUnitEntity row = units.findById(unitId).get();
                Map<String, Object> wire = mapper.readValue(row.getScopeJson(), Map.class);
                ((Map<String, Object>) wire.get("scopeDefinition")).remove("businessInvariants");
                row.setScopeJson(mapper.writeValueAsString(wire)); units.saveAndFlush(row);
                AuditPlanEntity plan = plans.findById(context.getPlanId()).get();
                Map<String, Object> manifest = mapper.readValue(plan.getManifestJson(), Map.class);
                ((Map<String, Object>) manifest.get("unitScopeDigests")).put(flow.getUnitKey(), AuditRunContext.digest(wire));
                plan.setManifestJson(mapper.writeValueAsString(manifest)); plans.saveAndFlush(plan);
                return row;
            } catch (Exception invalid) { throw new IllegalStateException(invalid); }
        });
        IllegalArgumentException rejected = assertThrows(IllegalArgumentException.class,
                () -> transact(() -> service.frozenScope(context, unitId, flow.getUnitKey())));
        assertEquals("FLOW_SCOPE_KEY_MISMATCH", rejected.getMessage());
    }

    @Test
    void invariantExtensionIsPersistedRecomputedAndCannotBeRemovedOrResignedAfterTampering() throws Exception {
        context.setOwnerId(197L);
        AuditScopeDefinition definition = new AuditScopeDefinition();
        definition.setSnapshotId(context.getSnapshotId()); definition.setKind("FLOW");
        definition.setResourceCandidate("orders"); definition.setEntryKeys(Arrays.asList("entry-a", "entry-b"));
        Map<String, Object> observation = new LinkedHashMap<String, Object>();
        observation.put("entryKey", "entry-a"); observation.put("operation", Collections.singletonMap("operationId", "write"));
        definition.getObservations().add(observation);
        definition.setBusinessInvariants(AuditBusinessInvariantRelations.derive(definition));
        AuditPlanUnit flow = AuditPlanUnit.of(definition.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, definition.getEntryKeys());
        flow.setScopeDefinition(definition);
        transact(() -> service.beginOrResume(context, "entry_patrol", Collections.singletonList(flow)));
        Long unitId = unit().getId();
        AuditScopeDefinition recovered = transact(() -> service.frozenScope(context, unitId, flow.getUnitKey()));
        assertEquals(definition, recovered);
        assertEquals(definition.getBusinessInvariants(), AuditBusinessInvariantRelations.derive(recovered));
        ObjectMapper mapper = new ObjectMapper();
        transact(() -> {
            try {
                AuditPlanUnitEntity row = units.findById(unitId).get();
                Map<String, Object> wire = mapper.readValue(row.getScopeJson(), Map.class);
                AuditScopeDefinition changed = mapper.convertValue(wire.get("scopeDefinition"), AuditScopeDefinition.class);
                changed.getBusinessInvariants().getStateTransitions().get(0).setRelation("SUPPORTED");
                row.setUnitKey(changed.unitKey()); wire.put("scopeDefinition", changed);
                row.setScopeJson(mapper.writeValueAsString(wire)); units.saveAndFlush(row);
                AuditPlanEntity plan = plans.findById(context.getPlanId()).get();
                Map<String, Object> manifest = mapper.readValue(plan.getManifestJson(), Map.class);
                ((Map<String, Object>) manifest.get("unitScopeDigests")).put(row.getUnitKey(), AuditRunContext.digest(mapper.convertValue(wire, Object.class)));
                plan.setManifestJson(mapper.writeValueAsString(manifest)); plans.saveAndFlush(plan);
                return row.getUnitKey();
            } catch (Exception invalid) { throw new IllegalStateException(invalid); }
        });
        IllegalArgumentException rejected = assertThrows(IllegalArgumentException.class,
                () -> transact(() -> service.frozenScope(context, unitId, unit().getUnitKey())));
        assertEquals("BUSINESS_INVARIANT_RELATIONS_CHANGED", rejected.getMessage());
    }

    @Test
    void flowScopeIsFrozenWithPlanAndCannotBeSubstitutedOrDroppedFromReviewDenominator() {
        context.setOwnerId(99L);
        AuditScopeDefinition definition = new AuditScopeDefinition();
        definition.setSnapshotId(context.getSnapshotId()); definition.setKind("FLOW");
        definition.setResourceCandidate("candidate:orders"); definition.setEntryKeys(Arrays.asList("entry-a", "entry-b"));
        Map<String, Object> observation = new LinkedHashMap<String, Object>();
        observation.put("relationship", "OBSERVED_TEXT_NOT_PROVEN_RESOURCE_OR_ORDER");
        observation.put("entryKey", "entry-a");
        observation.put("line", 1);
        definition.setObservations(Collections.singletonList(observation));
        AuditPlanUnit flow = AuditPlanUnit.of(definition.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9,
                definition.getEntryKeys()); flow.setScopeDefinition(definition);
        transact(() -> service.beginOrResume(context, "entry_patrol", Collections.singletonList(flow)));
        Long unitId = unit().getId();
        AuditScopeDefinition frozen = transact(() -> service.frozenScope(context, unitId, flow.getUnitKey()));
        assertEquals(definition, frozen);
        Map<String, Object> summary = transact(() -> service.settleV2(context));
        assertEquals(1, summary.get("reviewRequired"));
        assertEquals(0, summary.get("reviewExecuted"));
        assertEquals("PARTIAL", summary.get("status"));
        frozen.setResourceCandidate("changed");
        assertEquals(definition, transact(() -> service.frozenScope(context, unitId, flow.getUnitKey())));
        transact(() -> {
            AuditPlanUnitEntity row = units.findById(unitId).get();
            row.setScopeJson(row.getScopeJson().replace("candidate:orders", "candidate:other"));
            return units.saveAndFlush(row);
        });
        assertThrows(IllegalArgumentException.class, () -> transact(() -> service.frozenScope(context, unitId, flow.getUnitKey())));
    }

    @Test
    void competingContinuationWorkersCannotBothClaimThePriorOpenAssessment() throws Exception {
        AuditUnitLease first = claim("first");
        Long priorId = transact(() -> service.finish(context, first, assessment(first, false)));
        Long unitId = unit().getId();
        ExecutorService workers = Executors.newFixedThreadPool(2); CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<Optional<AuditUnitLease>>> futures = new ArrayList<Future<Optional<AuditUnitLease>>>();
            for (int index = 0; index < 2; index++) {
                final String owner = "continuation-" + index;
                futures.add(workers.submit(() -> {
                    start.await(); return transact(() -> service.claim(context, unitId, owner, 60, 120, 3));
                }));
            }
            start.countDown(); int winners = 0;
            for (Future<Optional<AuditUnitLease>> future : futures) {
                Optional<AuditUnitLease> lease = future.get(15, TimeUnit.SECONDS);
                if (lease.isPresent()) { winners++; assertEquals(priorId, lease.get().getPreviousAssessmentId()); }
            }
            assertEquals(1, winners); assertEquals(2, unit().getAttemptNo()); assertEquals(2L, unit().getLeaseEpoch());
            assertEquals(priorId, unit().getCurrentAssessmentId());
        } finally { workers.shutdownNow(); }
    }

    @Test
    void continuationBindsPreviousImmutableAssessmentAndPreservesAttemptHistory() {
        AuditUnitLease first = claim("first");
        Long priorId = transact(() -> service.finish(context, first, assessment(first, false)));
        String original = transact(() -> assessments.findById(priorId).get().getAssessmentJson());
        AuditUnitLease continuation = claim("continuation");
        assertEquals(priorId, continuation.getPreviousAssessmentId()); assertEquals(2, continuation.getAttemptNo());
        AuditUnitAssessment prior = transact(() -> service.currentAssessment(context, unit().getId())).get();
        assertEquals(priorId, prior.getAssessmentId()); assertEquals(1, prior.getAttemptNo());
        Long newId = transact(() -> service.finish(context, continuation, assessment(continuation, true)));
        assertNotEquals(priorId, newId); assertEquals(newId, unit().getCurrentAssessmentId());
        assertEquals(original, transact(() -> assessments.findById(priorId).get().getAssessmentJson()));
        assertEquals(2, transact(() -> service.currentAssessment(context, unit().getId())).get().getAttemptNo());
        assertThrows(IllegalStateException.class, () -> transact(() -> service.finish(context, first, assessment(first, false))));
    }

    @Test
    void predecessorTamperingCannotReplaceTheCurrentAssessment() {
        AuditUnitLease first = claim("first");
        Long priorId = transact(() -> service.finish(context, first, assessment(first, false)));
        AuditUnitLease continuation = claim("continuation"); continuation.setPreviousAssessmentId(priorId + 100L);
        assertThrows(IllegalStateException.class,
                () -> transact(() -> service.finish(context, continuation, assessment(continuation, true))));
        assertEquals(priorId, unit().getCurrentAssessmentId());
        assertEquals(1, transact(() -> assessments.findAll().size()));
    }

    @Test
    void exhaustedContinuationLeaseRetainsPriorWitnessInsteadOfLeavingRunningOrOverwritingHistory() {
        AuditUnitLease first = claim("first");
        AuditUnitAssessment initial = assessment(first, false);
        AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding(); finding.setFindingKey("existing-witness");
        initial.getFindings().add(finding); initial.getReceipts().add("existing-receipt");
        Long priorId = transact(() -> service.finish(context, first, initial));
        claim("continuation-two"); expireLease(); AuditUnitLease last = claim("continuation-three"); expireLease();
        Long terminalId = transact(() -> service.blockExhaustedV2(context, unit().getId(), 3)).get();
        assertNotEquals(priorId, terminalId); assertEquals("BLOCKED", unit().getV2ExecutionState());
        AuditUnitAssessment terminal = transact(() -> service.currentAssessment(context, unit().getId())).get();
        assertEquals(3, terminal.getAttemptNo()); assertEquals(1, terminal.getFindings().size());
        assertEquals(Collections.singletonList("existing-receipt"), terminal.getReceipts());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, terminal.getSemanticCoverage());
        assertEquals(terminalId, transact(() -> service.blockExhaustedV2(context, unit().getId(), 3)).get());
        assertThrows(IllegalStateException.class, () -> transact(() -> service.finish(context, last, assessment(last, true))));
        assertTrue(transact(() -> assessments.findById(priorId).get().getAssessmentJson()).contains("existing-witness"));
        assertEquals(2, transact(() -> assessments.findAll().size()));
    }

    @Test
    void continuationRollbackRestoresPriorPointerAndCanCommitExactlyOnceAfterward() {
        AuditUnitLease first = claim("first");
        Long priorId = transact(() -> service.finish(context, first, assessment(first, false)));
        AuditUnitLease continuation = claim("continuation"); AuditUnitAssessment next = assessment(continuation, true);
        assertThrows(IllegalStateException.class, () -> transact(() -> {
            service.finish(context, continuation, next); throw new IllegalStateException("rollback probe");
        }));
        assertEquals(priorId, unit().getCurrentAssessmentId()); assertEquals("RUNNING", unit().getV2ExecutionState());
        assertEquals(1, transact(() -> assessments.findAll().size()));
        Long committed = transact(() -> service.finish(context, continuation, next));
        assertEquals(committed, transact(() -> service.finish(context, continuation, next)));
        assertEquals(2, transact(() -> assessments.findAll().size()));
    }

    @Test
    void currentAssessmentReadRejectsMismatchedStoredScopeRatherThanUsingItForContinuation() {
        AuditUnitLease first = claim("first"); Long priorId = transact(() -> service.finish(context, first, assessment(first, false)));
        transact(() -> {
            manager.createNativeQuery("UPDATE audit_unit_assessment SET assessment_json = :content WHERE id = :id")
                    .setParameter("content", "{\"contractVersion\":2,\"planUnitId\":999,\"attemptNo\":1}")
                    .setParameter("id", priorId).executeUpdate(); return null;
        });
        assertThrows(IllegalStateException.class, () -> transact(() -> service.currentAssessment(context, unit().getId())));
    }

    @Test
    void oldEpochCannotFinishAfterLeaseIsReclaimed() {
        AuditUnitLease old = claim("old");
        transact(() -> {
            AuditPlanUnitEntity current = unit();
            current.setLeaseUntil(LocalDateTime.now().minusSeconds(1));
            return units.saveAndFlush(current);
        });
        AuditUnitLease fresh = claim("new");
        assertEquals(old.getLeaseEpoch() + 1, fresh.getLeaseEpoch());
        assertThrows(IllegalStateException.class, () -> transact(() -> service.finish(context, old, assessment(old, true))));
        assertEquals(0L, transact(assessments::count).longValue());
        assertNotNull(transact(() -> service.finish(context, fresh, assessment(fresh, true))));
        assertEquals(1L, transact(assessments::count).longValue());
    }

    @Test
    void persistsMultipleFindingsAndOpenCoverageWithoutMutatingPriorAssessment() throws Exception {
        AuditUnitLease lease = claim("first");
        AuditUnitAssessment assessment = assessment(lease, false);
        for (String key : Arrays.asList("object-boundary", "field-boundary")) {
            AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
            finding.setFindingKey(key);
            assessment.getFindings().add(finding);
        }
        Long id = transact(() -> service.finish(context, lease, assessment));
        assertEquals(id, transact(() -> service.finish(context, lease, assessment)));
        assertEquals("COMPLETED", unit().getV2ExecutionState());
        assertEquals("OPEN", unit().getSemanticCoverage());
        String original = transact(() -> assessments.findById(id).get().getAssessmentJson());
        assertEquals(2, new ObjectMapper().readTree(original).path("findings").size());
        AuditUnitLease retry = claim("retry");
        assertNotEquals(lease.getAttemptNo(), retry.getAttemptNo());
        assertNotNull(transact(() -> service.finish(context, retry, assessment(retry, true))));
        assertEquals(original, transact(() -> assessments.findById(id).get().getAssessmentJson()));
        assertFalse(transact(() -> service.claim(context, unit().getId(), "closed", 60, 120, 3)).isPresent());
    }

    @Test
    void submissionRollbackDoesNotPublishOrAdvanceCurrentPointer() {
        AuditUnitLease lease = claim("first");
        assertThrows(IllegalStateException.class, () -> transact(() -> {
            service.finish(context, lease, assessment(lease, true));
            throw new IllegalStateException("simulated commit failure");
        }));
        assertEquals(0L, transact(assessments::count).longValue());
        assertNull(unit().getCurrentAssessmentId());
        assertEquals("RUNNING", unit().getV2ExecutionState());
    }

    @Test
    void cancelledPlanRejectsLateSubmissionAndLegacyStateMutation() {
        AuditUnitLease lease = claim("first");
        assertThrows(IllegalStateException.class, () -> transact(() -> {
            service.markUnit(context.getPlanId(), lease.getUnitKey(), AuditPlanUnit.UnitStatus.AUDITED);
            return null;
        }));
        transact(() -> {
            service.cancelV2(context);
            return null;
        });
        assertThrows(IllegalStateException.class, () -> transact(() -> service.finish(context, lease, assessment(lease, true))));
        assertEquals("CANCELLED", unit().getV2ExecutionState());
        assertEquals(0L, transact(assessments::count).longValue());
    }

    @Test
    void crossProjectContextCannotClaimOrSubmit() {
        Long unitId = unit().getId();
        context.setProjectId(8L);
        assertThrows(IllegalArgumentException.class,
                () -> transact(() -> service.claim(context, unitId, "cross-project", 60, 120, 3)));
    }

    private List<AuditPlanUnit> definitions() {
        return Collections.singletonList(AuditPlanUnit.of("entry:variant-a", AuditPlanOrigin.ENTRYPOINT,
                0.7, Collections.singletonList("entry:variant-a")));
    }

    @Test
    void settlementKeepsFailedSampledPopulationAndUnknownCoverage() {
        completeInventory();
        AuditUnitLease lease = claim("failed-worker");
        AuditUnitAssessment failed = assessment(lease, false);
        failed.setExecutionState(AuditUnitAssessment.ExecutionState.FAILED);
        transact(() -> service.finish(context, lease, failed));
        Map<String, Object> summary = transact(() -> service.settleV2(context));
        assertEquals("PARTIAL", summary.get("status"));
        assertEquals(1.0, summary.get("executionDispositionRate"));
        assertEquals(0.0, summary.get("semanticClosureRate"));
        assertEquals(1, summary.get("reviewRequired"));
        assertEquals(0, summary.get("reviewExecuted"));
    }

    @Test
    void settlementRejectsBothLiveAndExpiredRunningLeases() {
        claim("worker");
        assertThrows(IllegalStateException.class, () -> transact(() -> service.settleV2(context)));
        transact(() -> {
            AuditPlanUnitEntity row = units.findById(unit().getId()).get();
            row.setLeaseUntil(LocalDateTime.now().minusSeconds(1));
            return units.saveAndFlush(row);
        });
        assertThrows(IllegalStateException.class, () -> transact(() -> service.settleV2(context)));
    }

    @Test
    void emptyPlanCannotBecomeCleanAndHasUndefinedRates() {
        context.setOwnerId(12L);
        transact(() -> service.beginOrResume(context, "entry_patrol", Collections.emptyList()));
        Map<String, Object> summary = transact(() -> service.settleV2(context));
        assertEquals("PARTIAL", summary.get("status"));
        assertEquals(0, summary.get("totalUnits"));
        assertNull(summary.get("executionDispositionRate"));
        assertNull(summary.get("semanticClosureRate"));
    }

    @Test
    void shadowPublicationIsExemptAfterReviewAndCompleteInventory() {
        completeInventory();
        AuditUnitLease lease = claim("worker");
        AuditUnitAssessment result = reviewed(assessment(lease, true));
        AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
        finding.setFindingKey("object-boundary");
        result.getFindings().add(finding);
        transact(() -> service.finish(context, lease, result));
        Map<String, Object> summary = transact(() -> service.settleV2(context));
        assertEquals("COMPLETED", summary.get("status"));
        assertEquals(0, summary.get("pendingPublications"));
        assertEquals(1, summary.get("reviewExecuted"));
    }

    @Test
    void enforcePendingPublicationBlocksCompletionEvenWhenSemanticallyClosed() {
        context.setOwnerId(12L);
        context.setPublicationMode("ENFORCE_V2");
        transact(() -> service.beginOrResume(context, "entry_patrol", definitions()));
        completeInventory();
        AuditUnitLease lease = claim("worker");
        AuditUnitAssessment result = reviewed(assessment(lease, true));
        AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
        finding.setFindingKey("object-boundary");
        result.getFindings().add(finding);
        Long assessmentId = transact(() -> service.finish(context, lease, result));
        Map<String, Object> summary = transact(() -> service.settleV2(context));
        assertEquals("PARTIAL", summary.get("status"));
        assertEquals(1, summary.get("pendingPublications"));
        assertEquals(1, summary.get("closedUnits"));
        assertTrue(transact(() -> assessments.findById(assessmentId).get().getPublicationJson()).contains("PENDING"));
    }

    @Test
    void closedAssessmentWithoutPlannedReviewDoesNotComplete() {
        completeInventory();
        AuditUnitLease lease = claim("worker");
        transact(() -> service.finish(context, lease, assessment(lease, true)));
        Map<String, Object> summary = transact(() -> service.settleV2(context));
        assertEquals("PARTIAL", summary.get("status"));
        assertEquals(1, summary.get("reviewRequired"));
        assertEquals(0.0, summary.get("reviewCompletionRate"));
    }

    private void completeInventory() {
        transact(() -> {
            AuditEvidenceSnapshot snapshot = snapshots.findById(context.getSnapshotId()).get();
            snapshot.setInventoryCompleteness("COMPLETE_DECLARED_SCOPE");
            snapshot.setEntriesJson("[{\"entryKey\":\"entry:variant-a\",\"language\":\"java\",\"snapshotId\":"
                    + context.getSnapshotId() + "}]");
            return snapshots.saveAndFlush(snapshot);
        });
    }

    @Test
    void expiredAttemptLimitProducesDurableOpenAssessmentAndFencesLateWriter() throws Exception {
        AuditUnitLease expired = exhaustLeases();
        Long terminalId = transact(() -> service.blockExhaustedV2(context, unit().getId(), 3)).get();
        assertEquals(terminalId, transact(() -> service.blockExhaustedV2(context, unit().getId(), 3)).get());
        assertEquals(1L, transact(assessments::count).longValue());
        assertEquals("BLOCKED", unit().getV2ExecutionState());
        assertEquals("OPEN", unit().getSemanticCoverage());
        assertEquals(Integer.valueOf(3), unit().getAttemptNo());
        assertTrue(unit().getLeaseEpoch() > expired.getLeaseEpoch());
        AuditUnitAssessment persisted = new ObjectMapper().readValue(transact(() -> assessments.findById(terminalId).get()
                .getAssessmentJson()), AuditUnitAssessment.class);
        assertEquals("ATTEMPT_LIMIT_REACHED", persisted.getDebts().get(0).getKind());
        assertTrue(persisted.getFindings().isEmpty());
        assertThrows(IllegalStateException.class, () -> transact(() -> service.finish(context, expired, assessment(expired, true))));
        assertEquals("PARTIAL", transact(() -> service.settleV2(context)).get("status"));
    }

    @Test
    void terminalizationCannotStealActiveLeaseOrSurviveRolledBackTransaction() {
        AuditUnitLease active = claim("active");
        assertFalse(transact(() -> service.blockExhaustedV2(context, active.getPlanUnitId(), 1)).isPresent());
        expireLease();
        assertThrows(IllegalStateException.class, () -> transact(() -> {
            service.blockExhaustedV2(context, active.getPlanUnitId(), 1);
            throw new IllegalStateException("commit failed");
        }));
        assertEquals(0L, transact(assessments::count).longValue());
        assertEquals("RUNNING", unit().getV2ExecutionState());
        assertNull(unit().getCurrentAssessmentId());
        assertTrue(transact(() -> service.blockExhaustedV2(context, active.getPlanUnitId(), 1)).isPresent());
    }

    private AuditUnitLease exhaustLeases() {
        AuditUnitLease lease = null;
        for (int attempt = 1; attempt <= 3; attempt++) {
            lease = claim("worker-" + attempt);
            expireLease();
        }
        return lease;
    }

    private void expireLease() {
        transact(() -> {
            AuditPlanUnitEntity row = units.findById(unit().getId()).get();
            row.setLeaseUntil(LocalDateTime.now().minusSeconds(1));
            return units.saveAndFlush(row);
        });
    }

    private AuditUnitAssessment reviewed(AuditUnitAssessment result) {
        AuditUnitAssessment.Review review = new AuditUnitAssessment.Review();
        review.setSelected(true);
        review.setPolicyVersion(AuditReviewSampling.VERSION);
        review.setState("AGREED");
        result.setReview(review);
        return result;
    }

    private AuditPlanUnitEntity unit() {
        return transact(() -> units.findByPlanIdOrderByIdAsc(context.getPlanId()).get(0));
    }

    private AuditUnitLease claim(String owner) {
        return transact(() -> service.claim(context, unit().getId(), owner, 60, 120, 3)).get();
    }

    private AuditUnitAssessment assessment(AuditUnitLease lease, boolean closed) {
        AuditUnitAssessment assessment = new AuditUnitAssessment();
        assessment.setPlanUnitId(lease.getPlanUnitId());
        assessment.setAttemptNo(lease.getAttemptNo());
        assessment.setRunFingerprint(context.fingerprint());
        assessment.setScope(lease.getUnitKey());
        assessment.setExecutionState(AuditUnitAssessment.ExecutionState.COMPLETED);
        assessment.setSemanticCoverage(closed ? AuditUnitAssessment.SemanticCoverage.CLOSED
                : AuditUnitAssessment.SemanticCoverage.OPEN);
        assessment.setValidatorVersion("assessment-validator/2");
        return assessment;
    }

    private <Result> Result transact(Supplier<Result> operation) {
        return transactions.execute(status -> operation.get());
    }
}
