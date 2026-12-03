package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.analysis.plan.*;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditConcurrencyGovernor;
import com.codeaudit.code_audit_backend.audit.ai.engine.*;
import com.codeaudit.code_audit_backend.audit.ai.evidence.*;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class EntryPatrolV2CoordinatorTest {
    @TempDir Path directory;
    private final ObjectMapper mapper = new ObjectMapper();
    private final ProjectConfigRepository configurations = mock(ProjectConfigRepository.class);
    private final AuditEvidenceSnapshotRepository snapshots = mock(AuditEvidenceSnapshotRepository.class);
    private final EvidenceSnapshotBuilder evidence = mock(EvidenceSnapshotBuilder.class);
    private final AuditPlanRepository planRepository = mock(AuditPlanRepository.class);
    private final AuditPlanUnitRepository units = mock(AuditPlanUnitRepository.class);
    private final AuditPlanService plans = mock(AuditPlanService.class);
    private final AuditUnitExecutionService execution = mock(AuditUnitExecutionService.class);
    private final AssessmentPublicationDispatcher publisher = mock(AssessmentPublicationDispatcher.class);
    private final SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
    private final AiAuditConcurrencyGovernor governor = mock(AiAuditConcurrencyGovernor.class);
    private EntryPatrolV2Coordinator coordinator;
    private ProjectConfig config;
    private AuditRunContext context;

    @Test
    void truncatedAuthorizationInventoryIsFrozenAsDiscoveryDebt() throws Exception {
        AuditAuthorizationOperationPlanner.Inventory inventory = new AuditAuthorizationOperationPlanner.Inventory();
        inventory.setIdentifiedCount(10);
        inventory.setProcessedCount(8);
        inventory.setUnprocessedCount(2);
        inventory.setInventoryDigest("inventory-digest");
        inventory.getDebts().add("AUTHZ_INVENTORY_UNPROCESSED:2");
        AuditPlanUnit unit = EntryPatrolV2Coordinator.authorizationInventoryDebt(context, inventory);
        assertNotNull(unit);
        AuditScopeDefinition scope = unit.getScopeDefinition();
        assertDoesNotThrow(() -> scope.validate(context.getSnapshotId()));
        assertTrue(scope.getEntryKeys().isEmpty());
        assertFalse(AuditFlowScopePlanner.executableDiscovery(scope));
        Map<?, ?> frozenInventory = (Map<?, ?>) scope.getObservations().get(0).get("inventory");
        assertEquals(2, frozenInventory.get("unprocessedCount"));
        assertEquals("AUTHZ_INVENTORY_UNPROCESSED:2", scope.getDiscoveryDebts().get(0));
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
        restored.validate(context.getSnapshotId());
        assertEquals(scope.unitKey(), restored.unitKey());
    }

    @Test
    void changedPolicyStopsRecoveryBeforePublicationOrDispatch() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        doThrow(new IllegalArgumentException("AUTHORIZATION_POLICY_CHANGED_NEW_RUN_REQUIRED"))
                .when(execution).requireAuthorizationContext(context);
        assertThrows(IllegalArgumentException.class, () -> coordinator.run(frozen, 7L, 11L,
                new AtomicBoolean(), () -> false, (done, total) -> { }));
        verifyNoInteractions(publisher);
        verify(execution, never()).execute(any(), any(), any(), any(), any());
    }

    @BeforeEach
    void setup() throws Exception {
        coordinator = new EntryPatrolV2Coordinator(configurations, snapshots, evidence, planRepository, units,
                plans, execution, publisher, invoker, governor, mapper);
        ReflectionTestUtils.setField(coordinator, "uploadFilePath", directory.toString());
        // 手工构造时 @Value 不生效：墙钟为 0 会被执行策略校验拒绝（INVALID_EXECUTION_POLICY），按生产默认值补上
        ReflectionTestUtils.setField(coordinator, "unitWallSeconds", 120);
        Files.write(directory.resolve("source.zip"), new byte[]{1, 2, 3});
        config = new ProjectConfig();
        config.setAiAuditContractMode("SHADOW_V2");
        config.setAiAuditShadowTokenBudget(100000L);
        config.setFileUuid("source.zip");
        when(configurations.findByProjectId(7L)).thenReturn(config);
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot();
        snapshot.setId(3L);
        snapshot.setProjectId(7L);
        snapshot.setState("READY");
        snapshot.setArtifactSha256("artifact-sha");
        snapshot.setEntriesJson("[{\"entryKey\":\"entry-one\",\"snapshotId\":3,\"sourceFile\":\"Orders.java\"},"
                + "{\"entryKey\":\"entry-two\",\"snapshotId\":3,\"sourceFile\":\"Orders.java\"}]");
        when(snapshots.findFirstByProjectIdAndStateOrderByIdDesc(7L, "READY")).thenReturn(Optional.of(snapshot));
        when(evidence.requireReady(7L, 3L)).thenReturn(snapshot);
        SkillEngineConfigService parameters = mock(SkillEngineConfigService.class);
        SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SkillEngineConfig parameter = new SkillEngineConfig();
        parameter.setSkillMaxTokens(1000);
        when(parameters.get()).thenReturn(parameter);
        SharedModelConfig resolved = new SharedModelConfig();
        resolved.setOk(true);
        resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        resolved.setModel("scripted-model");
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        SkillEngineInvoker.FrozenAuditModel model = new SkillEngineInvoker(parameters, null, resolver).freezeAuditModel(null, null, null);
        when(invoker.freezeAuditModel(null, null, null)).thenReturn(model);
        context = new AuditRunContext();
        context.setProjectId(7L); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L);
        context.setSnapshotId(3L); context.setArtifactRef("artifact"); context.setArtifactSha256("artifact-sha");
        context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setPromptDigest("prompt");
        context.setModelFingerprint(model.fingerprint()); context.setSkillDigest("skills");
        context.setToolsetDigest("tools"); context.setEvaluationMode("mock");
        when(execution.prepareContext(eq(7L), eq("ENTRY_PATROL"), eq(11L), eq(3L), eq(model), any())).thenAnswer(invocation -> {
            context.setConfigDigest(AuditRunContext.digest(invocation.getArgument(5)));
            return context;
        });
        when(plans.beginOrResume(eq(context), eq("entry_patrol"), anyList())).thenAnswer(invocation -> {
            context.setPlanId(17L);
            return 17L;
        });
        AuditPlanEntity plan = new AuditPlanEntity();
        plan.setId(17L); plan.setStatus("RUNNING");
        when(planRepository.findById(17L)).thenReturn(Optional.of(plan));
        when(governor.onBatchStart(7L, "entry-patrol-v2:11", 1)).thenReturn(new Semaphore(1));
        when(plans.settleV2(context)).thenReturn(Collections.singletonMap("status", "PARTIAL"));
        when(execution.execute(eq(context), any(), eq(model), any(), any())).thenReturn(55L);
    }

    @Test
    void flowScopesJoinFrozenPopulationAndResumeThroughExistingDispatch() throws Exception {
        AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setSnapshotId(3L); scope.setKind("FLOW"); scope.setResourceCandidate("candidate:orders");
        scope.setEntryKeys(Arrays.asList("entry-one", "entry-two"));
        com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit definition =
                com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit.of(scope.unitKey(),
                        com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin.BUSINESS_FLOW, 0.9, scope.getEntryKeys());
        definition.setScopeDefinition(scope);
        when(execution.flowUnits(context)).thenReturn(Collections.singletonList(definition));
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        verify(plans).beginOrResume(eq(context), eq("entry_patrol"), argThat(definitions -> definitions.size() == 3
                && definitions.stream().anyMatch(unit -> scope.equals(unit.getScopeDefinition()))));
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(unit(23L, scope.unitKey(), null)));
        when(plans.frozenScope(context, 23L, scope.unitKey())).thenReturn(scope);
        AuditUnitLease lease = claim(23L, scope.unitKey());
        coordinator.forget(11L);
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> assertEquals(1, total));
        verify(execution).execute(eq(context), eq(lease), any(), eq(frozen.getExecutionPolicy()), any());
        verify(execution, times(1)).flowUnits(context);
    }

    @Test
    void discoveryCostsNoCapSlotAndFlowGetsTheFirstFrozenSlotAcrossRecovery() throws Exception {
        AuditScopeDefinition flow = new AuditScopeDefinition(); flow.setSnapshotId(3L); flow.setKind("FLOW");
        flow.setResourceCandidate("orders"); flow.setEntryKeys(Arrays.asList("entry-one", "entry-two"));
        AuditScopeDefinition debt = new AuditScopeDefinition(); debt.setSnapshotId(3L); debt.setKind("FLOW_DISCOVERY");
        debt.getDiscoveryDebts().add("FLOW_CALL_GRAPH_UNAVAILABLE");
        AuditPlanUnit flowDefinition = AuditPlanUnit.of(flow.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, flow.getEntryKeys());
        flowDefinition.setScopeDefinition(flow);
        AuditPlanUnit debtDefinition = AuditPlanUnit.of(debt.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, debt.getEntryKeys());
        debtDefinition.setScopeDefinition(debt);
        when(execution.flowUnits(context)).thenReturn(Arrays.asList(flowDefinition, debtDefinition));
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, 1);
        when(plans.frozenScope(context, 23L, flow.unitKey())).thenReturn(flow);
        when(plans.frozenScope(context, 24L, debt.unitKey())).thenReturn(debt);
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Arrays.asList(unit(21L, "entry-one", null),
                unit(22L, "entry-two", null), unit(23L, flow.unitKey(), null), unit(24L, debt.unitKey(), null)));
        AuditUnitLease first = claim(21L, "entry-one"); AuditUnitLease second = claim(22L, "entry-two");
        AuditUnitLease flowLease = claim(23L, flow.unitKey()); AuditUnitLease debtLease = claim(24L, debt.unitKey());
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> assertEquals(4, total));
        org.mockito.InOrder order = inOrder(execution);
        order.verify(execution).execute(eq(context), eq(debtLease), any(), any(), any());
        order.verify(execution).execute(eq(context), eq(flowLease), any(), any(), any());
        order.verify(execution).recordFailure(context, first, "ENTRY_CAP_REACHED");
        order.verify(execution).recordFailure(context, second, "ENTRY_CAP_REACHED");
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Arrays.asList(unit(21L, "entry-one", null),
                unit(22L, "entry-two", null), unit(23L, flow.unitKey(), 55L), unit(24L, debt.unitKey(), 56L)));
        clearInvocations(execution);
        coordinator.forget(11L);
        coordinator.run(mapper.readValue(mapper.writeValueAsString(frozen), EntryPatrolV2Coordinator.FrozenJob.class),
                7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> {});
        verify(execution, never()).execute(any(), any(), any(), any(), any());
        verify(execution).recordFailure(context, first, "ENTRY_CAP_REACHED");
        verify(execution).recordFailure(context, second, "ENTRY_CAP_REACHED");
    }

    @Test
    void trustedDiscoveryDoesNotWaitForOrReleaseLlmCapacity() throws Exception {
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind("FLOW_DISCOVERY");
        scope.getDiscoveryDebts().add("FLOW_CALL_GRAPH_UNAVAILABLE");
        AuditPlanUnit definition = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, Collections.emptyList());
        definition.setScopeDefinition(scope); when(execution.flowUnits(context)).thenReturn(Collections.singletonList(definition));
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, 1);
        Semaphore capacity = new Semaphore(0);
        when(governor.onBatchStart(7L, "entry-patrol-v2:11", 1)).thenReturn(capacity);
        when(plans.frozenScope(context, 24L, scope.unitKey())).thenReturn(scope);
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(unit(24L, scope.unitKey(), null)));
        AuditUnitLease lease = claim(24L, scope.unitKey());
        assertTimeoutPreemptively(java.time.Duration.ofSeconds(2), () -> coordinator.run(frozen, 7L, 11L,
                new AtomicBoolean(), () -> false, (processed, total) -> {}));
        verify(execution).execute(eq(context), eq(lease), any(), any(), any());
        assertEquals(0, capacity.availablePermits());
    }

    @Test
    void unsupportedSchedulingVersionsCannotSilentlyResumeUnderNewOrdering() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        for (String version : Arrays.asList(null, "flow-entry-round-robin/2.0", "flow-entry-round-robin/999")) {
            frozen.setDispatchPolicyVersion(version);
            assertThrows(IllegalArgumentException.class, () -> coordinator.run(frozen, 7L, 11L,
                    new AtomicBoolean(), () -> false, (processed, total) -> {}));
        }
        verify(plans, never()).claim(any(), anyLong(), anyString(), anyInt(), anyInt(), anyInt());
    }

    @Test
    void executableDiscoveryAcquiresLlmCapacityAndConsumesTheFrozenCapSlot() throws Exception {
        AuditScopeDefinition scope = executableJavaDiscovery();
        AuditPlanUnit definition = AuditPlanUnit.of(scope.unitKey(), AuditPlanOrigin.BUSINESS_FLOW, 0.9, scope.getEntryKeys());
        definition.setScopeDefinition(scope); when(execution.flowUnits(context)).thenReturn(Collections.singletonList(definition));
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, 1);
        Semaphore capacity = new Semaphore(1); when(governor.onBatchStart(7L, "entry-patrol-v2:11", 1)).thenReturn(capacity);
        when(plans.frozenScope(context, 24L, scope.unitKey())).thenReturn(scope);
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Arrays.asList(unit(24L, scope.unitKey(), null), unit(21L, "entry-one", null)));
        AuditUnitLease lease = claim(24L, scope.unitKey()); AuditUnitLease entry = claim(21L, "entry-one");
        when(execution.execute(eq(context), eq(lease), any(), any(), any())).thenAnswer(invocation -> {
            assertEquals(0, capacity.availablePermits()); return 55L;
        });
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> assertEquals(2, total));
        verify(execution).execute(eq(context), eq(lease), any(), any(), any());
        verify(execution).recordFailure(context, entry, "ENTRY_CAP_REACHED"); assertEquals(1, capacity.availablePermits());
    }

    private AuditScopeDefinition executableJavaDiscovery() {
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind("FLOW_DISCOVERY");
        scope.setResourceCandidate("entity-candidate:orders"); scope.setEntryKeys(Collections.singletonList("entry-one"));
        scope.getDiscoveryDebts().add("BUSINESS_RESOURCE_SINGLE_ENTRY_RELATION_POLICY_AND_EXECUTION_UNRESOLVED");
        Map<String, Object> observation = new HashMap<String, Object>(); observation.put("entryKey", "entry-one");
        observation.put("kind", "DECLARED_REPOSITORY_ENTITY_OPERATION"); observation.put("javaBusinessScopeVersion", "java-business-scope-planner/1");
        observation.put("resource", Collections.singletonMap("resourceId", "orders")); observation.put("operation", Collections.singletonMap("resourceId", "orders"));
        scope.getObservations().add(observation); assertTrue(AuditFlowScopePlanner.executableDiscovery(scope)); return scope;
    }

    @Test
    void priorSchedulingVersionRequiresNewRunButRetainsCancellationOfBoundPlan() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        frozen.setDispatchPolicyVersion(null);
        context.setSchedulingDigest(AuditRunContext.digest(Arrays.asList(frozen.getMaxEntries(), frozen.getNotAfterEpochMillis(),
                frozen.getEffectiveConcurrency(), "lease-recovery/2.2", 3, AuditAssessmentContinuationPolicy.VERSION)));
        IllegalArgumentException failure = assertThrows(IllegalArgumentException.class, () -> coordinator.run(frozen, 7L, 11L,
                new AtomicBoolean(), () -> false, (processed, total) -> {}));
        assertEquals("FROZEN_JOB_SCHEDULING_UNSUPPORTED_NEW_JOB_REQUIRED", failure.getMessage());
        coordinator.cancel(frozen, 7L, 11L);
        verify(plans).cancelV2(context);
    }

    @Test
    void losingOrChangingDescriptorBindingStillRejectsDispatchInsteadOfNormalizingItAway() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        assertTrue(frozen.getModelDescriptor().containsKey("binding")); assertNull(frozen.getModelDescriptor().get("binding"));
        for (boolean remove : Arrays.asList(true, false)) {
            Map<String, Object> descriptor = new TreeMap<String, Object>(frozen.getModelDescriptor());
            if (remove) descriptor.remove("binding"); else descriptor.put("binding", "different-binding");
            frozen.setModelDescriptor(descriptor);
            IllegalStateException failure = assertThrows(IllegalStateException.class, () -> coordinator.run(frozen, 7L, 11L,
                    new AtomicBoolean(), () -> false, (processed, total) -> {}));
            assertEquals("FROZEN_MODEL_CHANGED_NEW_JOB_REQUIRED", failure.getMessage());
        }
        verify(execution, never()).execute(any(), any(), any(), any(), any());
    }

    @Test
    void freezesShadowBudgetBeforeDispatchAndNeverUsesProductionPublisher() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, 900000L, null);
        assertEquals(100000L, frozen.getExecutionPolicy().getTokenLimit());
        assertEquals("SHADOW_V2", context.getPublicationMode());
        assertEquals(modelFingerprint(frozen), context.getModelFingerprint());
        verify(evidence).freeze(7L, directory.resolve("source.zip").toRealPath(), "artifact-sha");
        verify(execution, never()).execute(any(), any(), any(), any(), any());
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(unit(21L, "entry-one", null)));
        claim(21L, "entry-one");
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> {});
        verifyNoInteractions(publisher);
        verify(governor).onBatchEnd();
    }

    @Test
    void entryCapRecordsDispositionWithoutShrinkingPlannedPopulation() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, 1);
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Arrays.asList(unit(21L, "entry-one", null), unit(22L, "entry-two", null)));
        claim(21L, "entry-one");
        AuditUnitLease second = claim(22L, "entry-two");
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> assertEquals(2, total));
        verify(plans).beginOrResume(eq(context), eq("entry_patrol"), argThat(definitions -> definitions.size() == 2));
        verify(execution).recordFailure(context, second, "ENTRY_CAP_REACHED");
        verify(execution, times(1)).execute(any(), any(), any(), any(), any());
    }

    @Test
    void changedFrozenSchedulingOrOwnerCannotDispatch() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, 1);
        frozen.setMaxEntries(2);
        assertThrows(IllegalArgumentException.class, () -> coordinator.run(frozen, 7L, 11L,
                new AtomicBoolean(), () -> false, (processed, total) -> {}));
        assertThrows(IllegalArgumentException.class, () -> coordinator.run(frozen, 7L, 12L,
                new AtomicBoolean(), () -> false, (processed, total) -> {}));
        verify(execution, never()).execute(any(), any(), any(), any(), any());
    }

    @Test
    void existingCurrentAssessmentIsNotReexecutedDuringRecovery() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(unit(21L, "entry-one", 55L)));
        coordinator.forget(11L);
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> {});
        verify(execution, never()).execute(any(), any(), any(), any(), any());
        verify(plans, never()).claim(any(), anyLong(), anyString(), anyInt(), anyInt(), anyInt());
        verifyNoInteractions(publisher);
    }

    @Test
    void openCurrentAssessmentContinuesOnlyWhenExecutionReportsRemainingTargetedWork() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        AuditPlanUnitEntity current = unit(21L, "entry-one", 54L); current.setAttemptNo(1);
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(current));
        when(execution.canContinue(context, 21L, frozen.getExecutionPolicy())).thenReturn(true);
        AuditUnitLease lease = claim(21L, "entry-one"); lease.setPreviousAssessmentId(54L);
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> {});
        verify(plans).claim(eq(context), eq(21L), anyString(), anyInt(), anyInt(), eq(3));
        verify(execution).execute(eq(context), eq(lease), any(), eq(frozen.getExecutionPolicy()), any());
    }

    @Test
    void priorCurrentPointerDoesNotBypassAnActiveContinuationLease() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        AuditPlanUnitEntity active = unit(21L, "entry-one", 54L);
        active.setV2ExecutionState("RUNNING"); active.setAttemptNo(2);
        active.setLeaseUntil(java.time.LocalDateTime.now().plusSeconds(1));
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(active));
        when(units.findById(21L)).thenReturn(Optional.of(unit(21L, "entry-one", 55L)));
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> {});
        verify(units).findById(21L);
        verify(plans, never()).claim(any(), anyLong(), anyString(), anyInt(), anyInt(), anyInt());
        verify(execution, never()).execute(any(), any(), any(), any(), any());
    }

    @Test
    void zeroShadowBudgetAndUnboundedEnforceCannotFreezeModelOrDispatch() throws Exception {
        config.setAiAuditShadowTokenBudget(0L);
        assertThrows(IllegalArgumentException.class, () -> coordinator.prepare(7L, 11L, 900000L, null));
        config.setAiAuditContractMode("ENFORCE_V2");
        assertThrows(IllegalArgumentException.class, () -> coordinator.prepare(7L, 11L, null, null));
        verify(invoker, never()).freezeAuditModel(any(), any(), any());
        verify(execution, never()).execute(any(), any(), any(), any(), any());
    }

    @Test
    void cancellationInvalidatesPlanWithoutCallingModel() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(unit(21L, "entry-one", null)));
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> true, (processed, total) -> {});
        verify(plans).cancelV2(context);
        verify(execution, never()).execute(any(), any(), any(), any(), any());
    }

    private AuditPlanUnitEntity unit(Long id, String key, Long current) {
        AuditPlanUnitEntity unit = new AuditPlanUnitEntity();
        unit.setId(id); unit.setPlanId(17L); unit.setUnitKey(key); unit.setCurrentAssessmentId(current);
        return unit;
    }

    @Test
    void exhaustedLeaseIsTerminalizedWithoutFourthExecution() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        AuditPlanUnitEntity exhausted = unit(21L, "entry-one", null);
        exhausted.setAttemptNo(3); exhausted.setV2ExecutionState("RUNNING");
        exhausted.setLeaseUntil(java.time.LocalDateTime.now().minusSeconds(1));
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(exhausted));
        when(plans.blockExhaustedV2(context, 21L, 3)).thenReturn(Optional.of(55L));
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> assertEquals(1, total));
        verify(plans).blockExhaustedV2(context, 21L, 3);
        verify(plans, never()).claim(any(), anyLong(), anyString(), anyInt(), anyInt(), anyInt());
        verify(execution, never()).execute(any(), any(), any(), any(), any());
        verify(execution, never()).recordFailure(any(), any(), anyString());
    }

    @Test
    void recoveryObservesCurrentAssessmentCreatedWhileWaitingForLease() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = coordinator.prepare(7L, 11L, null, null);
        AuditPlanUnitEntity active = unit(21L, "entry-one", null);
        active.setV2ExecutionState("RUNNING"); active.setAttemptNo(1);
        active.setLeaseUntil(java.time.LocalDateTime.now().plusSeconds(1));
        when(units.findByPlanIdOrderByIdAsc(17L)).thenReturn(Collections.singletonList(active));
        when(units.findById(21L)).thenReturn(Optional.of(unit(21L, "entry-one", 55L)));
        coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> {});
        verify(plans, never()).claim(any(), anyLong(), anyString(), anyInt(), anyInt(), anyInt());
        verify(execution, never()).execute(any(), any(), any(), any(), any());
    }

    private AuditUnitLease claim(Long id, String key) {
        AuditUnitLease lease = new AuditUnitLease();
        lease.setPlanUnitId(id); lease.setUnitKey(key);
        when(plans.claim(eq(context), eq(id), anyString(), anyInt(), anyInt(), eq(3))).thenReturn(Optional.of(lease));
        return lease;
    }

    private String modelFingerprint(EntryPatrolV2Coordinator.FrozenJob frozen) {
        return AuditRunContext.digest(frozen.getModelDescriptor());
    }
}
