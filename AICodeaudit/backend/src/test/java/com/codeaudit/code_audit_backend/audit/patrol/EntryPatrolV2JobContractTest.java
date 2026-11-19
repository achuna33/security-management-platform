package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import com.codeaudit.code_audit_backend.finding.*;
import com.codeaudit.code_audit_backend.model.EntryPatrolJob;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.EntryInventoryService;
import com.alibaba.fastjson2.JSON;
import org.junit.jupiter.api.*;
import org.springframework.test.util.ReflectionTestUtils;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class EntryPatrolV2JobContractTest {
    private EntryPatrolJobRepository jobs;
    private EntryPatrolOrchestrator legacy;
    private EntryPatrolV2Coordinator coordinator;
    private CrossStreamMergeService crossMerge;
    private FindingMergeService findingMerge;
    private EntryPatrolDeepAuditService deepAudit;
    private EntryPatrolJobService service;
    private AtomicReference<EntryPatrolJob> stored;

    @BeforeEach
    void setup() {
        jobs = mock(EntryPatrolJobRepository.class);
        legacy = mock(EntryPatrolOrchestrator.class);
        coordinator = mock(EntryPatrolV2Coordinator.class);
        crossMerge = mock(CrossStreamMergeService.class);
        findingMerge = mock(FindingMergeService.class);
        deepAudit = mock(EntryPatrolDeepAuditService.class);
        stored = new AtomicReference<EntryPatrolJob>();
        when(jobs.save(any(EntryPatrolJob.class))).thenAnswer(invocation -> {
            EntryPatrolJob job = invocation.getArgument(0);
            if (job.getId() == null) job.setId(11L);
            stored.set(job);
            return job;
        });
        when(jobs.findById(11L)).thenAnswer(invocation -> Optional.ofNullable(stored.get()));
        service = new EntryPatrolJobService(jobs, mock(EntryPatrolResultRepository.class), legacy,
                mock(EntryPatrolSettingsService.class), mock(AiChatSessionService.class),
                mock(EntryInventoryService.class), crossMerge, findingMerge, deepAudit);
        ReflectionTestUtils.setField(service, "v2Coordinator", coordinator);
    }

    @AfterEach
    void shutdown() {
        service.shutdownJobExecutor();
    }

    @Test
    void enforceNeverRunsLegacyOrLegacyPostBatchModelHooks() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = frozen("ENFORCE_V2");
        when(coordinator.prepare(eq(7L), eq(11L), any(), eq(5))).thenReturn(frozen);
        Map<String, Object> summary = new LinkedHashMap<String, Object>();
        summary.put("contractVersion", 2);
        summary.put("totalUnits", 8);
        summary.put("status", "PARTIAL");
        when(coordinator.run(eq(frozen), eq(7L), eq(11L), any(), any(), any())).thenReturn(summary);
        service.createAndStart(7L, 3, 70, 5);
        verify(coordinator, timeout(2000)).run(eq(frozen), eq(7L), eq(11L), any(), any(), any());
        verify(coordinator, timeout(2000)).forget(11L);
        assertEquals(EntryPatrolJob.JobStatus.success, stored.get().getStatus());
        assertEquals(8, stored.get().getTotalCount());
        assertEquals("PARTIAL", JSON.parseObject(stored.get().getResultSummary()).getString("status"));
        verifyNoInteractions(legacy, crossMerge, findingMerge, deepAudit);
    }

    @Test
    void shadowFailureCannotReplaceLegacyAuthorityOrItsSummary() throws Exception {
        EntryPatrolV2Coordinator.FrozenJob frozen = frozen("SHADOW_V2");
        when(coordinator.prepare(eq(7L), eq(11L), any(), eq(5))).thenReturn(frozen);
        doAnswer(invocation -> {
            EntryPatrolOrchestrator.ProgressReporter reporter = invocation.getArgument(1);
            reporter.onStart(2);
            reporter.onComplete("{\"legacyMarker\":\"preserved\"}");
            return null;
        }).when(legacy).patrolBatch(any(), any());
        when(coordinator.run(eq(frozen), eq(7L), eq(11L), any(), any(), any()))
                .thenThrow(new IllegalStateException("scripted shadow failure"));
        service.createAndStart(7L, 3, 70, 5);
        verify(coordinator, timeout(2000)).forget(11L);
        assertEquals(EntryPatrolJob.JobStatus.success, stored.get().getStatus());
        assertEquals("preserved", JSON.parseObject(stored.get().getResultSummary()).getString("legacyMarker"));
        assertEquals("FAILED", JSON.parseObject(stored.get().getResultSummary()).getJSONObject("shadowV2").getString("status"));
        assertEquals("COMPLETED", JSON.parseObject(stored.get().getOptionsJson()).getString("legacyExecutionState"));
    }

    @Test
    void interruptedOrMalformedFreezeCannotFallBackToLegacyDispatch() {
        EntryPatrolJob job = new EntryPatrolJob();
        job.setId(11L);
        job.setProjectId(7L);
        job.setStatus(EntryPatrolJob.JobStatus.pending);
        job.setOptionsJson("{\"auditContractState\":\"PREPARING\"}");
        stored.set(job);
        when(jobs.findByStatusInOrderByIdAsc(anyCollection())).thenReturn(Collections.singletonList(job));
        assertEquals(1, service.recoverInterruptedJobs().get("failed"));
        assertEquals(EntryPatrolJob.JobStatus.failed, job.getStatus());
        verifyNoInteractions(legacy, coordinator);
    }

    @Test
    void freezeFailurePersistsFailureAndNeverQueuesModelWork() throws Exception {
        when(coordinator.prepare(eq(7L), eq(11L), any(), eq(5))).thenThrow(new IllegalStateException("missing snapshot"));
        assertThrows(IllegalStateException.class, () -> service.createAndStart(7L, 3, 70, 5));
        assertEquals(EntryPatrolJob.JobStatus.failed, stored.get().getStatus());
        verify(coordinator, never()).run(any(), anyLong(), anyLong(), any(), any(), any());
        verifyNoInteractions(legacy);
    }

    @Test
    void shadowOptionsAndLegacyPhaseWritebackPreserveNullDescriptorKeys() throws Exception {
        descriptorRoundTrip("SHADOW_V2");
    }

    @Test
    void enforceOptionsPreserveNullDescriptorKeys() throws Exception {
        descriptorRoundTrip("ENFORCE_V2");
    }

    private void descriptorRoundTrip(String mode) throws Exception {
        EntryPatrolV2Coordinator.FrozenJob original = frozen(mode); Map<String, Object> descriptor = new TreeMap<String, Object>();
        descriptor.put("binding", null); descriptor.put("provider", 0); descriptor.put("temperature", 0.1); descriptor.put("model", "scripted-model");
        original.setModelDescriptor(descriptor); String expected = AuditRunContext.digest(descriptor);
        when(coordinator.prepare(eq(7L), eq(11L), any(), isNull())).thenReturn(original);
        AtomicReference<EntryPatrolV2Coordinator.FrozenJob> delivered = new AtomicReference<EntryPatrolV2Coordinator.FrozenJob>();
        when(coordinator.run(any(), eq(7L), eq(11L), any(), any(), any())).thenAnswer(invocation -> {
            delivered.set(invocation.getArgument(0)); return Collections.<String, Object>singletonMap("status", "PARTIAL");
        });
        service.createAndStart(7L, null, null, null);
        verify(coordinator, timeout(2000)).forget(11L);
        assertNotNull(delivered.get()); assertTrue(delivered.get().getModelDescriptor().containsKey("binding"));
        assertEquals(expected, AuditRunContext.digest(delivered.get().getModelDescriptor()));
        EntryPatrolV2Coordinator.FrozenJob storedContract = JSON.parseObject(stored.get().getOptionsJson()).getObject("auditContract", EntryPatrolV2Coordinator.FrozenJob.class);
        assertTrue(storedContract.getModelDescriptor().containsKey("binding")); assertNull(storedContract.getModelDescriptor().get("binding"));
        assertEquals(expected, AuditRunContext.digest(storedContract.getModelDescriptor()));
        if ("SHADOW_V2".equals(mode)) assertEquals("COMPLETED", JSON.parseObject(stored.get().getOptionsJson()).getString("legacyExecutionState"));
    }

    private EntryPatrolV2Coordinator.FrozenJob frozen(String mode) {
        EntryPatrolV2Coordinator.FrozenJob frozen = new EntryPatrolV2Coordinator.FrozenJob();
        frozen.setMode(mode);
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(7L);
        context.setOwnerId(11L);
        context.setPlanId(17L);
        frozen.setContext(context);
        return frozen;
    }

    @Test
    void recoveryCancellationInvalidatesFrozenPlanBeforeFinishingJob() {
        EntryPatrolJob job = new EntryPatrolJob();
        job.setId(11L); job.setProjectId(7L);
        job.setStatus(EntryPatrolJob.JobStatus.running);
        job.setCancelRequested(true);
        job.setOptionsJson("{\"auditContractState\":\"READY\",\"auditContract\":" + JSON.toJSONString(frozen("ENFORCE_V2")) + "}");
        when(jobs.findByStatusInOrderByIdAsc(anyCollection())).thenReturn(Collections.singletonList(job));
        assertEquals(1, service.recoverInterruptedJobs().get("cancelled"));
        verify(coordinator).cancel(any(EntryPatrolV2Coordinator.FrozenJob.class), eq(7L), eq(11L));
        assertEquals(EntryPatrolJob.JobStatus.cancelled, job.getStatus());
        verifyNoInteractions(legacy);
    }

    @Test
    void enforceDefaultLatestAndLookupUseV2ProjectionAndNeverHistoricalLegacyResults() {
        com.codeaudit.code_audit_backend.audit.ai.evidence.AuditPatrolJobV2ViewService projections =
                mock(com.codeaudit.code_audit_backend.audit.ai.evidence.AuditPatrolJobV2ViewService.class);
        ReflectionTestUtils.setField(service, "v2ResultViews", projections);
        EntryPatrolJob job = new EntryPatrolJob();
        job.setId(11L); job.setProjectId(7L); job.setStatus(EntryPatrolJob.JobStatus.success);
        job.setOptionsJson("{\"auditContractState\":\"READY\",\"auditContract\":" + JSON.toJSONString(frozen("ENFORCE_V2")) + "}");
        stored.set(job);
        when(jobs.findFirstByProjectIdOrderByCreatedAtDescIdDesc(7L)).thenReturn(Optional.of(job));
        Map<String, Object> projected = new LinkedHashMap<>();
        List<Map<String, Object>> matching = new ArrayList<>();
        for (String verdict : Arrays.asList("rejected", "review", "confirmed")) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("filePath", "Orders.java"); row.put("methodName", "load"); row.put("verdict", verdict);
            row.put("hasUnclosedScope", !"rejected".equals(verdict)); matching.add(row);
        }
        projected.put("results", matching); projected.put("legacyProjectionLossy", true);
        when(projections.legacyResults(11L)).thenReturn(projected);
        assertSame(projected, service.getJobResults(11L));
        assertSame(projected, service.getLatestResults(7L));
        Map<String, Object> selected = service.findResult(7L, "Orders.java", "load");
        assertEquals("confirmed", selected.get("verdict"));
        assertEquals(true, selected.get("hasUnclosedScope"));
        assertEquals(3, ((List<?>) selected.get("matchingEntryVariants")).size());
        assertNull(service.findResult(7L, "NotInSnapshot.java", "load"));
    }
}
