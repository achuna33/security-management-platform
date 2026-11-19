package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import java.util.Optional;

class AuditBudgetServiceTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final AuditPlanRepository plans = mock(AuditPlanRepository.class);
    private final AuditBudgetService budgets = new AuditBudgetService(plans, mapper);

    @Test
    void reservesReviewBudgetAndSettlesIdempotentlyWithoutTreatingUnknownUsageAsFree() throws Exception {
        AuditRunContext context = context();
        AuditPlanEntity plan = plan(context);
        AuditBudgetService.Reservation first = budgets.reserve(context, 800L, false, 1000L, 10);
        assertNotNull(first);
        assertNull(budgets.reserve(context, 51L, false, 1000L, 10));
        AuditBudgetService.Reservation review = budgets.reserve(context, 150L, true, 1000L, 10);
        assertNotNull(review);
        assertNull(budgets.reserve(context, 1L, true, 1000L, 10));
        budgets.settle(context, first.getId(), 400L);
        budgets.settle(context, first.getId(), 400L);
        budgets.settle(context, review.getId(), null);
        AuditBudgetService.Ledger ledger = mapper.readValue(plan.getBudgetJson(), AuditBudgetService.Ledger.class);
        assertEquals(400L, ledger.getMainCharged());
        assertEquals(150L, ledger.getReviewCharged());
        assertEquals(1, ledger.getUnknownUsageCalls());
        assertEquals(2, ledger.getSettledCalls());
        assertNotNull(budgets.reserve(context, 450L, false, 1000L, 10));
        assertThrows(IllegalArgumentException.class, () -> budgets.settle(context, first.getId(), 401L));
    }

    @Test
    void providerOverageStopsFurtherDispatchAndCallsHaveSeparateHardCap() throws Exception {
        AuditRunContext context = context();
        AuditPlanEntity plan = plan(context);
        AuditBudgetService.Reservation first = budgets.reserve(context, 100L, false, 1000L, 1);
        assertNull(budgets.reserve(context, 1L, false, 1000L, 1));
        budgets.settle(context, first.getId(), 120L);
        assertTrue(mapper.readValue(plan.getBudgetJson(), AuditBudgetService.Ledger.class).isProviderUsageExceededEstimate());
        assertNull(budgets.reserve(context, 1L, true, 1000L, 1));
        assertThrows(IllegalArgumentException.class, () -> budgets.reserve(context, 1L, false, 2000L, 1));
    }

    @Test
    void cancellationRejectsDispatchButStillAccountsForAlreadyDispatchedUsage() throws Exception {
        AuditRunContext context = context();
        AuditPlanEntity plan = plan(context);
        AuditBudgetService.Reservation reservation = budgets.reserve(context, 100L, false, 1000L, 10);
        plan.setStatus("CANCELLED");
        assertThrows(IllegalStateException.class, () -> budgets.reserve(context, 1L, false, 1000L, 10));
        budgets.settle(context, reservation.getId(), 50L);
        assertEquals(50L, mapper.readValue(plan.getBudgetJson(), AuditBudgetService.Ledger.class).getMainCharged());
    }

    @Test
    void sameFingerprintDoesNotPermitCrossOwnerOrSnapshotBudgetAccess() {
        AuditRunContext context = context();
        AuditPlanEntity plan = plan(context);
        context.setOwnerId(2L);
        assertThrows(IllegalArgumentException.class, () -> budgets.reserve(context, 1L, false, 1000L, 10));
        context.setOwnerId(1L);
        plan.setSnapshotId(4L);
        assertThrows(IllegalArgumentException.class, () -> budgets.reserve(context, 1L, false, 1000L, 10));
        assertNull(plan.getBudgetJson());
    }

    @Test
    void rejectsOverflowingBudgetPolicyBeforeMutation() {
        AuditRunContext context = context();
        AuditPlanEntity plan = plan(context);
        assertThrows(IllegalArgumentException.class, () -> budgets.reserve(context, 1L, false, Long.MAX_VALUE, 10));
        assertNull(plan.getBudgetJson());
    }

    private AuditPlanEntity plan(AuditRunContext context) {
        AuditPlanEntity plan = new AuditPlanEntity();
        plan.setId(1L);
        plan.setProjectId(7L);
        plan.setContractVersion(2);
        plan.setStatus("RUNNING");
        plan.setOwnerKind(context.getOwnerKind());
        plan.setOwnerId(context.getOwnerId());
        plan.setSnapshotId(context.getSnapshotId());
        plan.setRunFingerprint(context.fingerprint());
        when(plans.lockForCancellation(1L)).thenReturn(Optional.of(plan));
        return plan;
    }

    private AuditRunContext context() {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(7L);
        context.setOwnerKind("ENTRY_PATROL");
        context.setOwnerId(1L);
        context.setPlanId(1L);
        context.setSnapshotId(3L);
        context.setArtifactRef("artifact");
        context.setArtifactSha256("sha");
        context.setInventoryVersion("inventory/2");
        context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts");
        context.setPolicyDigest("policy");
        context.setConfigDigest("config");
        context.setModelFingerprint("model");
        context.setPromptDigest("prompt");
        context.setSkillDigest("skills");
        context.setToolsetDigest("tools");
        context.setEvaluationMode("mock");
        return context;
    }
}
