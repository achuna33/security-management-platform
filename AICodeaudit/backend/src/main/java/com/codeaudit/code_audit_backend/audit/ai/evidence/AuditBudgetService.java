package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import java.util.*;

@Service
@RequiredArgsConstructor
public class AuditBudgetService {
    private final AuditPlanRepository plans;
    private final ObjectMapper mapper;

    @Data
    public static class Ledger {
        private long totalLimit;
        private long reviewReserve;
        private int maxCalls;
        private long mainCharged;
        private long reviewCharged;
        private long mainReserved;
        private long reviewReserved;
        private long reportedTokens;
        private int dispatchedCalls;
        private int settledCalls;
        private int unknownUsageCalls;
        private boolean providerUsageExceededEstimate;
        private Map<String, Reservation> reservations = new LinkedHashMap<String, Reservation>();
    }

    @Data
    public static class Reservation {
        private String id;
        private long tokens;
        private boolean review;
        private boolean settled;
        private Long reportedTokens;
    }

    @Transactional
    public Reservation reserve(AuditRunContext context, long estimatedUpperTokens, boolean review,
            long totalLimit, int maxCalls) {
        if (estimatedUpperTokens < 1 || totalLimit < 1 || totalLimit > 1000000000L || maxCalls < 1 || maxCalls > 10000) {
            throw new IllegalArgumentException("INVALID_BUDGET");
        }
        AuditPlanEntity plan = requirePlan(context);
        if (!"RUNNING".equals(plan.getStatus())) {
            throw new IllegalStateException("PLAN_NOT_DISPATCHABLE");
        }
        Ledger ledger = read(plan);
        if (ledger.getTotalLimit() == 0) {
            ledger.setTotalLimit(totalLimit);
            ledger.setReviewReserve(Math.max(1, (totalLimit * 15 + 99) / 100));
            ledger.setMaxCalls(maxCalls);
        } else if (ledger.getTotalLimit() != totalLimit || ledger.getMaxCalls() != maxCalls) {
            throw new IllegalArgumentException("BUDGET_POLICY_CHANGED");
        }
        long available = review
                ? ledger.getReviewReserve() - ledger.getReviewCharged() - ledger.getReviewReserved()
                : ledger.getTotalLimit() - ledger.getReviewReserve() - ledger.getMainCharged() - ledger.getMainReserved();
        if (ledger.isProviderUsageExceededEstimate() || ledger.getDispatchedCalls() >= maxCalls
                || ledger.getReservations().size() >= 10000 || available < estimatedUpperTokens) {
            return null;
        }
        Reservation reservation = new Reservation();
        reservation.setId(UUID.randomUUID().toString());
        reservation.setTokens(estimatedUpperTokens);
        reservation.setReview(review);
        ledger.getReservations().put(reservation.getId(), reservation);
        ledger.setDispatchedCalls(ledger.getDispatchedCalls() + 1);
        if (review) ledger.setReviewReserved(ledger.getReviewReserved() + estimatedUpperTokens);
        else ledger.setMainReserved(ledger.getMainReserved() + estimatedUpperTokens);
        save(plan, ledger);
        return reservation;
    }

    @Transactional
    public void settle(AuditRunContext context, String reservationId, Long reportedTokens) {
        AuditPlanEntity plan = requirePlan(context);
        Ledger ledger = read(plan);
        Reservation reservation = ledger.getReservations().get(reservationId);
        if (reservation == null || reportedTokens != null && reportedTokens < 0) {
            throw new IllegalArgumentException("INVALID_BUDGET_SETTLEMENT");
        }
        if (reservation.isSettled()) {
            if (!Objects.equals(reportedTokens, reservation.getReportedTokens())) {
                throw new IllegalArgumentException("SETTLEMENT_CONFLICT");
            }
            return;
        }
        long charged = reportedTokens == null ? reservation.getTokens() : reportedTokens;
        if (reservation.isReview()) {
            ledger.setReviewReserved(ledger.getReviewReserved() - reservation.getTokens());
            ledger.setReviewCharged(ledger.getReviewCharged() + charged);
        } else {
            ledger.setMainReserved(ledger.getMainReserved() - reservation.getTokens());
            ledger.setMainCharged(ledger.getMainCharged() + charged);
        }
        if (reportedTokens == null) ledger.setUnknownUsageCalls(ledger.getUnknownUsageCalls() + 1);
        else ledger.setReportedTokens(ledger.getReportedTokens() + reportedTokens);
        if (charged > reservation.getTokens()) ledger.setProviderUsageExceededEstimate(true);
        ledger.setSettledCalls(ledger.getSettledCalls() + 1);
        reservation.setSettled(true);
        reservation.setReportedTokens(reportedTokens);
        save(plan, ledger);
    }

    private AuditPlanEntity requirePlan(AuditRunContext context) {
        if (context == null || context.getPlanId() == null) {
            throw new IllegalArgumentException("BUDGET_CONTEXT_REQUIRED");
        }
        AuditPlanEntity plan = plans.lockForCancellation(context.getPlanId())
                .orElseThrow(() -> new IllegalArgumentException("PLAN_NOT_FOUND"));
        if (!context.getProjectId().equals(plan.getProjectId()) || !Integer.valueOf(2).equals(plan.getContractVersion())
                || !context.fingerprint().equals(plan.getRunFingerprint())
                || !Objects.equals(context.getSnapshotId(), plan.getSnapshotId())
                || !Objects.equals(context.getOwnerKind(), plan.getOwnerKind())
                || !Objects.equals(context.getOwnerId(), plan.getOwnerId())) {
            throw new IllegalArgumentException("BUDGET_CONTEXT_MISMATCH");
        }
        return plan;
    }

    private Ledger read(AuditPlanEntity plan) {
        try {
            return plan.getBudgetJson() == null ? new Ledger() : mapper.readValue(plan.getBudgetJson(), Ledger.class);
        } catch (java.io.IOException exception) {
            throw new IllegalStateException("BUDGET_LEDGER_INVALID", exception);
        }
    }

    private void save(AuditPlanEntity plan, Ledger ledger) {
        try {
            plan.setBudgetJson(mapper.writeValueAsString(ledger));
            plans.saveAndFlush(plan);
        } catch (com.fasterxml.jackson.core.JsonProcessingException exception) {
            throw new IllegalStateException("BUDGET_LEDGER_INVALID", exception);
        }
    }
}
