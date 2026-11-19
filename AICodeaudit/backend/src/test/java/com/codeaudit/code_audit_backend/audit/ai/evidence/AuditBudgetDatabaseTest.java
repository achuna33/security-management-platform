package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.model.AuditPlanEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.*;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.orm.jpa.*;
import org.springframework.transaction.support.TransactionTemplate;
import java.util.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditBudgetDatabaseTest {
    private SessionFactory factory;
    private TransactionTemplate transactions;
    private AuditPlanRepository plans;
    private AuditBudgetService budgets;
    private AuditRunContext context;
    private final ObjectMapper mapper = new ObjectMapper();

    @BeforeEach
    void setup() {
        factory = new Configuration().addAnnotatedClass(AuditPlanEntity.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=MySQL;LOCK_TIMEOUT=10000")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop").buildSessionFactory();
        transactions = new TransactionTemplate(new JpaTransactionManager(factory));
        plans = new JpaRepositoryFactory(SharedEntityManagerCreator.createSharedEntityManager(factory))
                .getRepository(AuditPlanRepository.class);
        budgets = new AuditBudgetService(plans, mapper);
        context = new AuditRunContext();
        context.setProjectId(7L); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L);
        context.setSnapshotId(3L); context.setArtifactRef("artifact"); context.setArtifactSha256("sha");
        context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config");
        context.setModelFingerprint("model"); context.setPromptDigest("prompt"); context.setSkillDigest("skills");
        context.setToolsetDigest("tools"); context.setEvaluationMode("mock");
        AuditPlanEntity plan = new AuditPlanEntity();
        plan.setProjectId(7L); plan.setOwnerKind(context.getOwnerKind()); plan.setOwnerId(context.getOwnerId());
        plan.setSnapshotId(3L); plan.setContractVersion(2); plan.setRunFingerprint(context.fingerprint());
        plan.setScene("entry_patrol"); plan.setMode("STRUCTURED"); plan.setStatus("RUNNING");
        context.setPlanId(transactions.execute(status -> plans.saveAndFlush(plan).getId()));
    }

    @AfterEach
    void close() { factory.close(); }

    @Test
    void concurrentWorkersCannotBothSpendTheSameMainBudget() throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            Callable<AuditBudgetService.Reservation> attempt = () -> {
                start.await();
                return transactions.execute(status -> budgets.reserve(context, 600L, false, 1000L, 10));
            };
            Future<AuditBudgetService.Reservation> first = workers.submit(attempt);
            Future<AuditBudgetService.Reservation> second = workers.submit(attempt);
            start.countDown();
            int admitted = (first.get(10, TimeUnit.SECONDS) == null ? 0 : 1) + (second.get(10, TimeUnit.SECONDS) == null ? 0 : 1);
            assertEquals(1, admitted);
            AuditPlanEntity plan = transactions.execute(status -> plans.findById(context.getPlanId()).get());
            AuditBudgetService.Ledger ledger = mapper.readValue(plan.getBudgetJson(), AuditBudgetService.Ledger.class);
            assertEquals(600L, ledger.getMainReserved());
            assertEquals(1, ledger.getDispatchedCalls());
            assertNotNull(transactions.execute(status -> budgets.reserve(context, 150L, true, 1000L, 10)));
        } finally { workers.shutdownNow(); }
    }

    @Test
    void cancelledPlanRetainsReservationAndCanSettleButCannotDispatchAgain() throws Exception {
        AuditBudgetService.Reservation reservation = transactions.execute(status -> budgets.reserve(context, 300L, false, 1000L, 10));
        transactions.execute(status -> {
            AuditPlanEntity plan = plans.lockForCancellation(context.getPlanId()).get();
            plan.setStatus("CANCELLED");
            return plans.saveAndFlush(plan);
        });
        assertThrows(IllegalStateException.class, () -> transactions.execute(status -> budgets.reserve(context, 1L, false, 1000L, 10)));
        transactions.execute(status -> { budgets.settle(context, reservation.getId(), null); return null; });
        AuditPlanEntity plan = transactions.execute(status -> plans.findById(context.getPlanId()).get());
        AuditBudgetService.Ledger ledger = mapper.readValue(plan.getBudgetJson(), AuditBudgetService.Ledger.class);
        assertEquals(300L, ledger.getMainCharged());
        assertEquals(0L, ledger.getMainReserved());
        assertEquals(1, ledger.getUnknownUsageCalls());
    }
}
