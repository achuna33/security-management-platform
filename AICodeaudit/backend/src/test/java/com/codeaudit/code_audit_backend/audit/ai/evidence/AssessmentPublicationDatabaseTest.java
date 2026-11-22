package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.*;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.EvidenceSnapshotBuilder;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.*;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.orm.jpa.*;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.TransactionTemplate;
import javax.persistence.EntityManager;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AssessmentPublicationDatabaseTest {
    private SessionFactory factory;
    private EntityManager manager;
    private TransactionTemplate transactions;
    private AuditPlanRepository plans;
    private AuditUnitAssessmentRepository assessments;
    private FindingEvidencePersistenceService writer;
    private AssessmentPublicationDispatcher dispatcher;
    private Long projectId;
    private Long planId;
    private Long assessmentId;
    private String originalSemantic;
    private final ObjectMapper mapper = new ObjectMapper();
    private final AtomicBoolean failSecondWrite = new AtomicBoolean(true);
    private final AuthorizationPolicyPackService policyPacks = mock(AuthorizationPolicyPackService.class);

    @BeforeEach
    void setup() throws Exception {
        factory = new Configuration().addAnnotatedClass(AuditPlanEntity.class).addAnnotatedClass(AuditPlanUnitEntity.class)
                .addAnnotatedClass(AuditUnitAssessmentEntity.class).addAnnotatedClass(Project.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=MySQL;LOCK_TIMEOUT=10000")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop").buildSessionFactory();
        JpaTransactionManager transactionManager = new JpaTransactionManager(factory);
        transactions = new TransactionTemplate(transactionManager);
        manager = SharedEntityManagerCreator.createSharedEntityManager(factory);
        JpaRepositoryFactory repositories = new JpaRepositoryFactory(manager);
        ProjectRepository projects = repositories.getRepository(ProjectRepository.class);
        plans = repositories.getRepository(AuditPlanRepository.class);
        AuditPlanUnitRepository units = repositories.getRepository(AuditPlanUnitRepository.class);
        assessments = repositories.getRepository(AuditUnitAssessmentRepository.class);
        writer = mock(FindingEvidencePersistenceService.class);
        AssessmentPublisher target = new AssessmentPublisher(plans, units, assessments, projects,
                mock(VulnerabilityRepository.class), writer, mock(EvidenceSnapshotBuilder.class), mapper);
        org.springframework.test.util.ReflectionTestUtils.setField(target, "policyPacks", policyPacks);
        AssessmentPublisher publisher = proxy(target, transactionManager);
        AssessmentPublicationJournal journal = proxy(new AssessmentPublicationJournal(projects, plans, units,
                assessments, mapper), transactionManager);
        dispatcher = new AssessmentPublicationDispatcher(publisher, journal);
        transactions.execute(status -> {
            manager.createNativeQuery("CREATE TABLE publication_probe (finding_key VARCHAR(100) PRIMARY KEY, vulnerability_id BIGINT)").executeUpdate();
            Project project = new Project();
            project.setName("fixture"); project.setSystemId(1L); project.setVersion("1");
            project.setLanguage("java"); project.setDetectionMethod("upload");
            projectId = projects.saveAndFlush(project).getId();
            return null;
        });
        AuditRunContext context = context();
        AuditPlanEntity plan = new AuditPlanEntity();
        plan.setProjectId(projectId); plan.setContractVersion(2); plan.setSnapshotId(3L);
        plan.setOwnerKind(context.getOwnerKind()); plan.setOwnerId(context.getOwnerId());
        plan.setRunFingerprint(context.fingerprint()); plan.setScene("entry_patrol");
        plan.setMode("STRUCTURED"); plan.setStatus("RUNNING");
        plan.setManifestJson(mapper.writeValueAsString(Collections.singletonMap("runContext", context)));
        planId = transactions.execute(status -> plans.saveAndFlush(plan).getId());
        AuditPlanUnitEntity unit = new AuditPlanUnitEntity();
        unit.setPlanId(planId); unit.setUnitKey("scope"); unit.setOrigins("ENTRYPOINT");
        unit.setStatus("AUDITED"); unit.setV2ExecutionState("COMPLETED"); unit.setSemanticCoverage("OPEN");
        Long unitId = transactions.execute(status -> units.saveAndFlush(unit).getId());
        AuditUnitAssessment assessment = new AuditUnitAssessment();
        assessment.setValidatorVersion(AssessmentValidator.VERSION);
        AuditUnitAssessment.Review review = new AuditUnitAssessment.Review();
        review.setPolicyVersion(AuditReviewPolicy.VERSION); review.setSelected(true); review.setState("AGREED");
        assessment.setReview(review);
        for (String key : Arrays.asList("audit-v2|root-one", "audit-v2|root-two")) {
            AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
            finding.setFindingKey(key); finding.setCategory("OBJECT"); finding.setConclusion("scripted transaction fixture");
            finding.getEvidenceRefs().add("receipt"); assessment.getFindings().add(finding);
            review.getPublishableFindingKeys().add(key);
        }
        SourceEvidenceBundle receipt = new SourceEvidenceBundle();
        receipt.setSnapshotId(3L); receipt.setFile("Orders.java");
        receipt.setDeliveredRange(new SourceEvidenceBundle.Range(1, 1, 2, 1));
        assessment.getEvidenceMetadata().put("receipt", receipt);
        originalSemantic = mapper.writeValueAsString(assessment);
        AuditUnitAssessmentEntity record = new AuditUnitAssessmentEntity();
        record.setProjectId(projectId); record.setPlanId(planId); record.setPlanUnitId(unitId); record.setAttemptNo(1);
        record.setRunFingerprint(context.fingerprint()); record.setAssessmentKey(AuditRunContext.digest("assessment"));
        record.setAssessmentJson(originalSemantic);
        record.setPublicationJson("{\"audit-v2|root-one\":{\"state\":\"PENDING\"},\"audit-v2|root-two\":{\"state\":\"PENDING\"}}");
        assessmentId = transactions.execute(status -> assessments.saveAndFlush(record).getId());
        transactions.execute(status -> {
            AuditPlanUnitEntity current = units.findById(unitId).get();
            current.setCurrentAssessmentId(assessmentId);
            return units.saveAndFlush(current);
        });
        when(writer.persist(anyString(), any(UnifiedFinding.class), isNull(), eq(true))).thenAnswer(invocation -> {
            UnifiedFinding finding = invocation.getArgument(1);
            long vulnerabilityId = finding.getFindingKey().endsWith("one") ? 101L : 102L;
            manager.createNativeQuery("INSERT INTO publication_probe(finding_key, vulnerability_id) VALUES(:key, :id)")
                    .setParameter("key", finding.getFindingKey()).setParameter("id", vulnerabilityId).executeUpdate();
            if (finding.getFindingKey().endsWith("two") && failSecondWrite.get()) throw new IllegalStateException("scripted crash");
            return vulnerabilityId;
        });
    }

    @AfterEach
    void close() { factory.close(); }

    @Test
    void crashRollsBackAllWritesAndSeparateJournalCanReplayWithoutDuplicates() throws Exception {
        dispatcher.publishOrDefer(projectId, planId, assessmentId);
        assertEquals(0L, probeCount());
        AuditUnitAssessmentEntity afterFailure = current();
        assertEquals(originalSemantic, afterFailure.getAssessmentJson());
        assertEquals("RETRY", mapper.readTree(afterFailure.getPublicationJson()).path("audit-v2|root-one").path("state").asText());
        assertEquals(1, mapper.readTree(afterFailure.getPublicationJson()).path("audit-v2|root-two").path("attempts").asInt());
        failSecondWrite.set(false);
        dispatcher.publishOrDefer(projectId, planId, assessmentId);
        assertEquals(2L, probeCount());
        dispatcher.publishOrDefer(projectId, planId, assessmentId);
        assertEquals(2L, probeCount());
        assertEquals("PUBLISHED", mapper.readTree(current().getPublicationJson()).path("audit-v2|root-two").path("state").asText());
        assertEquals(originalSemantic, current().getAssessmentJson());
        verify(writer, times(4)).persist(anyString(), any(UnifiedFinding.class), isNull(), eq(true));
    }

    @Test
    void publicationFailuresHaveDurableBoundedRetries() throws Exception {
        for (int attempt = 0; attempt < 5; attempt++) dispatcher.publishOrDefer(projectId, planId, assessmentId);
        assertEquals(0L, probeCount());
        assertEquals("RETRY_EXHAUSTED", mapper.readTree(current().getPublicationJson()).path("audit-v2|root-one").path("state").asText());
        verify(writer, times(6)).persist(anyString(), any(UnifiedFinding.class), isNull(), eq(true));
    }

    @Test
    void policyChangePreventsRecoveryPublicationBeforeAnyFindingWrite() throws Exception {
        doThrow(new IllegalArgumentException("AUTHORIZATION_POLICY_CHANGED_NEW_RUN_REQUIRED"))
                .when(policyPacks).requireCurrent(any());
        dispatcher.publishOrDefer(projectId, planId, assessmentId);
        assertEquals(0L, probeCount());
        verifyNoInteractions(writer);
        assertEquals("RETRY", mapper.readTree(current().getPublicationJson()).path("audit-v2|root-one").path("state").asText());
        assertEquals(originalSemantic, current().getAssessmentJson());
    }

    @Test
    void authorizationPublicationRequiresServerSemanticsInBothAssessments() throws Exception {
        transactions.execute(status -> {
            AuditUnitAssessmentEntity record = assessments.findById(assessmentId).get();
            AuditPlanUnitEntity unit = manager.find(AuditPlanUnitEntity.class, record.getPlanUnitId());
            unit.setUnitKey("authz:missing-server-analysis");
            manager.flush();
            return null;
        });
        dispatcher.publishOrDefer(projectId, planId, assessmentId);
        assertEquals(0L, probeCount());
        verifyNoInteractions(writer);
        assertEquals("BLOCKED_AUTHORIZATION_EVIDENCE", mapper.readTree(current().getPublicationJson())
                .path("audit-v2|root-one").path("state").asText());
    }

    private long probeCount() {
        return transactions.execute(status -> ((Number) manager.createNativeQuery("SELECT COUNT(*) FROM publication_probe").getSingleResult()).longValue());
    }

    private AuditUnitAssessmentEntity current() {
        return transactions.execute(status -> assessments.findById(assessmentId).get());
    }

    private <ServiceType> ServiceType proxy(ServiceType service, JpaTransactionManager manager) {
        ProxyFactory proxy = new ProxyFactory(service);
        proxy.addAdvice(new TransactionInterceptor(manager, new AnnotationTransactionAttributeSource()));
        return (ServiceType) proxy.getProxy();
    }

    private AuditRunContext context() {
        AuditRunContext context = new AuditRunContext();
        context.setProjectId(projectId); context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L);
        context.setSnapshotId(3L); context.setArtifactRef("artifact"); context.setArtifactSha256("sha");
        context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config");
        context.setModelFingerprint("model"); context.setPromptDigest("prompt"); context.setSkillDigest("skills");
        context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); context.setPublicationMode("ENFORCE_V2");
        return context;
    }
}
