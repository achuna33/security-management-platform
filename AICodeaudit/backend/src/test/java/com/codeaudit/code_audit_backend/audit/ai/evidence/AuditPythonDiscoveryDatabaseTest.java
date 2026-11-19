package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanService;
import com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditConcurrencyGovernor;
import com.codeaudit.code_audit_backend.audit.ai.AiChatSessionService;
import com.codeaudit.code_audit_backend.audit.ai.engine.*;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolV2Coordinator;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolAutoListener;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolJobService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolOrchestrator;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolSettingsService;
import com.codeaudit.code_audit_backend.audit.patrol.EntryPatrolDeepAuditService;
import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import com.codeaudit.code_audit_backend.dto.ProjectConfigDTO;
import com.codeaudit.code_audit_backend.service.ProjectConfigService;
import com.codeaudit.code_audit_backend.finding.CrossStreamMergeService;
import com.codeaudit.code_audit_backend.finding.FindingMergeService;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.orm.jpa.*;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.TransactionTemplate;
import javax.persistence.EntityManager;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.Semaphore;
import java.util.concurrent.AbstractExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
class AuditPythonDiscoveryDatabaseTest {
    @TempDir Path directory;
    private final ObjectMapper mapper = new ObjectMapper();
    private SessionFactory factory;

    @AfterEach
    void closeDatabase() { if (factory != null) factory.close(); }

    @Test
    void deletedWholeRouteRetainsFrozenSourceInvestigationThroughNativeReviewAndRecovery() throws Exception {
        runScenario("router-only-cross-file", "route");
    }

    @Test
    void deletedAllOperationsRetainFrozenSourceInvestigationThroughNativeReviewAndRecovery() throws Exception {
        runScenario("router-only-cross-file", "operations");
    }

    @Test
    void missingFactsAndInventoryDoNotEraseSourceDomainOrManufactureHttpEntries() throws Exception {
        runScenario("router-only-cross-file", "facts-and-inventory");
    }

    @Test
    void missingOneApplicationBindingDoesNotCollapseEqualUrlRoutes() throws Exception {
        runScenario("router-only-two-applications", "route");
    }

    @Test
    void legacySelfDowngradeCannotDisableInvestigationInANewPlan() throws Exception {
        runScenario("router-only-cross-file", "downgrade");
    }

    @Test
    void scanSuccessActuallyCreatesShadowFrozenSourceInvestigationWithNoLegacyOrSnapshotEntries() throws Exception {
        runScenario("router-only-cross-file", "facts-and-inventory", "SHADOW_V2");
    }

    @Test
    void scanSuccessActuallyCreatesEnforcedFrozenSourceInvestigationWithNoLegacyOrSnapshotEntries() throws Exception {
        runScenario("router-only-cross-file", "facts-and-inventory", "ENFORCE_V2");
    }

    private void runScenario(String variant, String mutation) throws Exception { runScenario(variant, mutation, null); }

    @SuppressWarnings("unchecked")
    private void runScenario(String variant, String mutation, String automaticMode) throws Exception {
        Path fixture = Paths.get(System.getProperty("authz.python.discovery.fixtureDir"), variant);
        Map<String, Object> envelope = mapper.readValue(fixture.resolve("worker-result.json").toFile(), Map.class);
        Map<String, Object> worker = PythonFactMapper.extractFacts(envelope);
        AnalysisResult result = PythonFactMapper.toResult("actual-python", worker);
        Map<String, Object> facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        List<EntryRecord> entries = FactsRouteEntryNormalizer.normalize((List<Map<String, Object>>) worker.get("routes"),
                (List<Map<String, Object>>) worker.get("symbols"), "python", "FASTAPI");
        Map<String, Object> business = (Map<String, Object>) facts.get(AuditWorkerFacts.BUSINESS_FACTS);
        if ("route".equals(mutation)) ((List<?>) business.get("routes")).remove(0);
        if ("operations".equals(mutation)) business.put("operations", Collections.emptyList());
        if ("facts-and-inventory".equals(mutation)) { facts.clear(); entries.clear(); }
        if ("downgrade".equals(mutation)) {
            business.put("schemaVersion", PythonAuthorizationFacts.SCHEMA_V4);
            business.put("adapterVersion", PythonAuthorizationFacts.ADAPTER_V4);
            for (Map<String, Object> route : (List<Map<String, Object>>) business.get("routes")) route.remove("assemblyBinding");
        }
        factory = new Configuration().addAnnotatedClass(AuditEvidenceSnapshot.class).addAnnotatedClass(AuditPlanEntity.class)
                .addAnnotatedClass(AuditPlanUnitEntity.class).addAnnotatedClass(AuditUnitAssessmentEntity.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=MySQL;LOCK_TIMEOUT=10000")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop").buildSessionFactory();
        JpaTransactionManager transactionManager = new JpaTransactionManager(factory);
        EntityManager manager = SharedEntityManagerCreator.createSharedEntityManager(factory);
        JpaRepositoryFactory repositories = new JpaRepositoryFactory(manager);
        AuditPlanRepository plans = repositories.getRepository(AuditPlanRepository.class);
        AuditPlanUnitRepository units = repositories.getRepository(AuditPlanUnitRepository.class);
        AuditUnitAssessmentRepository assessments = repositories.getRepository(AuditUnitAssessmentRepository.class);
        AuditEvidenceSnapshotRepository snapshots = repositories.getRepository(AuditEvidenceSnapshotRepository.class);
        EvidenceSnapshotBuilder evidence = new EvidenceSnapshotBuilder(snapshots, mapper, directory.resolve("snapshots").toString());
        Path archive = directory.resolve("source.zip"); Files.copy(fixture.resolve("source.zip"), archive);
        EvidenceSnapshotBuilder.FrozenArtifact artifact = evidence.freeze(7L, archive, SourceEvidenceBundle.sha256(Files.readAllBytes(archive)));
        AuditEvidenceSnapshot snapshot = new TransactionTemplate(transactionManager).execute(status -> {
            try { return evidence.publish(artifact, 1L, facts, entries, Collections.emptyList()); }
            catch (java.io.IOException invalid) { throw new IllegalStateException(invalid); }
        });
        AuditPlanService planTarget = new AuditPlanService(plans, units, mapper, null, null, null);
        ReflectionTestUtils.setField(planTarget, "snapshotRepository", snapshots);
        ReflectionTestUtils.setField(planTarget, "assessmentRepository", assessments);
        AuditPlanService planService = proxy(planTarget, transactionManager);
        AuditBudgetService budgets = proxy(new AuditBudgetService(plans, mapper), transactionManager);
        SkillEngineInvoker invoker = mock(SkillEngineInvoker.class);
        SkillEngineInvoker.FrozenAuditModel model = frozenModel();
        when(invoker.freezeAuditModel(null, null, null)).thenReturn(model);
        AtomicInteger calls = new AtomicInteger();
        AtomicInteger discoverySessions = new AtomicInteger();
        AtomicInteger deliveredSessions = new AtomicInteger();
        when(invoker.completeFrozenTurn(eq(model), anyList(), any(), isNull())).thenAnswer(invocation -> {
            calls.incrementAndGet();
            List<AuditLlmMessage> messages = invocation.getArgument(1);
            JsonNode input = mapper.readTree(messages.get(1).getContent());
            boolean discovery = input.path("flow").path("resourceCandidate").asText().startsWith("python-discovery:");
            AuditLlmResult response = new AuditLlmResult();
            boolean delivered = messages.stream().anyMatch(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()));
            if (!delivered) {
                if (discovery) {
                    discoverySessions.incrementAndGet();
                    assertEquals(0, input.path("entries").size()); assertEquals(6, input.path("requiredClaims").size());
                    assertEquals("FLOW_DISCOVERY", input.path("scopeKind").asText());
                    assertEquals(AuditPythonDiscoveryCoverage.VERSION, input.path("flow").path("observations").get(0).path("sourceContract").asText());
                    assertTrue(input.path("sourceRequirements").size() > 0);
                }
                List<AuditLlmToolCall> reads = new ArrayList<AuditLlmToolCall>();
                for (JsonNode requirement : input.path("sourceRequirements")) {
                    if (!"RESOLVED".equals(requirement.path("resolution").asText())) continue;
                    Map<String, Object> request = new LinkedHashMap<String, Object>(); request.put("path", requirement.path("file").asText());
                    if ("DECLARATION".equals(requirement.path("rangeKind").asText())) {
                        JsonNode range = requirement.path("requiredRange"); request.put("startLine", range.path("startLine").asInt());
                        request.put("startColumn", range.path("startColumn").asInt()); request.put("endLine", range.path("endLine").asInt());
                    } else {
                        request.put("methodName", requirement.path("methodName").asText()); request.put("anchorLine", requirement.path("anchorLine").asInt());
                    }
                    reads.add(new AuditLlmToolCall("source-" + calls.get() + "-" + reads.size(), "read_source_file", mapper.writeValueAsString(request)));
                }
                if (!reads.isEmpty()) { response.setToolCalls(reads); response.setPromptTokens(20L); response.setCompletionTokens(20L); return response; }
            }
            List<String> receipts = new ArrayList<String>();
            for (AuditLlmMessage message : messages) if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                String receipt = mapper.readTree(message.getContent()).path("deliveryReceiptId").asText(null);
                if (receipt != null) receipts.add(receipt);
            }
            if (discovery) {
                deliveredSessions.incrementAndGet(); assertFalse(receipts.isEmpty());
                JsonNode sources = input.path("flow").path("observations").get(0).path("coverage").path("sourceIndex").path("readableModuleSources");
                assertEquals(sources.size(), input.path("sourceRequirements").size());
                for (JsonNode source : sources) {
                    String file = source.path("file").asText();
                    String expected = new String(Files.readAllBytes(fixture.resolve("project").resolve(file)), StandardCharsets.UTF_8);
                    boolean found = false;
                    for (AuditLlmMessage message : messages) if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                        JsonNode read = mapper.readTree(message.getContent());
                        if (file.equals(read.path("file").asText()) && expected.equals(read.path("content").asText())
                                && source.path("sourceSha256").asText().equals(read.path("sourceSha256").asText())) found = true;
                    }
                    assertTrue(found, "Each independent review must receive complete frozen module: " + file);
                }
            }
            AuditUnitAssessment proposal = new AuditUnitAssessment(); proposal.setRunFingerprint(input.path("runFingerprint").asText());
            proposal.setScope(input.path("scope").asText());
            for (JsonNode raw : input.path("requiredClaims")) {
                AuditUnitAssessment.Claim claim = mapper.treeToValue(raw, AuditUnitAssessment.Claim.class);
                claim.setResult(receipts.isEmpty() ? AuditUnitAssessment.ClaimResult.UNKNOWN : AuditUnitAssessment.ClaimResult.SATISFIED);
                claim.setReason("Scripted source delivery check does not establish deployment or policy");
                claim.getEvidenceRefs().addAll(receipts); proposal.getClaims().add(claim);
            }
            response.setFullAnswer(mapper.writeValueAsString(proposal)); response.setPromptTokens(20L); response.setCompletionTokens(20L); return response;
        });
        AuditUnitExecutionService execution = new AuditUnitExecutionService(evidence, planService, new AssessmentValidator(), invoker, mapper, budgets);
        ProjectConfigRepository configurations = mock(ProjectConfigRepository.class);
        ProjectConfig configuration = new ProjectConfig(); configuration.setAiAuditContractMode(automaticMode == null ? "SHADOW_V2" : automaticMode);
        configuration.setAiAuditShadowTokenBudget(2000000L); configuration.setFileUuid("source.zip");
        when(configurations.findByProjectId(7L)).thenReturn(configuration);
        AiAuditConcurrencyGovernor governor = mock(AiAuditConcurrencyGovernor.class);
        when(governor.onBatchStart(7L, "entry-patrol-v2:11", 1)).thenReturn(new Semaphore(1));
        AssessmentPublicationDispatcher publisher = mock(AssessmentPublicationDispatcher.class);
        EntryPatrolV2Coordinator coordinator = new EntryPatrolV2Coordinator(configurations, snapshots, evidence, plans, units, planService,
                execution, publisher, invoker, governor, mapper);
        ReflectionTestUtils.setField(coordinator, "uploadFilePath", directory.toString());
        EntryPatrolV2Coordinator.FrozenJob frozen = automaticMode == null ? coordinator.prepare(7L, 11L, null, null)
                : startAutomatically(automaticMode, coordinator, calls);
        List<AuditPlanUnitEntity> population = units.findByPlanIdOrderByIdAsc(frozen.getContext().getPlanId());
        assertEquals(entries.size(), population.stream().filter(unit -> !unit.getUnitKey().startsWith("flow:")).count());
        AuditPlanUnitEntity investigation = population.stream().filter(unit -> unit.getUnitKey().startsWith("flow:"))
                .filter(unit -> AuditPythonDiscoveryCoverage.recognizes(planService.frozenScope(frozen.getContext(), unit.getId(), unit.getUnitKey()))).findFirst().get();
        AuditScopeDefinition scope = planService.frozenScope(frozen.getContext(), investigation.getId(), investigation.getUnitKey());
        assertTrue(scope.getEntryKeys().isEmpty()); assertTrue(AuditFlowScopePlanner.executableDiscovery(scope));
        JsonNode coverage = mapper.valueToTree(scope.getObservations().get(0).get("coverage"));
        assertEquals(Arrays.asList("facts-and-inventory", "downgrade").contains(mutation) ? "UNKNOWN" : "GAPS", coverage.path("alignment").asText());
        assertTrue(coverage.path("counts").path("expectedRoutes").asInt() > 0);
        if ("route".equals(mutation)) assertEquals(1, coverage.path("differences").path("missingReportedRoutes").size());
        if ("operations".equals(mutation)) assertTrue(coverage.path("differences").path("missingReportedOperationCandidates").size() > 0);
        if ("facts-and-inventory".equals(mutation)) assertEquals(0, mapper.readTree(snapshot.getEntriesJson()).size());
        Map<String, Object> summary = coordinator.run(frozen, 7L, 11L, new AtomicBoolean(), () -> false,
                (processed, total) -> assertEquals(population.size(), total));
        assertEquals("PARTIAL", summary.get("status")); assertEquals(population.size(), summary.get("totalUnits"));
        assertEquals(2, discoverySessions.get()); assertEquals(2, deliveredSessions.get());
        Long assessmentId = units.findById(investigation.getId()).get().getCurrentAssessmentId();
        AuditUnitAssessmentEntity record = assessments.findById(assessmentId).get();
        AuditUnitAssessment assessment = mapper.readValue(record.getAssessmentJson(), AuditUnitAssessment.class);
        assertEquals(AuditUnitAssessment.ExecutionState.COMPLETED, assessment.getExecutionState());
        assertEquals(0, assessment.getFindings().size()); assertEquals(6, assessment.getClaims().size());
        assertTrue(assessment.getClaims().stream().allMatch(claim -> claim.getResult() == AuditUnitAssessment.ClaimResult.SATISFIED));
        assertEquals("BUSINESS_FLOW_REVIEW", assessment.getReview().getSelectionReason());
        AuditUnitAssessment independent = assessment.getReview().getIndependentAssessment(); assertNotNull(independent);
        assertEquals(assessment.getSourceRequirements(), independent.getSourceRequirements());
        assertEquals(assessment.getClaimSourceRequirements(), independent.getClaimSourceRequirements());
        assertTrue(assessment.getSourceRequirements().values().stream().allMatch(source -> "RESOLVED".equals(source.getResolution())));
        for (String debt : scope.getDiscoveryDebts()) {
            assertTrue(assessment.getDebts().stream().anyMatch(value -> debt.equals(value.getKind()) && "OPEN".equals(value.getDisposition())));
            assertTrue(independent.getDebts().stream().anyMatch(value -> debt.equals(value.getKind()) && "OPEN".equals(value.getDisposition())));
        }
        int previousCalls = calls.get(); String previousRecord = record.getAssessmentJson();
        coordinator.forget(11L);
        EntryPatrolV2Coordinator.FrozenJob recovered = mapper.readValue(mapper.writeValueAsBytes(frozen), EntryPatrolV2Coordinator.FrozenJob.class);
        Map<String, Object> recoveredSummary = coordinator.run(recovered, 7L, 11L, new AtomicBoolean(), () -> false, (processed, total) -> {});
        assertEquals(previousCalls, calls.get()); assertEquals(summary, recoveredSummary);
        assertEquals(assessmentId, units.findById(investigation.getId()).get().getCurrentAssessmentId());
        assertEquals(previousRecord, assessments.findById(assessmentId).get().getAssessmentJson());
        assertEquals(scope, planService.frozenScope(recovered.getContext(), investigation.getId(), investigation.getUnitKey()));
        if ("ENFORCE_V2".equals(automaticMode)) verify(publisher, atLeastOnce()).publishOrDefer(eq(7L), eq(frozen.getContext().getPlanId()), anyLong());
        else verifyNoInteractions(publisher);
        mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.resolve("discovery-" + mutation
                + (automaticMode == null ? "" : "-automatic-" + automaticMode) + "-database-assessment.json").toFile(), assessment);
    }

    private EntryPatrolV2Coordinator.FrozenJob startAutomatically(String mode, EntryPatrolV2Coordinator coordinator, AtomicInteger calls) throws Exception {
        EntryPatrolJobRepository jobs = mock(EntryPatrolJobRepository.class); AtomicReference<EntryPatrolJob> stored = new AtomicReference<EntryPatrolJob>();
        when(jobs.findTop3ByProjectIdOrderByCreatedAtDesc(7L)).thenReturn(Collections.emptyList());
        when(jobs.save(any(EntryPatrolJob.class))).thenAnswer(invocation -> {
            EntryPatrolJob job = invocation.getArgument(0); if (job.getId() == null) job.setId(11L); stored.set(job); return job;
        });
        when(jobs.findById(11L)).thenAnswer(invocation -> Optional.ofNullable(stored.get()));
        EntryInventoryService legacyInventory = mock(EntryInventoryService.class);
        EntryPatrolOrchestrator legacy = mock(EntryPatrolOrchestrator.class);
        doAnswer(invocation -> {
            EntryPatrolOrchestrator.ProgressReporter reporter = invocation.getArgument(1); reporter.onStart(0); reporter.onComplete("{\"legacyEmpty\":true}"); return null;
        }).when(legacy).patrolBatch(any(), any());
        EntryPatrolSettingsService settings = mock(EntryPatrolSettingsService.class); when(settings.resolveTokenBudgetPerJob()).thenReturn(2000000L);
        EntryPatrolJobService service = new EntryPatrolJobService(jobs, mock(EntryPatrolResultRepository.class), legacy, settings,
                mock(AiChatSessionService.class), legacyInventory, mock(CrossStreamMergeService.class), mock(FindingMergeService.class), mock(EntryPatrolDeepAuditService.class));
        ReflectionTestUtils.setField(service, "v2Coordinator", coordinator); ReflectionTestUtils.setField(service, "jobExecutor", new ImmediateExecutor());
        ProjectConfigDTO config = new ProjectConfigDTO(); config.setProjectId(7L); config.setAiAuditEnabled(true); config.setAiAuditEntryPatrolEnabled(true); config.setAiAuditContractMode(mode);
        ProjectConfigService configurations = mock(ProjectConfigService.class); when(configurations.getProjectConfigByProjectId(7L)).thenReturn(config);
        EntryPatrolAutoListener listener = new EntryPatrolAutoListener(service, jobs, configurations, legacyInventory);
        ReflectionTestUtils.setField(listener, "autoStartPatrolAfterScan", true);
        assertEquals(0, calls.get());
        try { listener.onScanTaskSucceeded(new ScanTaskSucceededEvent(this, 1L, 7L)); }
        finally { service.shutdownJobExecutor(); }
        assertNotNull(stored.get()); assertEquals(EntryPatrolJob.JobStatus.success, stored.get().getStatus()); assertTrue(calls.get() > 0);
        verifyNoInteractions(legacyInventory);
        if ("ENFORCE_V2".equals(mode)) verifyNoInteractions(legacy);
        JsonNode summary = mapper.readTree(stored.get().getResultSummary());
        assertEquals("PARTIAL", ("SHADOW_V2".equals(mode) ? summary.path("shadowV2") : summary).path("status").asText());
        return mapper.treeToValue(mapper.readTree(stored.get().getOptionsJson()).path("auditContract"), EntryPatrolV2Coordinator.FrozenJob.class);
    }

    private static class ImmediateExecutor extends AbstractExecutorService {
        private boolean stopped;
        public void shutdown() { stopped = true; }
        public List<Runnable> shutdownNow() { stopped = true; return Collections.emptyList(); }
        public boolean isShutdown() { return stopped; }
        public boolean isTerminated() { return stopped; }
        public boolean awaitTermination(long timeout, TimeUnit unit) { return stopped; }
        public void execute(Runnable command) { if (stopped) throw new java.util.concurrent.RejectedExecutionException(); command.run(); }
    }

    private SkillEngineInvoker.FrozenAuditModel frozenModel() {
        SkillEngineConfigService configurations = mock(SkillEngineConfigService.class);
        SkillEngineConfig parameters = new SkillEngineConfig(); parameters.setSkillMaxTokens(1000); when(configurations.get()).thenReturn(parameters);
        SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SharedModelConfig resolved = new SharedModelConfig(); resolved.setOk(true); resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE); resolved.setModel("scripted-model");
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        return new SkillEngineInvoker(configurations, null, resolver).freezeAuditModel(null, null, null);
    }

    @SuppressWarnings("unchecked")
    private <ServiceType> ServiceType proxy(ServiceType target, JpaTransactionManager transactionManager) {
        ProxyFactory proxy = new ProxyFactory(target); proxy.addAdvice(new TransactionInterceptor(transactionManager, new AnnotationTransactionAttributeSource()));
        return (ServiceType) proxy.getProxy();
    }
}
