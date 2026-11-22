package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanService;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.engine.*;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.*;
import com.codeaudit.code_audit_backend.repository.*;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.hibernate.SessionFactory;
import org.hibernate.cfg.Configuration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.SharedEntityManagerCreator;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AuditAuthorizationExecutionDatabaseTest {
    @TempDir Path directory;
    private final ObjectMapper mapper = new ObjectMapper();
    private final Map<String, String> sources = new LinkedHashMap<String, String>();
    private SessionFactory factory;
    private TransactionTemplate transactions;
    private AuditPlanRepository plans;
    private AuditPlanUnitRepository units;
    private AuditUnitAssessmentRepository assessments;
    private AuditPlanService planService;
    private AuthorizationPolicyPackService policyPacks;
    private AuthorizationPolicyPack pack;
    private SkillEngineInvoker invoker;
    private SkillEngineInvoker.FrozenAuditModel model;
    private AuditUnitExecutionService execution;
    private AuditUnitExecutionService.ExecutionPolicy policy;
    private AuditEvidenceSnapshot snapshot;
    private AuditRunContext context;

    @BeforeEach
    void setup() throws Exception {
        factory = new Configuration().addAnnotatedClass(AuditEvidenceSnapshot.class)
                .addAnnotatedClass(AuditPlanEntity.class).addAnnotatedClass(AuditPlanUnitEntity.class)
                .addAnnotatedClass(AuditUnitAssessmentEntity.class).addAnnotatedClass(AuthorizationPolicyPackEntity.class)
                .setProperty("hibernate.connection.driver_class", "org.h2.Driver")
                .setProperty("hibernate.connection.url", "jdbc:h2:mem:" + UUID.randomUUID()
                        + ";MODE=MySQL;LOCK_TIMEOUT=10000")
                .setProperty("hibernate.dialect", "org.hibernate.dialect.H2Dialect")
                .setProperty("hibernate.hbm2ddl.auto", "create-drop").buildSessionFactory();
        JpaTransactionManager transactionManager = new JpaTransactionManager(factory);
        transactions = new TransactionTemplate(transactionManager);
        JpaRepositoryFactory repositories = new JpaRepositoryFactory(
                SharedEntityManagerCreator.createSharedEntityManager(factory));
        plans = repositories.getRepository(AuditPlanRepository.class);
        units = repositories.getRepository(AuditPlanUnitRepository.class);
        assessments = repositories.getRepository(AuditUnitAssessmentRepository.class);
        AuditEvidenceSnapshotRepository snapshots = repositories.getRepository(AuditEvidenceSnapshotRepository.class);
        EvidenceSnapshotBuilder evidence = new EvidenceSnapshotBuilder(snapshots, mapper,
                directory.resolve("snapshots").toString());
        snapshot = publishFixture(evidence);
        AuditPlanService target = new AuditPlanService(plans, units, mapper, null, null, null);
        ReflectionTestUtils.setField(target, "snapshotRepository", snapshots);
        ReflectionTestUtils.setField(target, "assessmentRepository", assessments);
        planService = proxy(target, transactionManager);
        policyPacks = proxy(new AuthorizationPolicyPackService(
                repositories.getRepository(AuthorizationPolicyPackRepository.class), mapper), transactionManager);
        pack = policyPack();
        policyPacks.upload(7L, mapper.writeValueAsString(pack), "integration-test");
        invoker = mock(SkillEngineInvoker.class);
        model = frozenModel();
        execution = new AuditUnitExecutionService(evidence, planService, new AssessmentValidator(), invoker, mapper,
                proxy(new AuditBudgetService(plans, mapper), transactionManager));
        ReflectionTestUtils.setField(execution, "policyPacks", policyPacks);
        policy = new AuditUnitExecutionService.ExecutionPolicy();
        policy.setMaxSupplementRounds(0);
        policy.setMaxTurns(4);
        policy.setTokenLimit(2000000L);
        policy.setToolOutputChars(24000);
        context = prepareContext();
    }

    @AfterEach
    void closeDatabase() {
        if (factory != null) factory.close();
    }

    @Test
    void frozenSourceFactsPlanAuthorizationOperationAndResumeItsPersistedScope() throws Exception {
        AuditAuthorizationOperationPlanner.PlannedOperations planned = plannedOperations(context);
        AuditPlanUnit definition = planned.getUnits().get(0);
        Long planId = planService.beginOrResume(context, "entry_patrol", planned.getUnits());
        AuditPlanUnitEntity row = onlyUnit();
        assertEquals(AuditPlanOrigin.OBJECT_AUTHORIZATION, definition.getOrigins().get(0));
        assertTrue(row.getUnitKey().startsWith("authz:"));
        AuditScopeDefinition restored = planService.frozenScope(context, row.getId(), row.getUnitKey());
        assertEquals("AUTHORIZATION_OPERATION", restored.getKind());
        assertEquals(AuditScopeDefinition.AUTHZ_VERSION, restored.getVersion());
        assertEquals(definition.getScopeDefinition(), restored);
        assertEquals("READ", restored.getAuthorizationOperation().getAction());
        assertEquals(pack.digest(), restored.getAuthorizationOperation().getPolicyContextDigest());
        assertEquals(planned.getInventory().getInventoryDigest(), restored.getAuthorizationOperation().getInventoryDigest());
        assertFalse(restored.getObservations().isEmpty());
        AuditAuthorizationOperationScope observed = AuditAuthorizationOperationScope.fromObservation(restored.getObservations().get(0));
        assertEquals(observed.getOperation(), restored.getAuthorizationOperation().getOperation());
        assertDoesNotThrow(() -> restored.validate(snapshot.getId()));
        assertNull(restored.getBusinessInvariants());
        AuditRunContext resumed = prepareContext();
        AuditAuthorizationOperationPlanner.PlannedOperations replanned = plannedOperations(resumed);
        assertEquals(planId, planService.beginOrResume(resumed, "entry_patrol", replanned.getUnits()));
        assertEquals(restored, planService.frozenScope(resumed, row.getId(), row.getUnitKey()));
        assertEquals(1, units.findByPlanIdOrderByIdAsc(planId).size());
        verifyNoInteractions(invoker);
    }

    @Test
    void actionTamperingIsRejectedBySourceRecheckEvenAfterResigningUnitKeyAndManifest() throws Exception {
        beginPlan();
        AuditPlanUnitEntity original = onlyUnit();
        ObjectNode wire = (ObjectNode) mapper.readTree(original.getScopeJson());
        ((ObjectNode) wire.path("scopeDefinition").path("authorizationOperation")).put("action", "DELETE");
        AuditScopeDefinition changed = mapper.treeToValue(wire.path("scopeDefinition"), AuditScopeDefinition.class);
        String resignedKey = changed.unitKey();
        assertNotEquals(original.getUnitKey(), resignedKey);
        String resignedWireDigest = AuditRunContext.digest(mapper.convertValue(wire, Object.class));
        transactions.execute(status -> {
            try {
                AuditPlanUnitEntity row = units.findById(original.getId()).get();
                row.setUnitKey(resignedKey);
                row.setScopeJson(mapper.writeValueAsString(wire));
                units.saveAndFlush(row);
                AuditPlanEntity plan = plans.findById(context.getPlanId()).get();
                ObjectNode manifest = (ObjectNode) mapper.readTree(plan.getManifestJson());
                ObjectNode digests = (ObjectNode) manifest.path("unitScopeDigests");
                digests.remove(original.getUnitKey());
                digests.put(resignedKey, resignedWireDigest);
                manifest.put("unitDefinitionsDigest", AuditRunContext.digest(Collections.singletonMap(
                        resignedKey, mapper.convertValue(wire, Object.class))));
                plan.setManifestJson(mapper.writeValueAsString(manifest));
                plans.saveAndFlush(plan);
                return null;
            } catch (java.io.IOException invalid) {
                throw new IllegalStateException(invalid);
            }
        });
        AuditPlanUnitEntity resigned = onlyUnit();
        assertEquals(resignedKey, resigned.getUnitKey());
        assertEquals(resignedWireDigest, mapper.readTree(plans.findById(context.getPlanId()).get().getManifestJson())
                .path("unitScopeDigests").path(resignedKey).asText());
        assertEquals(resignedWireDigest, AuditRunContext.digest(mapper.readValue(resigned.getScopeJson(), Object.class)));
        IllegalArgumentException rejected = assertThrows(IllegalArgumentException.class,
                () -> planService.frozenScope(context, resigned.getId(), resignedKey));
        assertEquals("AUTHORIZATION_OPERATION_SOURCE_MISMATCH", rejected.getMessage());
        assertEquals(0, assessments.count());
        verifyNoInteractions(invoker);
    }

    @Test
    void nativePrimaryAndIndependentReviewReceiveCompletePolicyAndReceiptsWithoutSourceOnlyClosure() throws Exception {
        beginPlan();
        AuditPlanUnitEntity row = onlyUnit();
        AtomicInteger turns = new AtomicInteger();
        AtomicInteger passes = new AtomicInteger();
        List<Set<String>> passReceipts = new ArrayList<Set<String>>();
        when(invoker.completeFrozenTurn(eq(model), anyList(), any(), isNull())).thenAnswer(invocation -> {
            turns.incrementAndGet();
            List<AuditLlmMessage> messages = invocation.getArgument(1);
            JsonNode input = mapper.readTree(messages.get(1).getContent());
            assertEquals("AUTHORIZATION_OPERATION", input.path("scopeKind").asText());
            assertEquals(row.getUnitKey(), input.path("scope").asText());
            assertFalse(input.has("flow"));
            assertEquals(mapper.valueToTree(pack), input.path("authorizationPolicyContext"));
            assertEquals(pack.digest(), input.path("authorizationPolicyContextDigest").asText());
            assertEquals(pack.digest(), input.path("authorizationOperation").path("policyContextDigest").asText());
            assertEquals(6, input.path("requiredClaims").size());
            for (JsonNode required : input.path("requiredClaims")) {
                assertEquals("READ", required.path("actionRef").asText());
                assertEquals(row.getUnitKey(), required.path("applicableScope").asText());
            }
            assertFalse(input.path("authorizationOperationObservations").isEmpty());
            assertFalse(input.path("serverAuthorizationAnalysis").isMissingNode());
            AuditLlmResult reply = new AuditLlmResult();
            List<AuditLlmMessage> delivered = new ArrayList<AuditLlmMessage>();
            for (AuditLlmMessage message : messages) {
                if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) delivered.add(message);
            }
            if (delivered.isEmpty()) {
                passes.incrementAndGet();
                List<AuditLlmToolCall> reads = new ArrayList<AuditLlmToolCall>();
                for (String file : sources.keySet()) {
                    reads.add(new AuditLlmToolCall("source-read-" + passes.get() + "-" + reads.size(),
                            "read_source_file", mapper.writeValueAsString(Collections.singletonMap("path", file))));
                }
                reply.setToolCalls(reads);
            } else {
                assertEquals(sources.size(), delivered.size());
                Set<String> receiptIds = new LinkedHashSet<String>();
                Set<String> deliveredFiles = new LinkedHashSet<String>();
                for (AuditLlmMessage message : delivered) {
                    assertTrue(message.getToolCallId().startsWith("source-read-" + passes.get() + "-"));
                    JsonNode receipt = mapper.readTree(message.getContent());
                    String file = receipt.path("file").asText();
                    assertTrue(sources.containsKey(file));
                    assertTrue(deliveredFiles.add(file));
                    assertEquals(sources.get(file), receipt.path("content").asText());
                    assertEquals(sha(sources.get(file)), receipt.path("sourceSha256").asText());
                    assertEquals(sha(sources.get(file)), receipt.path("deliveredSha256").asText());
                    assertEquals(snapshot.getId().longValue(), receipt.path("snapshotId").asLong());
                    assertEquals(snapshot.getArtifactRef(), receipt.path("artifactRef").asText());
                    assertEquals("FOUND", receipt.path("resolution").asText());
                    assertEquals("FILE_COMPLETE", receipt.path("extent").asText());
                    assertFalse(receipt.path("truncated").asBoolean());
                    assertFalse(receipt.path("deliveryReceiptId").asText().isEmpty());
                    receiptIds.add(receipt.path("deliveryReceiptId").asText());
                }
                assertEquals(sources.keySet(), deliveredFiles);
                passReceipts.add(receiptIds);
                AuditUnitAssessment proposal = new AuditUnitAssessment();
                proposal.setRunFingerprint(input.path("runFingerprint").asText());
                proposal.setScope(input.path("scope").asText());
                for (JsonNode required : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(required, AuditUnitAssessment.Claim.class);
                    claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED);
                    claim.setReason("Scripted claim backed by complete source delivery only");
                    claim.getEvidenceRefs().addAll(receiptIds);
                    proposal.getClaims().add(claim);
                }
                reply.setFullAnswer(mapper.writeValueAsString(proposal));
            }
            reply.setPromptTokens(10L);
            reply.setCompletionTokens(5L);
            return reply;
        });
        AuditUnitLease lease = planService.claim(context, row.getId(), "authz-worker", 120, 120, 3).get();
        Long assessmentId = execution.execute(context, lease, model, policy, new AtomicBoolean());
        assertEquals(4, turns.get());
        assertEquals(2, passes.get());
        assertEquals(2, passReceipts.size());
        AuditRunContext resumed = prepareContext();
        planService.beginOrResume(resumed, "entry_patrol", plannedOperations(resumed).getUnits());
        AuditUnitAssessment saved = planService.currentAssessment(resumed, row.getId()).get();
        assertEquals(assessmentId, saved.getAssessmentId());
        assertSourceDeliveredButUnresolved(saved, passReceipts.get(0));
        assertNotNull(saved.getReview());
        assertTrue(saved.getReview().isSelected());
        assertEquals("EVIDENCE_GAP", saved.getReview().getState());
        assertNotNull(saved.getReview().getIndependentAssessment());
        assertSourceDeliveredButUnresolved(saved.getReview().getIndependentAssessment(), passReceipts.get(1));
        assertEquals(1, assessments.count());
        AuditBudgetService.Ledger ledger = mapper.readValue(plans.findById(context.getPlanId()).get().getBudgetJson(),
                AuditBudgetService.Ledger.class);
        assertEquals(4, ledger.getDispatchedCalls());
        assertEquals(4, ledger.getSettledCalls());
        assertTrue(ledger.getMainCharged() > 0);
        assertTrue(ledger.getReviewCharged() > 0);
        verify(invoker, times(4)).completeFrozenTurn(eq(model), anyList(), any(), isNull());
    }

    @Test
    void persistedPolicyRotationRejectsFrozenAuthorizationContextBeforeAnyProviderCall() throws Exception {
        beginPlan();
        assertEquals(pack, execution.requireAuthorizationContext(context));
        AuthorizationPolicyPack replacement = mapper.readValue(mapper.writeValueAsBytes(pack), AuthorizationPolicyPack.class);
        replacement.setPolicyVersion("2");
        replacement.getStatements().get(0).setSubjectCondition("approved team membership");
        policyPacks.upload(7L, mapper.writeValueAsString(replacement), "second-approver");
        IllegalArgumentException rejected = assertThrows(IllegalArgumentException.class,
                () -> execution.requireAuthorizationContext(context));
        assertEquals("AUTHORIZATION_POLICY_CHANGED_NEW_RUN_REQUIRED", rejected.getMessage());
        AuditRunContext nextRun = prepareContext();
        assertEquals(replacement.digest(), nextRun.getAuthorizationContextDigest());
        assertNotEquals(context.fingerprint(), nextRun.fingerprint());
        assertThrows(IllegalArgumentException.class,
                () -> planService.beginOrResume(nextRun, "entry_patrol", plannedOperations(nextRun).getUnits()));
        assertEquals(0, assessments.count());
        verifyNoInteractions(invoker);
    }

    @Test
    void frozenPolicyDigestRequiresTheAuthorizationPolicyVerifier() {
        ReflectionTestUtils.setField(execution, "policyPacks", null);
        IllegalArgumentException rejected = assertThrows(IllegalArgumentException.class,
                () -> execution.requireAuthorizationContext(context));
        assertEquals("AUTHORIZATION_POLICY_VERIFIER_UNAVAILABLE", rejected.getMessage());
        verifyNoInteractions(invoker);
    }

    private void assertSourceDeliveredButUnresolved(AuditUnitAssessment assessment, Set<String> receipts) {
        assertEquals("assessment-validator/2.4", assessment.getValidatorVersion());
        assertEquals(AuditUnitAssessment.ExecutionState.COMPLETED, assessment.getExecutionState());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage());
        assertEquals(receipts, new LinkedHashSet<String>(assessment.getReceipts()));
        assertEquals(receipts, assessment.getEvidenceMetadata().keySet());
        assertFalse(assessment.getSourceRequirements().isEmpty());
        for (SourceEvidenceRequirement target : assessment.getSourceRequirements().values()) {
            assertEquals("RESOLVED", target.getResolution(), target.toString());
            assertTrue(assessment.getEvidenceMetadata().values().stream().anyMatch(target::coveredBy), target.toString());
        }
        assertEquals(6, assessment.getClaims().size());
        assertNotNull(assessment.getAuthorizationAnalysis());
        assertEquals(AuditAuthorizationSemanticVerifier.VERSION, assessment.getAuthorizationAnalysis().getAnalyzerVersion());
        assertNotNull(assessment.getAuthorizationAnalysis().getSemanticFactsDigest());
        for (AuditUnitAssessment.Claim claim : assessment.getClaims()) {
            assertEquals(AuditUnitAssessment.ClaimResult.UNKNOWN, claim.getResult());
            assertEquals("AUTHORIZATION_SEMANTIC_EVIDENCE_GAP", claim.getReasonCode());
            assertEquals("UNKNOWN", assessment.getAuthorizationAnalysis().verifiedResult(claim.getDimension()));
            assertEquals("POLICY_MACHINE_TRUST_RULE_UNAVAILABLE", assessment.getAuthorizationAnalysis()
                    .getDimensionGuards().get(claim.getDimension().name()).getReasonCode());
            assertFalse(assessment.getClaimSourceRequirements().get(claim.getClaimId()).isEmpty());
            assertTrue(receipts.containsAll(claim.getEvidenceRefs()));
        }
        assertTrue(assessment.getDebts().stream()
                .anyMatch(debt -> "AUTHORIZATION_SEMANTIC_EVIDENCE_GAP".equals(debt.getKind())));
        assertFalse(assessment.getDebts().stream().anyMatch(debt -> Arrays.asList("CLAIM_EVIDENCE_GAP",
                "CLAIM_SOURCE_SCOPE_GAP", "CLAIM_SOURCE_TARGET_UNRESOLVED", "CLAIM_SOURCE_REQUIREMENTS_MISSING")
                .contains(debt.getKind())));
        assertTrue(assessment.getFindings().isEmpty());
        assertNotNull(AssessmentSourceCoverage.closureGap(assessment));
    }

    private AuditRunContext prepareContext() throws java.io.IOException {
        return execution.prepareContext(7L, "ENTRY_PATROL", 11L, snapshot.getId(), model, policy);
    }

    private AuditAuthorizationOperationPlanner.PlannedOperations plannedOperations(AuditRunContext run) throws Exception {
        List<AuditPlanUnit> flows = execution.flowUnits(run);
        assertTrue(flows.stream().anyMatch(unit -> unit.getScopeDefinition().getObservations().stream()
                .anyMatch(observation -> "DECLARED_REPOSITORY_ENTITY_OPERATION".equals(observation.get("kind")))));
        AuditAuthorizationOperationPlanner.PlannedOperations planned = execution.authorizationUnits(run, flows, null);
        assertEquals(1, planned.getInventory().getIdentifiedCount());
        assertEquals(1, planned.getInventory().getProcessedCount());
        assertEquals(0, planned.getInventory().getUnprocessedCount());
        assertEquals(1, planned.getUnits().size());
        return planned;
    }

    private void beginPlan() throws Exception {
        planService.beginOrResume(context, "entry_patrol", plannedOperations(context).getUnits());
    }

    private AuditPlanUnitEntity onlyUnit() {
        List<AuditPlanUnitEntity> population = units.findByPlanIdOrderByIdAsc(context.getPlanId());
        assertEquals(1, population.size());
        return population.get(0);
    }

    private AuditEvidenceSnapshot publishFixture(EvidenceSnapshotBuilder evidence) throws Exception {
        sources.put("Handler.java", "class Handler {\n    private OrderRepository repository;\n"
                + "    public Order read(long orderId) {\n        return repository.findById(orderId);\n    }\n}\n");
        sources.put("Order.java", "class Order {\n    long id;\n}\n");
        sources.put("OrderRepository.java", "interface OrderRepository {\n    Order findById(long id);\n}\n");
        Path archive = directory.resolve("source.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            for (Map.Entry<String, String> source : sources.entrySet()) {
                output.putNextEntry(new ZipEntry(source.getKey()));
                output.write(source.getValue().getBytes(StandardCharsets.UTF_8));
                output.closeEntry();
            }
        }
        EvidenceSnapshotBuilder.FrozenArtifact artifact = evidence.freeze(7L, archive,
                SourceEvidenceBundle.sha256(Files.readAllBytes(archive)));
        BusinessRelationFacts facts = new BusinessRelationFacts();
        facts.setSchemaVersion(BusinessRelationFacts.VERSION);
        facts.setAdapterVersion("java-business-relations/1");
        facts.setCompleteness("PARTIAL");
        BusinessRelationFacts.Resource resource = new BusinessRelationFacts.Resource();
        resource.setResourceId("orders");
        resource.setEntitySymbol("Order");
        resource.setTable("orders");
        resource.setConnectionResolution("UNRESOLVED");
        resource.setSource(source("Order.java", "class Order {\n    long id;\n}", "ClassOrInterfaceDeclaration"));
        facts.getResources().add(resource);
        BusinessRelationFacts.Operation operation = new BusinessRelationFacts.Operation();
        operation.setOperationId("read-order");
        operation.setResourceId("orders");
        operation.setRepositorySymbol("OrderRepository");
        operation.setKind("READ");
        operation.setMethodName("read");
        operation.setMethodLine(3);
        operation.setSource(source("Handler.java", "repository.findById(orderId)", "MethodCallExpr"));
        operation.setRepositorySource(source("OrderRepository.java", "Order findById(long id);", "MethodDeclaration"));
        operation.setArguments(Collections.singletonList("orderId"));
        operation.setRelationship("DECLARED_REPOSITORY_ENTITY_CANDIDATE");
        facts.getOperations().add(operation);
        EntryRecord entry = new EntryRecord();
        entry.setFilePath("Handler.java");
        entry.setClassName("Handler");
        entry.setLogicalId("Handler.java#read");
        entry.setMethodName("read");
        entry.setLine(3);
        entry.setLanguage("java");
        entry.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
        entry.setRoute("/orders/{id}");
        entry.setHttpMethod("GET");
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", entry.getLogicalId());
        node.put("file", entry.getFilePath());
        node.put("name", entry.getMethodName());
        node.put("className", entry.getClassName());
        node.put("startLine", 3);
        node.put("endLine", 5);
        graph.put("nodes", Collections.singletonList(node));
        graph.put("edges", Collections.emptyList());
        Map<String, Object> frozenFacts = AuditWorkerFacts.combine(graph, mapper.convertValue(facts, Map.class));
        return transactions.execute(status -> {
            try {
                return evidence.publish(artifact, 1L, frozenFacts, Collections.singletonList(entry), Collections.emptyList());
            } catch (java.io.IOException invalid) {
                throw new IllegalStateException(invalid);
            }
        });
    }

    private BusinessRelationFacts.Source source(String file, String fragment, String kind) {
        String content = sources.get(file);
        int start = content.indexOf(fragment);
        assertTrue(start >= 0);
        int end = start + fragment.length();
        BusinessRelationFacts.Source source = new BusinessRelationFacts.Source();
        source.setFile(file);
        source.setSourceSha256(sha(content));
        source.setByteStart(content.substring(0, start).getBytes(StandardCharsets.UTF_8).length);
        source.setByteEndExclusive(content.substring(0, end).getBytes(StandardCharsets.UTF_8).length);
        source.setLine(lineAt(content, start));
        source.setColumn(start - content.lastIndexOf('\n', start - 1));
        source.setEndLine(lineAt(content, end));
        source.setEndColumnExclusive(end - content.lastIndexOf('\n', end - 1));
        source.setNodeKind(kind);
        return source;
    }

    private int lineAt(String content, int offset) {
        return 1 + (int) content.substring(0, offset).chars().filter(character -> character == '\n').count();
    }

    private String sha(String content) {
        return SourceEvidenceBundle.sha256(content.getBytes(StandardCharsets.UTF_8));
    }

    private AuthorizationPolicyPack policyPack() {
        AuthorizationPolicyPack result = new AuthorizationPolicyPack();
        result.setPolicyId("orders-policy");
        result.setPolicyVersion("1");
        result.setEnvironment("PROD");
        result.setApprover("security-owner");
        result.setApprovedAt("2026-11-20T09:00:00+08:00");
        result.setSourceDigest(sha("approved orders access policy"));
        AuthorizationPolicyPack.PolicyStatement statement = new AuthorizationPolicyPack.PolicyStatement();
        statement.setId("owner-read");
        statement.setEffect("allow");
        statement.setSubjectCondition("authenticated owner");
        statement.setTenantCondition("same tenant");
        statement.setObjectKeyCondition("orders");
        statement.setActions(Collections.singletonList("READ"));
        statement.setFields(Collections.singletonList("id"));
        statement.setStatePreconditions(Collections.singletonList("active"));
        statement.setExceptions(Collections.singletonList("approved-team-sharing"));
        result.getStatements().add(statement);
        result.validate();
        return result;
    }

    private SkillEngineInvoker.FrozenAuditModel frozenModel() {
        SkillEngineConfigService configurations = mock(SkillEngineConfigService.class);
        SkillEngineConfig parameters = new SkillEngineConfig();
        parameters.setSkillMaxTokens(1000);
        when(configurations.get()).thenReturn(parameters);
        SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SharedModelConfig resolved = new SharedModelConfig();
        resolved.setOk(true);
        resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        resolved.setModel("scripted-authz-model");
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        return new SkillEngineInvoker(configurations, null, resolver).freezeAuditModel(null, null, null);
    }

    @SuppressWarnings("unchecked")
    private <ServiceType> ServiceType proxy(ServiceType target, JpaTransactionManager transactionManager) {
        ProxyFactory proxy = new ProxyFactory(target);
        proxy.addAdvice(new TransactionInterceptor(transactionManager, new AnnotationTransactionAttributeSource()));
        return (ServiceType) proxy.getProxy();
    }
}
