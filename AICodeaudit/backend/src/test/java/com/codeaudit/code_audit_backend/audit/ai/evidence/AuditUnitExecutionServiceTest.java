package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanService;
import com.codeaudit.code_audit_backend.audit.ai.engine.*;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;

class AuditUnitExecutionServiceTest {
    @TempDir
    Path directory;
    ObjectMapper mapper = new ObjectMapper();
    EvidenceSnapshotBuilder snapshots = mock(EvidenceSnapshotBuilder.class);
    AuditPlanService plans = mock(AuditPlanService.class);
    AuditUnitExecutionService service;
    AuditRunContext context;
    AuditUnitLease lease;
    AuditUnitExecutionService.ExecutionPolicy policy;
    SkillEngineInvoker.FrozenAuditModel frozen;

    @BeforeEach
    void setup() throws Exception {
        Path artifact = directory.resolve("snapshot.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { Object load(Object id) { return repository.load(id); } }"
                    .getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId("Orders.java#load#1");
        entry.setFilePath("Orders.java");
        entry.setMethodName("load");
        entry.setLine(1);
        entry.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
        entry.setHttpMethod("GET");
        entry.setRoute("/orders/{id}");
        entry.getParamProfile().setAdminFlavored(true);
        EntryVariant variant = EntryVariant.from(3L, entry);
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot();
        snapshot.setId(3L);
        snapshot.setProjectId(7L);
        snapshot.setState("READY");
        snapshot.setArtifactRef(artifact.toString());
        snapshot.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(artifact)));
        snapshot.setFactsJson("{}");
        snapshot.setFactsDigest(AuditRunContext.digest(Collections.emptyMap()));
        snapshot.setEntriesJson(mapper.writeValueAsString(Collections.singletonList(variant)));
        when(snapshots.requireReady(7L, 3L)).thenReturn(snapshot);
        SkillEngineConfigService configs = mock(SkillEngineConfigService.class);
        SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SkillEngineConfig parameters = new SkillEngineConfig();
        parameters.setSkillMaxTokens(1000);
        SharedModelConfig resolved = new SharedModelConfig();
        resolved.setOk(true);
        resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        resolved.setModel("mock-model");
        when(configs.get()).thenReturn(parameters);
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        SkillEngineInvoker invoker = new SkillEngineInvoker(configs, null, resolver);
        frozen = invoker.freezeAuditModel(null, null, null);
        service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), invoker, mapper, mock(AuditBudgetService.class));
        policy = new AuditUnitExecutionService.ExecutionPolicy();
        policy.setMaxTurns(3);
        context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy);
        context.setPlanId(17L);
        lease = new AuditUnitLease();
        lease.setProjectId(7L);
        lease.setPlanId(17L);
        lease.setPlanUnitId(21L);
        lease.setAttemptNo(1);
        lease.setUnitKey(variant.getEntryKey());
        lease.setLeaseOwner("worker");
        lease.setLeaseEpoch(1);
        lease.setRunFingerprint(context.fingerprint());
        when(plans.finish(eq(context), eq(lease), any(AuditUnitAssessment.class))).thenReturn(55L);
    }

    @Test
    void serverMetadataPreReadDoesNotBecomeAReceiptOrAFreeSourceToolCall() throws Exception {
        service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, definitions) -> {
            try {
                com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
                assertEquals(1, input.path("sourceRequirements").size());
                String targetId = input.path("sourceRequirements").fieldNames().next();
                assertEquals("RESOLVED", input.path("sourceRequirements").path(targetId).path("resolution").asText());
                AuditUnitAssessment proposal = new AuditUnitAssessment();
                proposal.setRunFingerprint(context.fingerprint()); proposal.setScope(lease.getUnitKey());
                for (com.fasterxml.jackson.databind.JsonNode row : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(row, AuditUnitAssessment.Claim.class);
                    claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED); claim.setReason("scripted metadata-only judgment");
                    claim.getEvidenceRefs().add(targetId); proposal.getClaims().add(claim);
                }
                AuditLlmResult result = new AuditLlmResult(); result.setFullAnswer(mapper.writeValueAsString(proposal)); return result;
            } catch (java.io.IOException exception) { throw new IllegalStateException(exception); }
        });
        AuditUnitAssessment assessment = saved();
        assertEquals(1, assessment.getSourceRequirements().size());
        assertEquals(0, assessment.getToolCalls()); assertTrue(assessment.getReceipts().isEmpty());
        assertTrue(assessment.getEvidenceMetadata().isEmpty());
        assertTrue(assessment.getClaims().stream().allMatch(claim -> claim.getResult() == AuditUnitAssessment.ClaimResult.UNKNOWN));
    }

    @Test
    void changedInvariantPolicyRejectsEvenARehashedLeaseBeforeModelDispatch() {
        context.setPolicyDigest("policy-before-business-invariant-relations/1");
        lease.setRunFingerprint(context.fingerprint());
        AtomicBoolean invoked = new AtomicBoolean();
        IllegalArgumentException rejected = assertThrows(IllegalArgumentException.class, () ->
                service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, definitions) -> {
                    invoked.set(true); return new AuditLlmResult();
                }));
        assertEquals("EXECUTION_CONTEXT_CHANGED", rejected.getMessage());
        assertFalse(invoked.get());
    }

    @Test
    void authorizationOperationReceivesVerifiedPolicyTextAndKeepsSemanticGaps() throws Exception {
        AuthorizationPolicyPack pack = AuthorizationPolicyPackTest.validPack();
        pack.getStatements().get(0).getExceptions().add("approved-team-sharing");
        AuthorizationPolicyPackService packs = mock(AuthorizationPolicyPackService.class);
        when(packs.activePackDigest(7L, false)).thenReturn(pack.digest());
        when(packs.executionFingerprint()).thenReturn("policy-pack-test");
        when(packs.requireCurrent(any())).thenReturn(pack);
        org.springframework.test.util.ReflectionTestUtils.setField(service, "policyPacks", packs);
        context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy);
        context.setPlanId(17L);
        AuditEvidenceSnapshot snapshot = snapshots.requireReady(7L, 3L);
        EntryVariant entry = mapper.readValue(snapshot.getEntriesJson(), EntryVariant[].class)[0];
        Map<String, Object> source = new TreeMap<String, Object>();
        source.put("file", "Orders.java"); source.put("line", 1);
        Map<String, Object> operation = new TreeMap<String, Object>();
        operation.put("operationId", "read-orders"); operation.put("resourceId", "orders");
        operation.put("kind", "READ"); operation.put("methodName", "load"); operation.put("methodLine", 1);
        operation.put("source", source); operation.put("arguments", Collections.singletonList("id"));
        Map<String, Object> observation = new TreeMap<String, Object>();
        observation.put("entryKey", entry.getEntryKey()); observation.put("file", "Orders.java");
        observation.put("line", 1); observation.put("methodName", "load");
        observation.put("kind", "DECLARED_REPOSITORY_ENTITY_OPERATION"); observation.put("operation", operation);
        AuditScopeDefinition scope = new AuditScopeDefinition();
        scope.setVersion(AuditScopeDefinition.AUTHZ_VERSION); scope.setKind("AUTHORIZATION_OPERATION");
        scope.setSnapshotId(3L); scope.setEntryKeys(Collections.singletonList(entry.getEntryKey()));
        scope.getObservations().add(observation);
        AuditAuthorizationOperationScope payload = AuditAuthorizationOperationScope.fromObservation(observation);
        payload.setPolicyContextDigest(pack.digest()); scope.setAuthorizationOperation(payload);
        scope.validate(3L);
        lease.setUnitKey(scope.unitKey()); lease.setRunFingerprint(context.fingerprint());
        when(plans.frozenScope(context, lease.getPlanUnitId(), lease.getUnitKey())).thenReturn(scope);
        AtomicBoolean delivered = new AtomicBoolean();
        service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, definitions) -> {
            try {
                com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
                assertEquals(pack.digest(), input.path("authorizationPolicyContextDigest").asText());
                assertEquals("本人对象", input.path("authorizationPolicyContext").path("statements").get(0).path("subjectCondition").asText());
                assertEquals("approved-team-sharing", input.path("authorizationPolicyContext").path("statements").get(0).path("exceptions").get(0).asText());
                delivered.set(true);
                AuditUnitAssessment proposal = new AuditUnitAssessment();
                proposal.setRunFingerprint(context.fingerprint()); proposal.setScope(lease.getUnitKey());
                for (com.fasterxml.jackson.databind.JsonNode row : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(row, AuditUnitAssessment.Claim.class);
                    claim.setResult(AuditUnitAssessment.ClaimResult.UNKNOWN);
                    claim.setReason("No supported source-grounded semantic rule for this operation");
                    proposal.getClaims().add(claim);
                }
                AuditLlmResult response = new AuditLlmResult();
                response.setFullAnswer(mapper.writeValueAsString(proposal)); return response;
            } catch (java.io.IOException invalid) { throw new IllegalStateException(invalid); }
        });
        assertTrue(delivered.get());
        assertNotNull(saved().getAuthorizationAnalysis());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, saved().getSemanticCoverage());
    }

    @Test
    void flowContinuationFetchesMissingMemberScopeAndRevalidatesItInIndependentSession() throws Exception {
        AuditEvidenceSnapshot snapshot = snapshots.requireReady(7L, 3L);
        Path artifact = Paths.get(snapshot.getArtifactRef());
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { Object load(Object id) { return repository.load(id); } void save(Object id) { repository.save(id); } }"
                    .getBytes(StandardCharsets.UTF_8)); output.closeEntry();
        }
        EntryVariant first = mapper.readValue(snapshot.getEntriesJson(), EntryVariant[].class)[0];
        EntryRecord alternate = mapper.convertValue(first.getLegacyEntry(), EntryRecord.class);
        alternate.setMethodName("save"); alternate.setLogicalId("Orders.java#save#1"); alternate.setHttpMethod("POST");
        EntryVariant second = EntryVariant.from(3L, alternate);
        snapshot.setEntriesJson(mapper.writeValueAsString(Arrays.asList(first, second)));
        snapshot.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(artifact)));
        SkillEngineInvoker provider = mock(SkillEngineInvoker.class); AuditBudgetService budget = mock(AuditBudgetService.class);
        service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), provider, mapper, budget);
        context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy); context.setPlanId(17L);
        AuditScopeDefinition flow = new AuditScopeDefinition(); flow.setSnapshotId(3L); flow.setKind("FLOW");
        flow.setResourceCandidate("candidate:repository"); flow.setEntryKeys(Arrays.asList(first.getEntryKey(), second.getEntryKey()));
        lease.setUnitKey(flow.unitKey()); lease.setRunFingerprint(context.fingerprint());
        when(plans.frozenScope(eq(context), eq(lease.getPlanUnitId()), eq(flow.unitKey()))).thenReturn(flow);
        AuditBudgetService.Reservation reservation = new AuditBudgetService.Reservation(); reservation.setId("scope-reservation");
        when(budget.reserve(eq(context), anyLong(), anyBoolean(), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls())))
                .thenReturn(reservation);
        AtomicInteger passes = new AtomicInteger();
        when(provider.completeFrozenTurn(eq(frozen), anyList(), any(), isNull())).thenAnswer(invocation -> {
            List<AuditLlmMessage> messages = invocation.getArgument(1);
            com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
            AuditLlmResult result = new AuditLlmResult();
            if (messages.size() == 2) {
                int pass = passes.incrementAndGet();
                assertEquals(pass <= 2 ? 18 : 12, input.path("requiredClaims").size());
                assertEquals(2, input.path("sourceRequirements").size());
                assertFalse(input.toString().contains("PRIVATE_PRIMARY_REASON"));
                result.setToolCalls(Collections.singletonList(new AuditLlmToolCall("source-" + pass, "read_source_file",
                        pass <= 2 ? "{\"path\":\"Orders.java\",\"methodName\":\"load\"}"
                                : "{\"path\":\"Orders.java\",\"startLine\":1}")));
            } else {
                String receipt = messages.stream().filter(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()))
                        .map(message -> com.alibaba.fastjson2.JSON.parseObject(message.getContent()).getString("deliveryReceiptId"))
                        .findFirst().get();
                AuditUnitAssessment proposal = new AuditUnitAssessment(); proposal.setRunFingerprint(context.fingerprint());
                proposal.setScope(lease.getUnitKey());
                for (com.fasterxml.jackson.databind.JsonNode row : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(row, AuditUnitAssessment.Claim.class);
                    claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED);
                    claim.setReason(passes.get() % 2 == 1 ? "PRIVATE_PRIMARY_REASON" : "independent source coverage judgment");
                    claim.getEvidenceRefs().add(receipt); proposal.getClaims().add(claim);
                }
                result.setFullAnswer(mapper.writeValueAsString(proposal));
            }
            result.setPromptTokens(100L); result.setCompletionTokens(20L); return result;
        });
        service.execute(context, lease, frozen, policy, new AtomicBoolean());
        AuditUnitAssessment assessment = saved(); assertEquals(4, passes.get());
        assertEquals(AuditUnitAssessment.SemanticCoverage.CLOSED, assessment.getSemanticCoverage());
        assertTrue(assessment.getDebts().isEmpty()); assertEquals("AGREED", assessment.getReview().getState());
        assertEquals(18, assessment.getClaims().size()); assertEquals(18, assessment.getClaimSourceRequirements().size());
        assertEquals(2, assessment.getSourceRequirements().size()); assertEquals(4, assessment.getToolCalls());
        assertEquals(1, assessment.getContinuation().getRoundsUsed()); assertEquals(8, assessment.getLlmCalls());
        assertEquals(2, assessment.getReview().getIndependentAssessment().getSourceRequirements().size());
        assertEquals(12, assessment.getContinuation().getSteps().get(0).getTargetClaimIds().size());
    }

    @Test
    void unrelatedCompleteMethodOnSamePhysicalLineCannotCloseEntryClaims() throws Exception {
        AuditEvidenceSnapshot snapshot = snapshots.requireReady(7L, 3L);
        Path artifact = Paths.get(snapshot.getArtifactRef());
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("Orders.java"));
            output.write("class Orders { Object load(Object id) { return repository.load(id); } void unrelated() {} }"
                    .getBytes(StandardCharsets.UTF_8)); output.closeEntry();
        }
        snapshot.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(artifact)));
        context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy);
        context.setPlanId(17L); lease.setRunFingerprint(context.fingerprint());
        AtomicInteger turns = new AtomicInteger();
        service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, definitions) -> {
            AuditLlmResult result = new AuditLlmResult();
            if (turns.incrementAndGet() == 1) {
                result.setToolCalls(Collections.singletonList(new AuditLlmToolCall("wrong-body", "read_source_file",
                        "{\"path\":\"Orders.java\",\"methodName\":\"unrelated\"}")));
            } else {
                try {
                    com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
                    String receipt = messages.stream().filter(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()))
                            .map(message -> com.alibaba.fastjson2.JSON.parseObject(message.getContent()).getString("deliveryReceiptId"))
                            .findFirst().get();
                    AuditUnitAssessment proposal = new AuditUnitAssessment();
                    proposal.setRunFingerprint(context.fingerprint()); proposal.setScope(lease.getUnitKey());
                    for (com.fasterxml.jackson.databind.JsonNode required : input.path("requiredClaims")) {
                        AuditUnitAssessment.Claim claim = mapper.treeToValue(required, AuditUnitAssessment.Claim.class);
                        claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED);
                        claim.setReason("scripted negative judgment with an unrelated complete body");
                        claim.getEvidenceRefs().add(receipt); proposal.getClaims().add(claim);
                    }
                    result.setFullAnswer(mapper.writeValueAsString(proposal));
                } catch (java.io.IOException exception) { throw new IllegalStateException(exception); }
            }
            return result;
        });
        AuditUnitAssessment assessment = saved();
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage());
        assertTrue(assessment.getClaims().stream().allMatch(claim -> claim.getResult() == AuditUnitAssessment.ClaimResult.UNKNOWN));
    }

    @Test
    void realSourceToolReceiptsReachValidatorAndMultipleFindingsSurviveUnknownOtherDimensions() throws Exception {
        AtomicInteger calls = new AtomicInteger();
        Long id = service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, tools) -> {
            AuditLlmResult result = new AuditLlmResult();
            if (calls.incrementAndGet() == 1) {
                assertFalse(messages.get(1).getContent().contains("adminFlavored"));
                assertFalse(messages.get(1).getContent().contains("paramProfile"));
                result.setToolCalls(Collections.singletonList(new AuditLlmToolCall("source-1", "read_source_file",
                        "{\"path\":\"Orders.java\",\"methodName\":\"load\"}")));
            } else {
                try {
                    com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
                    AuditUnitAssessment proposed = new AuditUnitAssessment();
                    proposed.setRunFingerprint(context.fingerprint());
                    proposed.setScope(lease.getUnitKey());
                    String receipt = null;
                    for (AuditLlmMessage message : messages) {
                        if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                            receipt = mapper.readTree(message.getContent()).path("deliveryReceiptId").asText();
                        }
                    }
                    assertNotNull(receipt);
                    for (com.fasterxml.jackson.databind.JsonNode claimJson : input.path("requiredClaims")) {
                        AuditUnitAssessment.Claim claim = mapper.treeToValue(claimJson, AuditUnitAssessment.Claim.class);
                        if (claim.getDimension() == AuditUnitAssessment.Dimension.OBJECT
                                || claim.getDimension() == AuditUnitAssessment.Dimension.FIELD) {
                            claim.setResult(AuditUnitAssessment.ClaimResult.VIOLATED);
                            claim.setReason("Scripted semantic test with actual delivered source");
                            claim.getEvidenceRefs().add(receipt);
                            AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
                            finding.setCategory(claim.getDimension().name());
                            finding.setOperationAnchor("repository.load:" + claim.getDimension().name());
                            finding.setBoundaryAnchor("entry-to-repository");
                            finding.setConclusion("Scripted witness for protocol integration");
                            finding.getViolatedClaims().add(claim.getClaimId());
                            finding.getAffectedScopes().add(lease.getUnitKey());
                            finding.getEvidenceRefs().add(receipt);
                            finding.getWitnessPath().add("Orders.load -> repository.load");
                            proposed.getFindings().add(finding);
                        }
                        proposed.getClaims().add(claim);
                    }
                    result.setFullAnswer(mapper.writeValueAsString(proposed));
                } catch (Exception exception) {
                    throw new IllegalStateException(exception);
                }
            }
            result.setPromptTokens(100L);
            result.setCompletionTokens(20L);
            return result;
        });
        assertEquals(55L, id);
        AuditUnitAssessment assessment = saved();
        assertEquals(2, assessment.getFindings().size());
        assertEquals(6, assessment.getClaims().size());
        assertEquals(1, assessment.getReceipts().size());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage());
        assertEquals(200L, assessment.getTokensIn());
        assertEquals(40L, assessment.getTokensOut());
        assertEquals(1, assessment.getToolCalls());
        assertEquals(2, assessment.getLlmCalls());
    }

    @Test
    void frozenFlowReadsActualSourceAndIndependentlyReviewsMultipleCrossEntryClaims() throws Exception {
        AuditEvidenceSnapshot snapshot = snapshots.requireReady(7L, 3L);
        EntryVariant first = mapper.readValue(snapshot.getEntriesJson(), EntryVariant[].class)[0];
        EntryRecord alternate = mapper.convertValue(first.getLegacyEntry(), EntryRecord.class);
        alternate.setRoute("/alternate/{id}"); alternate.setHttpMethod("POST");
        EntryVariant second = EntryVariant.from(3L, alternate);
        snapshot.setEntriesJson(mapper.writeValueAsString(Arrays.asList(first, second)));
        AuditScopeDefinition scope = service.flowUnits(context).stream().map(com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit::getScopeDefinition)
                .filter(definition -> "FLOW".equals(definition.getKind())).findFirst().orElseThrow(AssertionError::new);
        lease.setUnitKey(scope.unitKey());
        policy.setMaxSupplementRounds(0); context.setConfigDigest(AuditRunContext.digest(policy));
        lease.setRunFingerprint(context.fingerprint());
        when(plans.frozenScope(eq(context), eq(lease.getPlanUnitId()), eq(scope.unitKey()))).thenReturn(scope);
        SkillEngineInvoker provider = mock(SkillEngineInvoker.class);
        AuditBudgetService budget = mock(AuditBudgetService.class);
        AuditBudgetService.Reservation reservation = new AuditBudgetService.Reservation(); reservation.setId("flow-budget");
        when(budget.reserve(eq(context), anyLong(), anyBoolean(), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls())))
                .thenReturn(reservation);
        AtomicInteger passes = new AtomicInteger();
        when(provider.completeFrozenTurn(eq(frozen), anyList(), any(), isNull())).thenAnswer(invocation -> {
            List<AuditLlmMessage> messages = invocation.getArgument(1);
            com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
            assertEquals("FLOW", input.path("scopeKind").asText());
            assertEquals(2, input.path("entries").size()); assertEquals(18, input.path("requiredClaims").size());
            assertFalse(input.toString().contains("PRIMARY_ONLY_REASON"));
            AuditLlmResult result = new AuditLlmResult();
            if (messages.size() == 2) {
                passes.incrementAndGet();
                result.setToolCalls(Collections.singletonList(new AuditLlmToolCall("flow-source", "read_source_file",
                        "{\"path\":\"Orders.java\",\"methodName\":\"load\"}")));
            } else {
                String receipt = messages.stream().filter(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()))
                        .map(message -> com.alibaba.fastjson2.JSON.parseObject(message.getContent()).getString("deliveryReceiptId"))
                        .findFirst().get();
                AuditUnitAssessment proposal = new AuditUnitAssessment();
                proposal.setRunFingerprint(context.fingerprint()); proposal.setScope(scope.unitKey());
                for (com.fasterxml.jackson.databind.JsonNode row : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(row, AuditUnitAssessment.Claim.class);
                    if (Arrays.asList("RESOURCE_KEY_BINDING", "VALUE_CONSTRAINT").contains(claim.getActionRef())) {
                        claim.setResult(AuditUnitAssessment.ClaimResult.VIOLATED);
                        claim.setReason(passes.get() == 1 ? "PRIMARY_ONLY_REASON" : "independent scripted witness");
                        claim.getEvidenceRefs().add(receipt);
                        AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
                        finding.setCategory(claim.getActionRef()); finding.setOperationAnchor("load:" + claim.getActionRef());
                        finding.setBoundaryAnchor("cross-entry-resource"); finding.setConclusion("scripted contract witness");
                        finding.getViolatedClaims().add(claim.getClaimId()); finding.getAffectedScopes().add(scope.unitKey());
                        finding.getEvidenceRefs().add(receipt); finding.getWitnessPath().add("entry variants -> repository.load");
                        proposal.getFindings().add(finding);
                    }
                    proposal.getClaims().add(claim);
                }
                result.setFullAnswer(mapper.writeValueAsString(proposal));
            }
            result.setPromptTokens(100L); result.setCompletionTokens(10L); return result;
        });
        service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), provider, mapper, budget);
        service.execute(context, lease, frozen, policy, new AtomicBoolean());
        AuditUnitAssessment persisted = saved();
        assertEquals(2, passes.get()); assertEquals(18, persisted.getClaims().size());
        assertEquals(2, persisted.getFindings().size());
        assertEquals(2, persisted.getReview().getPublishableFindingKeys().size());
        assertTrue(persisted.getReview().isSelected());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, persisted.getSemanticCoverage());
        assertEquals(1, persisted.getEvidenceMetadata().size());
        assertEquals(400L, persisted.getTokensIn());
    }

    @Test
    void unresolvedFlowDiscoveryIsDurableOpenWithoutModelOrToolCosts() throws Exception {
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.setSnapshotId(3L); scope.setKind("FLOW_DISCOVERY");
        scope.getDiscoveryDebts().add("FLOW_SOURCE_UNAVAILABLE"); lease.setUnitKey(scope.unitKey());
        when(plans.frozenScope(context, lease.getPlanUnitId(), scope.unitKey())).thenReturn(scope);
        Long id = service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(),
                (messages, definitions) -> { fail("discovery debt must not become a model claim"); return null; });
        assertEquals(55L, id.longValue());
        assertEquals(AuditUnitAssessment.ExecutionState.BLOCKED, saved().getExecutionState());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, saved().getSemanticCoverage());
        assertTrue(saved().getDebts().stream().anyMatch(debt -> "FLOW_SOURCE_UNAVAILABLE".equals(debt.getKind())));
        assertEquals(0, saved().getLlmCalls());
    }

    @Test
    void productionReviewUsesFreshNeutralInputAndItsOwnReservedBudgetWithoutOriginalReasons() throws Exception {
        SkillEngineInvoker provider = mock(SkillEngineInvoker.class);
        AuditBudgetService budget = mock(AuditBudgetService.class);
        AuditBudgetService.Reservation reservation = new AuditBudgetService.Reservation();
        reservation.setId("reserved-call");
        when(budget.reserve(eq(context), anyLong(), anyBoolean(), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls())))
                .thenReturn(reservation);
        AtomicInteger calls = new AtomicInteger();
        when(provider.completeFrozenTurn(eq(frozen), anyList(), any(), isNull())).thenAnswer(invocation -> {
            List<AuditLlmMessage> messages = invocation.getArgument(1);
            int phase = calls.incrementAndGet();
            assertEquals(2, messages.size());
            if (phase > 1) {
                assertFalse(messages.toString().contains("PRIMARY_PRIVATE_REASON"));
                for (AuditLlmMessage message : messages) assertFalse(message.getContent().contains("PRIMARY_PRIVATE_REASON"));
            }
            com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
            AuditUnitAssessment proposed = new AuditUnitAssessment();
            proposed.setRunFingerprint(context.fingerprint());
            proposed.setScope(lease.getUnitKey());
            for (com.fasterxml.jackson.databind.JsonNode claimJson : input.path("requiredClaims")) {
                AuditUnitAssessment.Claim claim = mapper.treeToValue(claimJson, AuditUnitAssessment.Claim.class);
                claim.setReason(phase == 1 ? "PRIMARY_PRIVATE_REASON" : "independent source gap");
                proposed.getClaims().add(claim);
            }
            AuditLlmResult result = new AuditLlmResult();
            result.setFullAnswer(mapper.writeValueAsString(proposed));
            result.setPromptTokens(100L);
            result.setCompletionTokens(20L);
            return result;
        });
        service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), provider, mapper, budget);
        service.execute(context, lease, frozen, policy, new AtomicBoolean());
        AuditUnitAssessment assessment = saved();
        assertEquals(4, calls.get());
        assertEquals("EVIDENCE_GAP", assessment.getReview().getState());
        assertNotNull(assessment.getReview().getIndependentAssessment());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage());
        assertEquals(400L, assessment.getTokensIn());
        assertEquals(80L, assessment.getTokensOut());
        assertEquals(4, assessment.getLlmCalls());
        assertEquals("NO_PROGRESS", assessment.getContinuation().getDisposition());
        assertEquals(1, assessment.getContinuation().getRoundsUsed());
        verify(budget, times(2)).reserve(eq(context), anyLong(), eq(false), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls()));
        verify(budget, times(2)).reserve(eq(context), anyLong(), eq(true), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls()));
    }

    @Test
    void targetedSourceRoundClosesOnlyTheGapWithoutRepeatingResolvedClaimsOrLosingTheFinding() throws Exception {
        exerciseTargetedSourceRound(false);
    }

    @Test
    void failedFieldContinuationStillRetainsIndependentlyReviewedObjectFindingAndReportedCost() throws Exception {
        exerciseTargetedSourceRound(true);
    }

    private void exerciseTargetedSourceRound(boolean failSupplement) throws Exception {
        SkillEngineInvoker provider = mock(SkillEngineInvoker.class);
        AuditBudgetService budget = mock(AuditBudgetService.class);
        AuditBudgetService.Reservation reservation = new AuditBudgetService.Reservation(); reservation.setId("reserved-call");
        when(budget.reserve(eq(context), anyLong(), anyBoolean(), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls())))
                .thenReturn(reservation);
        AtomicInteger passes = new AtomicInteger();
        when(provider.completeFrozenTurn(eq(frozen), anyList(), any(), isNull())).thenAnswer(invocation -> {
            List<AuditLlmMessage> messages = invocation.getArgument(1);
            com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
            AuditLlmResult result = new AuditLlmResult();
            if (messages.size() == 2) {
                int pass = passes.incrementAndGet();
                for (AuditLlmMessage message : messages) assertFalse(message.getContent().contains("PRIVATE_ORIGINAL_REASON"));
                assertEquals(pass <= 2 ? 6 : 1, input.path("requiredClaims").size());
                if (pass > 2) assertEquals("FIELD", input.path("requiredClaims").get(0).path("dimension").asText());
                if (failSupplement && pass > 2) result.setError("scripted follow-up provider failure");
                else result.setToolCalls(Collections.singletonList(new AuditLlmToolCall("source-" + pass, "read_source_file",
                            "{\"path\":\"Orders.java\",\"methodName\":\"load\"}")));
            } else {
                String receipt = null;
                for (AuditLlmMessage message : messages) if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                    receipt = mapper.readTree(message.getContent()).path("deliveryReceiptId").asText();
                }
                assertNotNull(receipt);
                AuditUnitAssessment proposal = new AuditUnitAssessment();
                proposal.setRunFingerprint(context.fingerprint()); proposal.setScope(lease.getUnitKey());
                for (com.fasterxml.jackson.databind.JsonNode required : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(required, AuditUnitAssessment.Claim.class);
                    claim.setResult(claim.getDimension() == AuditUnitAssessment.Dimension.OBJECT
                            ? AuditUnitAssessment.ClaimResult.VIOLATED : AuditUnitAssessment.ClaimResult.SATISFIED);
                    if (passes.get() <= 2 && claim.getDimension() == AuditUnitAssessment.Dimension.FIELD) {
                        claim.setResult(AuditUnitAssessment.ClaimResult.UNKNOWN);
                    }
                    claim.setReason("PRIVATE_ORIGINAL_REASON"); claim.getEvidenceRefs().add(receipt);
                    proposal.getClaims().add(claim);
                    if (claim.getResult() == AuditUnitAssessment.ClaimResult.VIOLATED) {
                        AuditUnitAssessment.Finding finding = new AuditUnitAssessment.Finding();
                        finding.setCategory("OBJECT"); finding.setOperationAnchor("repository.load");
                        finding.setBoundaryAnchor("entry-to-repository"); finding.setConclusion("Scripted protocol witness");
                        finding.getAffectedScopes().add(lease.getUnitKey()); finding.getViolatedClaims().add(claim.getClaimId());
                        finding.getWitnessPath().add("Orders.load -> repository.load"); finding.getEvidenceRefs().add(receipt);
                        proposal.getFindings().add(finding);
                    }
                }
                result.setFullAnswer(mapper.writeValueAsString(proposal));
            }
            result.setPromptTokens(100L); result.setCompletionTokens(20L); return result;
        });
        service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), provider, mapper, budget);
        service.execute(context, lease, frozen, policy, new AtomicBoolean());
        AuditUnitAssessment result = saved();
        if (failSupplement) {
            assertEquals(3, passes.get()); assertEquals(1, result.getFindings().size());
            assertEquals(AuditUnitAssessment.ExecutionState.FAILED, result.getExecutionState());
            assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, result.getSemanticCoverage());
            assertEquals("NOT_EXECUTED", result.getReview().getState());
            assertEquals(1, result.getReview().getPublishableFindingKeys().size());
            assertEquals(1, result.getReview().getInheritedFindingReviews().size());
            assertEquals("EXECUTION_NOT_CONTINUABLE", result.getContinuation().getDisposition());
            assertEquals(5, result.getLlmCalls()); assertEquals(500L, result.getTokensIn());
            assertTrue(result.getDebts().stream().anyMatch(debt -> "EXECUTION_ERROR".equals(debt.getKind())));
            return;
        }
        assertEquals(4, passes.get()); assertEquals(6, result.getClaims().size()); assertEquals(1, result.getFindings().size());
        assertEquals(1, result.getReview().getPublishableFindingKeys().size()); assertEquals("AGREED", result.getReview().getState());
        assertEquals(AuditUnitAssessment.SemanticCoverage.CLOSED, result.getSemanticCoverage()); assertTrue(result.getDebts().isEmpty());
        assertEquals("CLOSED", result.getContinuation().getDisposition()); assertEquals(1, result.getContinuation().getRoundsUsed());
        assertEquals(1, result.getContinuation().getSteps().get(0).getTargetClaimIds().size());
        assertEquals(1, result.getContinuation().getSteps().get(0).getResolvedClaims());
        assertEquals(1, result.getReceipts().size()); assertEquals(1, result.getEvidenceMetadata().size());
        assertEquals(1, result.getContinuation().getInheritedReceiptIds().size());
        assertEquals(8, result.getLlmCalls()); assertEquals(4, result.getToolCalls()); assertEquals(800L, result.getTokensIn());
        verify(budget, times(4)).reserve(eq(context), anyLong(), eq(false), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls()));
        verify(budget, times(4)).reserve(eq(context), anyLong(), eq(true), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls()));
    }

    @Test
    void missingReviewRetriesOnlyIndependentBudgetWithoutRepeatingSuccessfulPrimary() throws Exception {
        SkillEngineInvoker provider = mock(SkillEngineInvoker.class);
        AuditBudgetService budget = mock(AuditBudgetService.class);
        AuditBudgetService.Reservation reservation = new AuditBudgetService.Reservation(); reservation.setId("reserved-call");
        when(budget.reserve(eq(context), anyLong(), anyBoolean(), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls())))
                .thenReturn(reservation);
        AtomicInteger passes = new AtomicInteger();
        when(provider.completeFrozenTurn(eq(frozen), anyList(), any(), isNull())).thenAnswer(invocation -> {
            List<AuditLlmMessage> messages = invocation.getArgument(1); AuditLlmResult result = new AuditLlmResult();
            if (messages.size() == 2) {
                int pass = passes.incrementAndGet();
                if (pass == 2) result.setError("scripted independent execution failure");
                else result.setToolCalls(Collections.singletonList(new AuditLlmToolCall("source-" + pass, "read_source_file",
                        "{\"path\":\"Orders.java\",\"methodName\":\"load\"}")));
            } else {
                com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent());
                AuditUnitAssessment proposal = new AuditUnitAssessment(); proposal.setRunFingerprint(context.fingerprint());
                proposal.setScope(lease.getUnitKey()); String receipt = null;
                for (AuditLlmMessage message : messages) if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) {
                    receipt = mapper.readTree(message.getContent()).path("deliveryReceiptId").asText();
                }
                assertNotNull(receipt);
                for (com.fasterxml.jackson.databind.JsonNode required : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(required, AuditUnitAssessment.Claim.class);
                    claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED); claim.setReason("Scripted source-only scope judgment");
                    claim.getEvidenceRefs().add(receipt); proposal.getClaims().add(claim);
                }
                result.setFullAnswer(mapper.writeValueAsString(proposal));
            }
            result.setPromptTokens(100L); result.setCompletionTokens(20L); return result;
        });
        service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), provider, mapper, budget);
        service.execute(context, lease, frozen, policy, new AtomicBoolean()); AuditUnitAssessment result = saved();
        assertEquals(3, passes.get()); assertEquals(5, result.getLlmCalls()); assertEquals(500L, result.getTokensIn());
        assertEquals(AuditUnitAssessment.SemanticCoverage.CLOSED, result.getSemanticCoverage());
        assertTrue(result.getDebts().isEmpty()); assertEquals("AGREED", result.getReview().getState());
        assertEquals("INDEPENDENT_REVIEW", result.getContinuation().getSteps().get(0).getKind());
        verify(budget, times(2)).reserve(eq(context), anyLong(), eq(false), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls()));
        verify(budget, times(3)).reserve(eq(context), anyLong(), eq(true), eq(policy.getTokenLimit()), eq(policy.getMaxLlmCalls()));
    }

    @Test
    void recoveryEligibilityUsesSnapshotClaimsAndDoesNotTreatStoppedOpenWorkAsSafe() throws Exception {
        AuditUnitAssessment previous = new AuditUnitAssessment(); previous.setPlanUnitId(21L); previous.setScope(lease.getUnitKey());
        previous.setAttemptNo(1); previous.setAssessmentId(54L); previous.setRunFingerprint(context.fingerprint());
        previous.setExecutionState(AuditUnitAssessment.ExecutionState.COMPLETED); previous.setValidatorVersion(AssessmentValidator.VERSION);
        AuditUnitAssessment.Claim missing = new AuditUnitAssessment.Claim(); missing.setDimension(AuditUnitAssessment.Dimension.FIELD);
        missing.setClaimId(AuditRunContext.digest(Arrays.asList(lease.getUnitKey(), "FIELD"))); previous.getClaims().add(missing);
        when(plans.currentAssessment(context, 21L)).thenReturn(Optional.of(previous));
        assertTrue(service.canContinue(context, 21L, policy));
        AuditUnitAssessment.Continuation continuation = new AuditUnitAssessment.Continuation();
        continuation.setPolicyVersion(AuditAssessmentContinuationPolicy.VERSION); continuation.setDisposition("NO_PROGRESS");
        previous.setContinuation(continuation); assertFalse(service.canContinue(context, 21L, policy));
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, previous.getSemanticCoverage());
        continuation.setDisposition(null); continuation.setRoundsUsed(2); assertFalse(service.canContinue(context, 21L, policy));
        verify(plans, never()).finish(any(), any(), any());
    }

    @Test
    void changedPredecessorFailsBeforeBudgetOrProviderDispatch() throws Exception {
        lease.setPreviousAssessmentId(54L);
        assertThrows(IllegalArgumentException.class, () -> service.execute(context, lease, frozen, policy, new AtomicBoolean()));
        verify(plans, never()).finish(any(), any(), any());
    }

    @Test
    void parsingFailureAndProviderFailureCannotBecomeClosedOrDropReportedCost() throws Exception {
        service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, tools) -> {
            AuditLlmResult failed = new AuditLlmResult();
            failed.setError("provider unavailable");
            failed.setFullAnswer("not json");
            failed.setPromptTokens(123L);
            failed.setCompletionTokens(4L);
            return failed;
        });
        AuditUnitAssessment assessment = saved();
        assertEquals(AuditUnitAssessment.ExecutionState.FAILED, assessment.getExecutionState());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage());
        assertTrue(assessment.getDebts().stream().anyMatch(debt -> "EXECUTION_ERROR".equals(debt.getKind())));
        assertEquals(123L, assessment.getTokensIn());
    }

    @Test
    void changedPolicyIsRejectedBeforeCallingModelOrCommittingAssessment() {
        policy.setMaxTurns(4);
        assertThrows(IllegalArgumentException.class, () -> service.executeWithRunner(context, lease,
                frozen.fingerprint(), policy, new AtomicBoolean(), (messages, tools) -> {
                    fail("model must not be called");
                    return null;
                }));
        verify(plans, never()).finish(any(), any(), any());
    }

    @Test
    void productionExecutionRejectsChangedPolicyBeforeReadingPriorAssessmentOrReservingBudget() {
        policy.setMaxSupplementRounds(0);
        assertThrows(IllegalArgumentException.class,
                () -> service.execute(context, lease, frozen, policy, new AtomicBoolean()));
        verify(plans, never()).currentAssessment(any(), any()); verify(plans, never()).finish(any(), any(), any());
    }

    @Test
    void nonClaimFrozenHelperRequestIsDeliveredAndRejudgedInSeparateNativeSessions() throws Exception {
        exerciseFrozenHelperGap(true, false);
    }

    @Test
    void rereadingOnlyEntryCannotSatisfyFrozenHelperGapOrCreateNonceProgress() throws Exception {
        exerciseFrozenHelperGap(false, false);
    }

    @Test
    void deliveringHelperDoesNotEraseUnknownExternalPolicy() throws Exception {
        exerciseFrozenHelperGap(true, true);
    }

    @Test
    void independentlyRequestedFrozenHelperIsInheritedByNextPrimaryWithoutLeakingVerdict() throws Exception {
        exerciseFrozenHelperGap(true, false, true);
    }

    private void exerciseFrozenHelperGap(boolean deliverHelper, boolean retainPolicy) throws Exception {
        exerciseFrozenHelperGap(deliverHelper, retainPolicy, false);
    }

    private void exerciseFrozenHelperGap(boolean deliverHelper, boolean retainPolicy, boolean reviewerRequestsGap) throws Exception {
        AuditEvidenceSnapshot snapshot = snapshots.requireReady(7L, 3L);
        Path artifact = Paths.get(snapshot.getArtifactRef());
        String helper = "Object helper() { return null; }";
        String source = "class Orders {\n Object load(Object id) { return helper(); }\n " + helper + "\n}";
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            output.putNextEntry(new ZipEntry("Orders.java")); output.write(source.getBytes(StandardCharsets.UTF_8)); output.closeEntry();
        }
        snapshot.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(artifact)));
        Map<String, Object> boundary = new LinkedHashMap<String, Object>(); boundary.put("contractVersion", 2); boundary.put("file", "Orders.java");
        boundary.put("methodName", "helper"); boundary.put("qualifiedName", "Orders.helper"); boundary.put("parser", "javaparser");
        boundary.put("parserVersion", "fixture/1"); boundary.put("parseStatus", "PARSED"); boundary.put("bodyState", "BODY_PRESENT");
        boundary.put("sourceSha256", SourceEvidenceBundle.sha256(source.getBytes(StandardCharsets.UTF_8)));
        boundary.put("byteStart", source.indexOf(helper)); boundary.put("byteEndExclusive", source.indexOf(helper) + helper.length());
        Map<String, Object> node = new LinkedHashMap<String, Object>(); node.put("logicalId", "Orders.java#helper"); node.put("startLine", 3); node.put("sourceBoundary", boundary);
        Map<String, Object> facts = new LinkedHashMap<String, Object>(); facts.put("nodes", Collections.singletonList(node));
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", snapshot.getArtifactSha256(), true));
        snapshot.setFactsJson(mapper.writeValueAsString(facts)); snapshot.setFactsDigest(AuditRunContext.digest(facts));
        EntryRecord entry = mapper.readValue(snapshot.getEntriesJson(), EntryVariant[].class)[0].getLegacyEntry(); entry.setLine(2);
        EntryVariant variant = EntryVariant.from(3L, entry); snapshot.setEntriesJson(mapper.writeValueAsString(Collections.singletonList(variant)));
        lease.setUnitKey(variant.getEntryKey());
        SkillEngineInvoker provider = mock(SkillEngineInvoker.class); AuditBudgetService budgets = mock(AuditBudgetService.class);
        AuditBudgetService.Reservation reservation = new AuditBudgetService.Reservation(); reservation.setId("gap-budget");
        when(budgets.reserve(any(), anyLong(), anyBoolean(), anyLong(), anyInt())).thenReturn(reservation);
        service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), provider, mapper, budgets);
        context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy); context.setPlanId(17L); lease.setRunFingerprint(context.fingerprint());
        AtomicInteger passes = new AtomicInteger();
        when(provider.completeFrozenTurn(eq(frozen), anyList(), any(), isNull())).thenAnswer(invocation -> {
            List<AuditLlmMessage> messages = invocation.getArgument(1);
            com.fasterxml.jackson.databind.JsonNode input = mapper.readTree(messages.get(1).getContent()); AuditLlmResult result = new AuditLlmResult();
            assertFalse(input.toString().contains("PRIVATE_PRIMARY_REASON")); assertFalse(input.toString().contains("deliveryDigest"));
            if (messages.size() == 2) {
                int pass = passes.incrementAndGet(); assertEquals(6, input.path("requiredClaims").size());
                if (pass > (reviewerRequestsGap ? 2 : 1)) { assertEquals(1, input.path("evidenceGapTargets").size()); assertEquals(2, input.path("sourceRequirements").size()); }
                List<AuditLlmToolCall> reads = new ArrayList<AuditLlmToolCall>();
                reads.add(new AuditLlmToolCall("entry-" + pass, "read_source_file", "{\"path\":\"Orders.java\",\"methodName\":\"load\",\"anchorLine\":2}"));
                if (pass > 2 && deliverHelper) reads.add(new AuditLlmToolCall("helper-" + pass, "read_source_file",
                        "{\"path\":\"Orders.java\",\"methodName\":\"helper\",\"anchorLine\":3}"));
                result.setToolCalls(reads);
            } else {
                List<String> receipts = messages.stream().filter(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()))
                        .map(message -> com.alibaba.fastjson2.JSON.parseObject(message.getContent()).getString("deliveryReceiptId"))
                        .collect(java.util.stream.Collectors.toList());
                AuditUnitAssessment proposal = new AuditUnitAssessment(); proposal.setRunFingerprint(context.fingerprint()); proposal.setScope(lease.getUnitKey());
                for (com.fasterxml.jackson.databind.JsonNode row : input.path("requiredClaims")) {
                    AuditUnitAssessment.Claim claim = mapper.treeToValue(row, AuditUnitAssessment.Claim.class);
                    claim.setResult(AuditUnitAssessment.ClaimResult.SATISFIED); claim.setReason(passes.get() % 2 == 1 ? "PRIVATE_PRIMARY_REASON" : "independent judgment");
                    claim.getEvidenceRefs().addAll(receipts); proposal.getClaims().add(claim);
                }
                if (passes.get() == (reviewerRequestsGap ? 2 : 1)) {
                    AuditUnitAssessment.Debt gap = new AuditUnitAssessment.Debt(); gap.setKind("RELATION_SOURCE_REQUIRED");
                    gap.setTargetRef("Orders.java#helper"); gap.setRequestedAction("read_source_file"); proposal.getDebts().add(gap);
                }
                if (retainPolicy) { AuditUnitAssessment.Debt debt = new AuditUnitAssessment.Debt(); debt.setKind("EXTERNAL_POLICY_UNKNOWN"); debt.setTargetRef("policy-authority"); proposal.getDebts().add(debt); }
                result.setFullAnswer(mapper.writeValueAsString(proposal));
            }
            result.setPromptTokens(10L); result.setCompletionTokens(5L); return result;
        });
        service.execute(context, lease, frozen, policy, new AtomicBoolean()); AuditUnitAssessment assessment = saved();
        assertEquals(4, passes.get(), mapper.writeValueAsString(assessment)); assertEquals(1, assessment.getContinuation().getRoundsUsed());
        assertEquals(6, assessment.getContinuation().getSteps().get(0).getTargetClaimIds().size());
        assertEquals(1, assessment.getContinuation().getSteps().get(0).getTargetGapIds().size());
        assertEquals(deliverHelper ? "DELIVERED" : "OPEN", assessment.getEvidenceGapTargets().get(0).getDisposition());
        AuditUnitAssessment independent = assessment.getReview().getIndependentAssessment(); assertNotNull(independent);
        assertEquals(assessment.getEvidenceGapTargets().get(0).getDisposition(), independent.getEvidenceGapTargets().get(0).getDisposition());
        assertFalse(independent.getReceipts().isEmpty());
        if (deliverHelper) assertTrue(independent.getEvidenceMetadata().keySet().containsAll(independent.getEvidenceGapTargets().get(0).getReceiptIds()));
        assertEquals(deliverHelper ? 6 : 4, assessment.getToolCalls()); assertEquals(8, assessment.getLlmCalls());
        assertEquals(deliverHelper && !retainPolicy ? AuditUnitAssessment.SemanticCoverage.CLOSED : AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage());
        if (!deliverHelper) assertEquals("NO_PROGRESS", assessment.getContinuation().getDisposition());
        if (retainPolicy) assertTrue(assessment.getDebts().stream().anyMatch(debt -> "EXTERNAL_POLICY_UNKNOWN".equals(debt.getKind())));
        verify(budgets, times(4)).reserve(eq(context), anyLong(), eq(false), anyLong(), anyInt());
        verify(budgets, times(4)).reserve(eq(context), anyLong(), eq(true), anyLong(), anyInt());
    }

    @Test
    void changedCoverageFeatureRequiresANewFrozenExecutionContext() throws Exception {
        com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzCoverageFactsService coverage =
                new com.codeaudit.code_audit_backend.audit.patrol.coverage.AuthzCoverageFactsService();
        org.springframework.test.util.ReflectionTestUtils.setField(coverage, "snapshots", snapshots);
        org.springframework.test.util.ReflectionTestUtils.setField(service, "coverageFacts", coverage);
        context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy);
        context.setPlanId(17L); lease.setRunFingerprint(context.fingerprint());
        org.springframework.test.util.ReflectionTestUtils.setField(coverage, "factsInjectionEnabled", true);
        AtomicInteger called = new AtomicInteger();
        assertThrows(IllegalArgumentException.class, () -> service.executeWithRunner(context, lease, frozen.fingerprint(),
                policy, new AtomicBoolean(), (messages, definitions) -> { called.incrementAndGet(); return new AuditLlmResult(); }));
        assertEquals(0, called.get());
    }

    private AuditUnitAssessment saved() {
        ArgumentCaptor<AuditUnitAssessment> captured = ArgumentCaptor.forClass(AuditUnitAssessment.class);
        verify(plans).finish(eq(context), eq(lease), captured.capture());
        return captured.getValue();
    }
}
