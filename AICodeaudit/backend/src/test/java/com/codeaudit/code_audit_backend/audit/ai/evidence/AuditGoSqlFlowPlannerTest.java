package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.plan.*;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.engine.*;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.mockito.ArgumentCaptor;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.atomic.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.*;

@EnabledIfSystemProperty(named = "authz.go.sql.fixtureDir", matches = ".+")
class AuditGoSqlFlowPlannerTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualGoDeclarationsAndLiteralSqlBecomeFrozenSourceCandidatesWithoutJavaProofs() throws Exception {
        for (String variant : Arrays.asList("", "alias", "tx", "coordinates", "delete", "insert", "query", "exec", "query-context", "row-context", "cross-file")) {
            Fixture fixture = fixture(variant);
            if (variant.isEmpty()) {
                JsonNode golden = mapper.readTree(Paths.get("..", "contracts", "worker-v1", "fixtures", "analysis-result.go-sql-resources.json").toFile());
                assertEquals(golden.path("businessRelationFacts"), mapper.valueToTree(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS)));
            }
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session); scope.validate(3L);
                assertEquals(2, scope.getObservations().size()); assertEquals(2, scope.getEntryKeys().size());
                assertTrue(scope.getDiscoveryDebts().stream().anyMatch(debt -> debt.contains("SUBJECT_TENANT_POLICY")));
                assertNull(scope.getValueOrigins()); assertNull(scope.getCallBindings());
                assertFalse(mapper.writeValueAsString(scope).contains("AST_RECHECKED"));
                AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class); restored.validate(3L);
                assertEquals(scope.unitKey(), restored.unitKey());
                List<EntryVariant> reversed = new ArrayList<EntryVariant>(fixture.entries); Collections.reverse(reversed);
                assertEquals(scope.unitKey(), AuditFlowScopePlanner.plan(fixture.context, session, reversed, fixture.facts).stream()
                        .map(AuditPlanUnit::getScopeDefinition).filter(value -> value.getResourceCandidate() != null && value.getResourceCandidate().startsWith("go-sql:")).findFirst().get().unitKey());
                if (variant.isEmpty()) mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-flow-scope.json").toFile(), restored);
            }
        }
    }

    @Test
    void unsupportedQueriesWrongImportsAndDistinctDatabaseFieldsCannotInventSharedFlows() throws Exception {
        for (String variant : Arrays.asList("dynamic", "concatenated", "wrong-import", "receiver-write", "receiver-shadow", "multitable", "subquery", "multi-statement", "field-isolation", "multi-name-fields", "different-table", "long-table", "long-method")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts);
                assertFalse(planned.stream().map(AuditPlanUnit::getScopeDefinition).anyMatch(value -> value.getResourceCandidate() != null && value.getResourceCandidate().startsWith("go-sql:")), variant);
                assertTrue(planned.stream().map(AuditPlanUnit::getScopeDefinition).flatMap(value -> value.getDiscoveryDebts().stream()).anyMatch(debt -> debt.startsWith("GO_SQL_")), variant);
            }
        }
    }

    @Test
    void forgedCoordinatesMethodsDuplicatesAndUnboundArtifactsAreRejectedWithoutSourcePromotion() throws Exception {
        for (String mutation : Arrays.asList("HASH", "BYTE", "LINE", "FLOAT", "METHOD_REF", "METHOD_RANGE", "METHOD_VERSION", "METHOD_LENGTH", "EMPTY_FIELD", "LONG_FILE", "DEBT_NULL", "DUPLICATE_OPERATION", "DUPLICATE_RESOURCE", "DUPLICATE_METHOD", "UNBOUND", "COMPLETE", "ADAPTER")) {
            Fixture fixture = fixture(""); Map<String, Object> graph = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
            Map<String, Object> operation = rows(graph, "operations").get(0); Map<String, Object> source = map(operation.get("source"));
            if ("HASH".equals(mutation)) source.put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
            if ("BYTE".equals(mutation)) source.put("byteEndExclusive", ((Number) source.get("byteEndExclusive")).intValue() + 1);
            if ("LINE".equals(mutation)) source.put("column", ((Number) source.get("column")).intValue() + 1);
            if ("FLOAT".equals(mutation)) source.put("byteStart", ((Number) source.get("byteStart")).doubleValue());
            if ("METHOD_REF".equals(mutation)) operation.put("methodRef", "go:unrelated");
            if ("METHOD_RANGE".equals(mutation)) map(operation.get("methodSource")).put("byteStart", ((Number) map(operation.get("methodSource")).get("byteStart")).intValue() + 1);
            if ("METHOD_VERSION".equals(mutation)) {
                Map<String, Object> method = rows(fixture.facts, "nodes").stream().filter(node -> operation.get("methodRef").equals(node.get("logicalId"))).findFirst().get();
                map(method.get("sourceBoundary")).put("contractVersion", 1);
            }
            if ("METHOD_LENGTH".equals(mutation)) operation.put("methodName", String.join("", Collections.nCopies(257, "a")));
            if ("EMPTY_FIELD".equals(mutation)) rows(graph, "resources").get(0).put("fieldName", "");
            if ("LONG_FILE".equals(mutation)) source.put("file", String.join("", Collections.nCopies(1025, "a")) + ".go");
            if ("DEBT_NULL".equals(mutation)) ((List<Object>) graph.get("discoveryDebts")).add(null);
            if ("DUPLICATE_OPERATION".equals(mutation)) rows(graph, "operations").add(new LinkedHashMap<String, Object>(operation));
            if ("DUPLICATE_RESOURCE".equals(mutation)) rows(graph, "resources").add(new LinkedHashMap<String, Object>(rows(graph, "resources").get(0)));
            if ("DUPLICATE_METHOD".equals(mutation)) rows(fixture.facts, "nodes").add(new LinkedHashMap<String, Object>(rows(fixture.facts, "nodes").get(0)));
            if ("UNBOUND".equals(mutation)) fixture.facts.remove("_snapshotSourceBinding");
            if ("COMPLETE".equals(mutation)) graph.put("completeness", "COMPLETE");
            if ("ADAPTER".equals(mutation)) graph.put("adapterVersion", "java-business-relations/1");
            try (ProjectArchiveSession session = fixture.open()) {
                assertFalse(AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts).stream().map(AuditPlanUnit::getScopeDefinition)
                        .anyMatch(value -> value.getResourceCandidate() != null && value.getResourceCandidate().startsWith("go-sql:")), mutation);
            }
        }
    }

    @Test
    void realDownstreamGoPathsRequireEachCompleteMethodWithoutPretendingToMapArguments() throws Exception {
        Fixture fixture = fixture("downstream");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session);
            assertEquals(2, scope.getObservations().size()); assertNull(scope.getCallBindings());
            assertEquals(Arrays.asList(1, 2), scope.getObservations().stream().map(row -> ((List<?>) row.get("goSqlCallPath")).size()).sorted().collect(java.util.stream.Collectors.toList()));
            AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertEquals(6, validation.getSourceRequirements().size());
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "ReadMiddle".equals(target.getMethodName())));
            assertFalse(mapper.writeValueAsString(scope).contains("AST_RECHECKED"));
            SourceEvidenceBundle onlyEntry = session.readEntryMethod("orders.go", "ReadEntry", null, 24000);
            assertEquals(1, validation.getSourceRequirements().values().stream().filter(target -> target.coveredBy(onlyEntry)).count());
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-flow-scope.json").toFile(), scope);
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            for (String mutation : Arrays.asList("MISSING", "HASH", "CHAIN", "LINE", "FLOAT", "OWNER", "VERSION")) {
                AuditScopeDefinition corrupt = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
                Map<String, Object> observation = corrupt.getObservations().get(0);
                if ("MISSING".equals(mutation)) observation.remove("goSqlCallPath");
                else if ("OWNER".equals(mutation)) observation.put("entryKey", fixture.entries.stream().filter(entry -> !entry.getEntryKey().equals(observation.get("entryKey"))).findFirst().get().getEntryKey());
                else if ("VERSION".equals(mutation)) observation.put("sourceContract", "go-sql-source-consumer/1");
                else {
                    Map<String, Object> hop = map(((List<?>) observation.get("goSqlCallPath")).get(0));
                    if ("HASH".equals(mutation)) map(hop.get("callerSource")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
                    if ("CHAIN".equals(mutation)) hop.put("calleeRef", "go:unrelated");
                    if ("LINE".equals(mutation)) hop.put("line", 999);
                    if ("FLOAT".equals(mutation)) hop.put("line", 6.0);
                }
                AssessmentValidator.ValidationContext rejected = validation(corrupt); AuditClaimSourceRequirements.bind(rejected, fixture.entries, corrupt, session);
                assertTrue(rejected.getSourceRequirements().values().stream().anyMatch(target -> "GO_SQL_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    void invalidOrAmbiguousGraphEdgesCannotRemoveTheDownstreamSourceGap() throws Exception {
        for (String mutation : Arrays.asList("DUPLICATE", "FLOAT", "METHOD_HASH")) {
            Fixture fixture = fixture("downstream");
            Map<String, Object> edge = rows(fixture.facts, "edges").stream().filter(row -> String.valueOf(row.get("callerId")).contains("ReadEntry")).findFirst().get();
            if ("DUPLICATE".equals(mutation)) rows(fixture.facts, "edges").add(new LinkedHashMap<String, Object>(edge));
            if ("FLOAT".equals(mutation)) edge.put("line", ((Number) edge.get("line")).doubleValue());
            if ("METHOD_HASH".equals(mutation)) {
                Map<String, Object> node = rows(fixture.facts, "nodes").stream().filter(row -> String.valueOf(row.get("name")).equals("ReadMiddle")).findFirst().get();
                map(node.get("sourceBoundary")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
            }
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session);
                AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
                assertTrue(validation.getSourceRequirements().values().stream().anyMatch(target -> "GO_SQL_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())), mutation);
            }
        }
    }

    @Test
    void actualManyOperationsCannotSilentlyOverflowTheFlowObservationCap() throws Exception {
        Fixture fixture = fixture("many-operations"); List<EntryVariant> variants = new ArrayList<EntryVariant>();
        for (int index = 0; index < 12; index++) {
            EntryRecord entry = mapper.convertValue(fixture.entries.get(index % 2).getLegacyEntry(), EntryRecord.class);
            entry.setRoute("/orders/many/" + index); variants.add(EntryVariant.from(3L, entry));
        }
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = AuditFlowScopePlanner.plan(fixture.context, session, variants, fixture.facts).stream().map(AuditPlanUnit::getScopeDefinition)
                    .filter(value -> Optional.ofNullable(value.getResourceCandidate()).orElse("").startsWith("go-sql:")).findFirst().get();
            assertEquals(960, scope.getObservations().size()); assertEquals(12, scope.getEntryKeys().size());
            assertTrue(scope.getDiscoveryDebts().contains("GO_SQL_OBSERVATION_LIMIT"));
        }
    }

    @Test
    void wireLimitsSourceWorkBudgetAndSingletonShardsRemainExplicitDebts() throws Exception {
        for (String mutation : Arrays.asList("RESOURCE_LIMIT", "OPERATION_LIMIT", "DEBT_LIMIT")) {
            Fixture fixture = fixture(""); Map<String, Object> facts = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
            if ("RESOURCE_LIMIT".equals(mutation)) facts.put("resources", Collections.nCopies(4097, rows(facts, "resources").get(0)));
            if ("OPERATION_LIMIT".equals(mutation)) facts.put("operations", Collections.nCopies(10001, rows(facts, "operations").get(0)));
            if ("DEBT_LIMIT".equals(mutation)) facts.put("discoveryDebts", Collections.nCopies(501, "UNRESOLVED"));
            try (ProjectArchiveSession session = fixture.open()) {
                List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts);
                assertFalse(planned.stream().map(AuditPlanUnit::getScopeDefinition).anyMatch(value -> Optional.ofNullable(value.getResourceCandidate()).orElse("").startsWith("go-sql:")), mutation);
                assertTrue(planned.stream().map(AuditPlanUnit::getScopeDefinition).flatMap(value -> value.getDiscoveryDebts().stream()).anyMatch(debt -> "GO_SQL_FACTS_CONTRACT_INVALID".equals(debt)), mutation);
            }
        }
        Fixture fixture = fixture("");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); Map<String, Object> observation = scope.getObservations().get(0);
            EntryVariant owner = fixture.entries.stream().filter(entry -> entry.getEntryKey().equals(observation.get("entryKey"))).findFirst().get();
            AuditGoSqlFlowPlanner exhausted = new AuditGoSqlFlowPlanner(session);
            org.springframework.test.util.ReflectionTestUtils.setField(exhausted, "sourceWork", 64L * 1024 * 1024);
            assertEquals("GO_SQL_SOURCE_OR_OBSERVATION_INVALID", exhausted.requirements(observation, owner).get(0).getReasonCode());
            Set<String> readerDebts = (Set<String>) org.springframework.test.util.ReflectionTestUtils.getField(exhausted, "readerDebts");
            assertTrue(readerDebts.contains("GO_SQL_SOURCE_RECHECK_WORK_LIMIT"));
            List<EntryVariant> variants = new ArrayList<EntryVariant>();
            for (int index = 0; index < 13; index++) {
                EntryRecord entry = mapper.convertValue(fixture.entries.get(index % 2).getLegacyEntry(), EntryRecord.class);
                entry.setRoute("/orders/variant/" + index); variants.add(EntryVariant.from(3L, entry));
            }
            List<AuditScopeDefinition> all = new ArrayList<AuditScopeDefinition>();
            for (AuditPlanUnit unit : AuditFlowScopePlanner.plan(fixture.context, session, variants, fixture.facts)) all.add(unit.getScopeDefinition());
            List<AuditScopeDefinition> sql = all.stream().filter(value -> Optional.ofNullable(value.getResourceCandidate()).orElse("").startsWith("go-sql:")).collect(java.util.stream.Collectors.toList());
            assertEquals(1, sql.size()); assertEquals(12, sql.get(0).getEntryKeys().size());
            assertTrue(sql.get(0).getDiscoveryDebts().contains("GO_SQL_CROSS_SHARD_RELATION_UNRESOLVED"));
            assertTrue(all.stream().flatMap(value -> value.getDiscoveryDebts().stream()).anyMatch(debt -> "GO_SQL_SINGLE_ENTRY_OR_SHARD_UNRESOLVED".equals(debt)));
        }
    }

    @Test
    void completeMethodsAndDatabaseFieldAreSeparateObligationsNotMetadataReceipts() throws Exception {
        Fixture fixture = fixture("");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertEquals(3, validation.getSourceRequirements().size()); assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            SourceEvidenceBundle method = session.readEntryMethod("orders.go", "Read", 4, 24000);
            assertEquals(1, validation.getSourceRequirements().values().stream().filter(target -> target.coveredBy(method)).count());
            SourceEvidenceBundle complete = session.readEntryRange("orders.go", 1, 1, Integer.MAX_VALUE, 24000);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> target.coveredBy(complete)));
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            Map<String, Object> observation = scope.getObservations().get(0);
            Map<String, Object> operation = mapper.convertValue(observation.get("goSqlOperation"), Map.class); map(operation.get("source")).put("sourceSha256", String.join("", Collections.nCopies(64, "0"))); observation.put("goSqlOperation", operation);
            AssessmentValidator.ValidationContext corrupted = validation(scope); AuditClaimSourceRequirements.bind(corrupted, fixture.entries, scope, session);
            assertTrue(corrupted.getSourceRequirements().values().stream().anyMatch(target -> "GO_SQL_SOURCE_OR_OBSERVATION_INVALID".equals(target.getReasonCode())));
        }
    }

    @Test
    void actualGoFlowReachesSharedToolLoopAndSourceReceiptsWithoutClosingPolicyDebt() throws Exception {
        Fixture fixture = fixture(""); AuditScopeDefinition flow;
        try (ProjectArchiveSession session = fixture.open()) { flow = scope(fixture, session); }
        EvidenceSnapshotBuilder snapshots = mock(EvidenceSnapshotBuilder.class); AuditPlanService plans = mock(AuditPlanService.class);
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot(); snapshot.setId(3L); snapshot.setProjectId(7L); snapshot.setState("READY"); snapshot.setArtifactRef(fixture.context.getArtifactRef()); snapshot.setArtifactSha256(fixture.context.getArtifactSha256());
        snapshot.setFactsJson(mapper.writeValueAsString(fixture.facts)); snapshot.setFactsDigest(AuditRunContext.digest(fixture.facts)); snapshot.setEntriesJson(mapper.writeValueAsString(fixture.entries));
        when(snapshots.requireReady(7L, 3L)).thenReturn(snapshot);
        SkillEngineConfigService configurations = mock(SkillEngineConfigService.class); SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SkillEngineConfig configuration = new SkillEngineConfig(); configuration.setSkillMaxTokens(1000);
        when(configurations.get()).thenReturn(configuration); SharedModelConfig model = new SharedModelConfig(); model.setOk(true); model.setProtocol(LlmProtocol.OPENAI_COMPATIBLE); model.setModel("go-sql-scripted"); when(resolver.resolve(null, null, null)).thenReturn(model);
        SkillEngineInvoker invoker = new SkillEngineInvoker(configurations, null, resolver); SkillEngineInvoker.FrozenAuditModel frozen = invoker.freezeAuditModel(null, null, null);
        AuditUnitExecutionService service = new AuditUnitExecutionService(snapshots, plans, new AssessmentValidator(), invoker, mapper, mock(AuditBudgetService.class));
        AuditUnitExecutionService.ExecutionPolicy policy = new AuditUnitExecutionService.ExecutionPolicy(); policy.setMaxTurns(3);
        AuditRunContext context = service.prepareContext(7L, "ENTRY_PATROL", 11L, 3L, frozen, policy); context.setPlanId(17L);
        AuditUnitLease lease = new AuditUnitLease(); lease.setProjectId(7L); lease.setPlanId(17L); lease.setPlanUnitId(21L); lease.setAttemptNo(1); lease.setUnitKey(flow.unitKey()); lease.setRunFingerprint(context.fingerprint()); lease.setLeaseOwner("go-sql-test"); lease.setLeaseEpoch(1);
        when(plans.frozenScope(context, 21L, flow.unitKey())).thenReturn(flow); when(plans.finish(eq(context), eq(lease), any(AuditUnitAssessment.class))).thenReturn(55L);
        AtomicInteger turns = new AtomicInteger();
        service.executeWithRunner(context, lease, frozen.fingerprint(), policy, new AtomicBoolean(), (messages, definitions) -> {
            try {
                JsonNode input = mapper.readTree(messages.get(1).getContent()); assertTrue(input.path("flow").toString().contains(AuditGoSqlFlowPlanner.KIND));
                assertEquals(3, input.path("sourceRequirements").size()); assertEquals(18, input.path("requiredClaims").size());
                AuditLlmResult response = new AuditLlmResult();
                if (turns.incrementAndGet() == 1) response.setToolCalls(Collections.singletonList(new AuditLlmToolCall("go-sql-read", "read_source_file", "{\"path\":\"orders.go\"}")));
                else {
                    assertTrue(messages.stream().anyMatch(message -> AuditLlmMessage.ROLE_TOOL.equals(message.getRole()) && message.getContent().contains("database/sql")));
                    List<String> receipts = new ArrayList<String>();
                    for (AuditLlmMessage message : messages) if (AuditLlmMessage.ROLE_TOOL.equals(message.getRole())) receipts.add(mapper.readTree(message.getContent()).path("deliveryReceiptId").asText());
                    assertFalse(receipts.isEmpty()); assertTrue(receipts.stream().allMatch(receipt -> !receipt.isEmpty()));
                    AuditUnitAssessment proposal = new AuditUnitAssessment(); proposal.setScope(flow.unitKey()); proposal.setRunFingerprint(context.fingerprint());
                    for (JsonNode row : input.path("requiredClaims")) { AuditUnitAssessment.Claim claim = mapper.treeToValue(row, AuditUnitAssessment.Claim.class); claim.setResult(AuditUnitAssessment.ClaimResult.UNKNOWN); claim.setReason("Policy and actual resource identity require further evidence"); claim.getEvidenceRefs().addAll(receipts); proposal.getClaims().add(claim); }
                    response.setFullAnswer(mapper.writeValueAsString(proposal));
                }
                return response;
            } catch (java.io.IOException exception) { throw new IllegalStateException(exception); }
        });
        ArgumentCaptor<AuditUnitAssessment> captured = ArgumentCaptor.forClass(AuditUnitAssessment.class); verify(plans).finish(eq(context), eq(lease), captured.capture());
        AuditUnitAssessment assessment = captured.getValue(); assertFalse(assessment.getReceipts().isEmpty()); assertEquals(3, assessment.getSourceRequirements().size());
        assertEquals(2, turns.get());
        assertEquals(AuditUnitAssessment.SemanticCoverage.OPEN, assessment.getSemanticCoverage()); assertEquals(0, assessment.getFindings().size());
        String exportDirectory = System.getProperty("authz.rootCause.exportDir");
        if (exportDirectory != null) {
            Path output = Files.createDirectories(Paths.get(exportDirectory));
            mapper.writerWithDefaultPrettyPrinter().writeValue(output.resolve("actual-go-assessment.json").toFile(), assessment);
            mapper.writerWithDefaultPrettyPrinter().writeValue(output.resolve("actual-run-context.json").toFile(), context);
            mapper.writerWithDefaultPrettyPrinter().writeValue(output.resolve("actual-execution-policy.json").toFile(), policy);
        }
    }

    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext context = new AssessmentValidator.ValidationContext(); context.setScope(scope.unitKey()); AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); context.getRequiredClaims().add(claim); return context;
    }
    private AuditScopeDefinition scope(Fixture fixture, ProjectArchiveSession session) {
        return AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts).stream().map(AuditPlanUnit::getScopeDefinition)
                .filter(scope -> scope.getResourceCandidate() != null && scope.getResourceCandidate().startsWith("go-sql:")).findFirst().get();
    }
    private Fixture fixture(String variant) throws Exception {
        Fixture fixture = new Fixture(); fixture.directory = Paths.get(System.getProperty("authz.go.sql.fixtureDir"), variant);
        AnalysisResult result = mapper.readValue(fixture.directory.resolve("worker-result.json").toFile(), AnalysisResult.class);
        fixture.context = new AuditRunContext(); fixture.context.setSnapshotId(3L); fixture.context.setProjectId(7L); fixture.context.setArtifactRef(fixture.directory.resolve("source.zip").toString()); fixture.context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(fixture.context.getArtifactRef()))));
        fixture.context.setOwnerKind("ENTRY_PATROL"); fixture.context.setOwnerId(11L); fixture.context.setInventoryVersion("inventory/2"); fixture.context.setExtractorVersion("go-sql/1"); fixture.context.setFactsDigest("facts"); fixture.context.setPolicyDigest("policy"); fixture.context.setConfigDigest("config"); fixture.context.setModelFingerprint("scripted"); fixture.context.setPromptDigest("prompt"); fixture.context.setSkillDigest("skills"); fixture.context.setToolsetDigest("tools"); fixture.context.setEvaluationMode("mock");
        fixture.facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts()); fixture.facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", fixture.context.getArtifactSha256(), true));
        fixture.boundaries = new ArrayList<SourceMethodBoundary>(); fixture.entries = new ArrayList<EntryVariant>();
        for (Map<String, Object> node : rows(fixture.facts, "nodes")) {
            if (!(node.get("sourceBoundary") instanceof Map)) continue;
            fixture.boundaries.add(mapper.convertValue(node.get("sourceBoundary"), SourceMethodBoundary.class));
            EntryRecord entry = new EntryRecord(); entry.setFilePath((String) node.get("file")); entry.setMethodName((String) node.get("name")); entry.setLine(((Number) node.get("startLine")).intValue()); entry.setLanguage("go"); entry.setLogicalId((String) node.get("logicalId")); entry.setHttpMethod("Read".equals(node.get("name")) ? "GET" : "POST"); entry.setRoute("/orders/" + node.get("name")); fixture.entries.add(EntryVariant.from(3L, entry));
        }
        if ("downstream".equals(variant)) fixture.entries.removeIf(entry -> !entry.getLegacyEntry().getMethodName().endsWith("Entry"));
        return fixture;
    }
    private static class Fixture {
        Path directory; AuditRunContext context; Map<String, Object> facts; List<EntryVariant> entries; List<SourceMethodBoundary> boundaries;
        ProjectArchiveSession open() throws Exception { return ProjectArchiveSession.openSnapshot(context, null, boundaries); }
    }
    @SuppressWarnings("unchecked") private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> rows(Map<String, Object> value, String name) { return (List<Map<String, Object>>) value.get(name); }
}
