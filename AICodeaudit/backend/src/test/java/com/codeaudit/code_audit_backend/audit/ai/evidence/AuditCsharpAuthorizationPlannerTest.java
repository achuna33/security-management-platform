package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpCallGraphPersistenceService;
import com.codeaudit.code_audit_backend.analysis.csharp.CsharpFactMapper;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.file.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.csharp.fixtureDir", matches = ".+")
class AuditCsharpAuthorizationPlannerTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualProducerThroughProductionMapperAndGraphBindsCrossFileSourcesAndVariants() throws Exception {
        Fixture fixture = fixture("base"); assertEquals(4, fixture.entries.size());
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); assertEquals("FLOW", scope.getKind()); assertEquals(4, scope.getEntryKeys().size());
            assertEquals(4, scope.getObservations().size());
            assertTrue(scope.getDiscoveryDebts().contains("CSHARP_AUTHZ_SOURCE_RECHECK_NOT_INDEPENDENT_CSHARP_AST_OR_EXECUTION_PROOF"));
            AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertTrue(validation.getSourceRequirements().size() >= 8); assertTrue(validation.getSourceRequirements().size() <= 128);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(source -> "RESOLVED".equals(source.getResolution())));
            Set<String> files = new TreeSet<String>(); validation.getSourceRequirements().values().forEach(source -> files.add(source.getFile()));
            assertEquals(new TreeSet<String>(Arrays.asList("Controllers/Orders.cs", "Data/AppDb.cs", "Models/Order.cs")), files);
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-flow-scope.json").toFile(), scope);
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
            assertEquals(scope, mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class));
        }
    }

    @Test
    void SingleEntryUnicodeAndSeparateContextDeclarationsRemainDistinct() throws Exception {
        for (String variant : Arrays.asList("single", "coordinates", "second-context")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                List<AuditPlanUnit> units = plan(fixture, session, new TreeSet<String>()); assertFalse(units.isEmpty(), variant);
                if ("single".equals(variant)) { assertEquals(1, units.size()); assertTrue(AuditCsharpAuthorizationPlanner.executableDiscovery(units.get(0).getScopeDefinition())); }
                if ("second-context".equals(variant)) { assertEquals(2, units.size()); assertNotEquals(units.get(0).getScopeDefinition().getResourceCandidate(), units.get(1).getScopeDefinition().getResourceCandidate()); }
                for (AuditPlanUnit unit : units) {
                    AssessmentValidator.ValidationContext validation = validation(unit.getScopeDefinition()); AuditClaimSourceRequirements.bind(validation, fixture.entries, unit.getScopeDefinition(), session);
                    assertTrue(validation.getSourceRequirements().values().stream().allMatch(source -> "RESOLVED".equals(source.getResolution())), variant);
                }
            }
        }
    }

    @Test
    void UnsupportedImportsDynamicPathsAndAmbiguityCannotCreateExecutableScopes() throws Exception {
        for (String variant : Arrays.asList("wrong-context-import", "wrong-mvc-import", "dynamic-path", "ambiguous-context", "shadowed-dbset-type", "bom-context")) {
            Fixture fixture = fixture(variant); try (ProjectArchiveSession session = fixture.open()) { assertTrue(plan(fixture, session, new TreeSet<String>()).isEmpty(), variant); }
        }
    }

    @Test
    void ActualPredicateFilterBypassAliasAndNestedChangesRemainCandidateSources() throws Exception {
        Fixture first = fixture("base"); Fixture changed = fixture("object-predicate");
        CsharpAuthorizationFacts before = CsharpAuthorizationFacts.decode(first.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
        CsharpAuthorizationFacts after = CsharpAuthorizationFacts.decode(changed.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
        assertNotEquals(before.getOperations().get(0).getSource().getSourceSha256(), after.getOperations().get(0).getSource().getSourceSha256());
        for (String variant : Arrays.asList("object-predicate", "or-predicate", "filter-bypass", "query-alias", "nested-operation", "shadowed-receiver")) {
            Fixture fixture = fixture(variant); try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session); assertFalse(scope.getDiscoveryDebts().isEmpty());
                if ("filter-bypass".equals(variant)) {
                    CsharpAuthorizationFacts facts = CsharpAuthorizationFacts.decode(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
                    assertEquals(1, facts.getOperations().get(0).getScopeSources().size());
                }
            }
        }
    }

    @Test
    void StrictWireContractsRejectTypesKeysEnumsStringsAndBudgetsBeforeSourceReads() throws Exception {
        for (String attack : Arrays.asList("FLOAT", "BOOLEAN", "MISSING", "EXTRA", "ENUM", "LIMIT", "NAME", "FILE", "SOURCE_LIST", "OPERATOR")) {
            Fixture fixture = fixture("base"); Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
            Map<String, Object> operation = rows(raw, "operations").get(0); Map<String, Object> source = map(operation.get("source"));
            if ("FLOAT".equals(attack)) source.put("byteStart", 1.5);
            if ("BOOLEAN".equals(attack)) source.put("line", true);
            if ("MISSING".equals(attack)) rows(raw, "resources").get(0).remove("contextImportSources");
            if ("EXTRA".equals(attack)) raw.put("trusted", true);
            if ("ENUM".equals(attack)) raw.put("completeness", "COMPLETE");
            if ("LIMIT".equals(attack)) raw.put("routes", Collections.nCopies(5001, rows(raw, "routes").get(0)));
            if ("NAME".equals(attack)) rows(raw, "resources").get(0).put("dbSetName", String.join("", Collections.nCopies(257, "x")));
            if ("FILE".equals(attack)) source.put("file", "Orders.php");
            if ("SOURCE_LIST".equals(attack)) operation.put("saveSources", Collections.nCopies(129, source));
            if ("OPERATOR".equals(attack)) rows(operation, "predicates").get(0).put("operator", "SAFE");
            assertThrows(IllegalArgumentException.class, () -> CsharpAuthorizationFacts.decode(raw), attack);
            Set<String> debts = new TreeSet<String>(); assertTrue(plan(fixture, null, debts).isEmpty()); assertTrue(debts.contains("CSHARP_AUTHZ_FACTS_CONTRACT_INVALID"));
        }
    }

    @Test
    void TamperedSourcesHandlerAndArtifactBindingOrIncrementalScopeCannotGainProof() throws Exception {
        for (String attack : Arrays.asList("HASH", "RANGE", "HANDLER", "DUPLICATE", "ARTIFACT", "INCREMENTAL")) {
            Fixture fixture = fixture("base"); Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
            if ("HASH".equals(attack)) map(rows(raw, "resources").get(0).get("entitySource")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
            if ("RANGE".equals(attack)) map(rows(raw, "resources").get(0).get("dbSetSource")).put("column", 2);
            if ("HANDLER".equals(attack)) for (Map<String, Object> node : rows(fixture.facts, "nodes")) if (node.get("sourceBoundary") instanceof Map) map(node.get("sourceBoundary")).put("parser", "nikic/php-parser");
            if ("DUPLICATE".equals(attack)) rows(fixture.facts, "nodes").add(rows(fixture.facts, "nodes").stream().filter(node -> node.get("sourceBoundary") instanceof Map).findFirst().get());
            if ("ARTIFACT".equals(attack)) fixture.facts.remove("_snapshotSourceBinding");
            if ("INCREMENTAL".equals(attack)) ((List<String>) raw.get("discoveryDebts")).add("INCREMENTAL_FACTS_NOT_A_COMPLETE_SCOPE");
            try (ProjectArchiveSession session = fixture.open()) {
                Set<String> debts = new TreeSet<String>(); List<AuditPlanUnit> units = plan(fixture, session, debts);
                if ("DUPLICATE".equals(attack)) assertTrue(debts.contains("CSHARP_AUTHZ_HANDLER_BOUNDARY_UNRESOLVED")); else assertTrue(units.isEmpty(), attack);
            }
        }
    }

    @Test
    void ObservationMutationAndControllerOnlyReadsDoNotCoverTheContextAndEntity() throws Exception {
        Fixture fixture = fixture("base"); try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            SourceEvidenceBundle controller = session.readEntryRange("Controllers/Orders.cs", 1, 1, Integer.MAX_VALUE, 24000);
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(source -> !source.coveredBy(controller)));
            scope.getObservations().get(0).put("sourceContract", "made-up");
            validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(source -> "CSHARP_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(source.getReasonCode())));
        }
    }

    @Test
    void BoundedScopesLeaveCrossShardDebtsRatherThanDroppingEntries() throws Exception {
        Fixture fixture = fixture("base"); EntryVariant template = fixture.entries.get(0);
        for (int index = 0; index < 14; index++) { EntryVariant extra = mapper.convertValue(template, EntryVariant.class); extra.setEntryKey(template.getEntryKey() + "-" + index); fixture.entries.add(extra); }
        try (ProjectArchiveSession session = fixture.open()) {
            List<AuditPlanUnit> units = plan(fixture, session, new TreeSet<String>()); assertEquals(2, units.size());
            assertTrue(units.stream().allMatch(unit -> unit.getScopeDefinition().getEntryKeys().size() <= 12));
            assertTrue(units.stream().allMatch(unit -> unit.getScopeDefinition().getDiscoveryDebts().contains("FLOW_CROSS_SHARD_RELATIONS_UNRESOLVED")));
        }
    }

    static AnalysisResult productionResult(Map<String, Object> envelope) {
        Map<String, Object> facts = CsharpFactMapper.extractFacts(envelope);
        if (!Objects.equals(envelope.get(AuditWorkerFacts.BUSINESS_FACTS), facts.get(AuditWorkerFacts.BUSINESS_FACTS))) throw new IllegalArgumentException("CSHARP_ENVELOPE_FACTS_CONFLICT");
        AnalysisResult result = CsharpFactMapper.toResult(String.valueOf(envelope.get("analysisRunId")), facts);
        Map<String, Object> graph = new CsharpCallGraphPersistenceService(null).buildGraph(facts); graph.put("routes", facts.get("routes")); result.setCallGraph(graph); return result;
    }

    private Fixture fixture(String variant) throws Exception {
        Fixture fixture = new Fixture(); fixture.directory = Paths.get(System.getProperty("authz.csharp.fixtureDir"), variant);
        AnalysisResult result = productionResult(mapper.readValue(fixture.directory.resolve("worker-result.json").toFile(), Map.class));
        fixture.facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        AuditRunContext run = new AuditRunContext(); run.setSnapshotId(3L); run.setProjectId(7L); run.setOwnerKind("ENTRY_PATROL"); run.setOwnerId(11L);
        run.setArtifactRef(fixture.directory.resolve("source.zip").toString()); run.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(run.getArtifactRef()))));
        run.setInventoryVersion("inventory/2"); run.setExtractorVersion("csharp-authz/1"); run.setFactsDigest("facts"); run.setPolicyDigest("policy"); run.setConfigDigest("config");
        run.setModelFingerprint("scripted"); run.setPromptDigest("prompt"); run.setSkillDigest("skills"); run.setToolsetDigest("tools"); run.setEvaluationMode("mock"); fixture.context = run;
        fixture.facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", run.getArtifactSha256(), true)); fixture.entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : FactsRouteEntryNormalizer.normalize(rows(result.getCallGraph(), "routes"), rows(result.getCallGraph(), "nodes"), "csharp", "aspnet-core")) fixture.entries.add(EntryVariant.from(3L, entry));
        return fixture;
    }
    private List<AuditPlanUnit> plan(Fixture fixture, ProjectArchiveSession session, Set<String> debts) { return AuditCsharpAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, debts); }
    private AuditScopeDefinition scope(Fixture fixture, ProjectArchiveSession session) { Set<String> debts = new TreeSet<String>(); List<AuditPlanUnit> units = plan(fixture, session, debts); assertFalse(units.isEmpty(), debts.toString()); return units.get(0).getScopeDefinition(); }
    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) { AssessmentValidator.ValidationContext result = new AssessmentValidator.ValidationContext(); result.setScope(scope.unitKey()); AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); result.getRequiredClaims().add(claim); return result; }
    private class Fixture {
        Path directory; Map<String, Object> facts; AuditRunContext context; List<EntryVariant> entries;
        ProjectArchiveSession open() throws Exception { return ProjectArchiveSession.openSnapshot(context, null, SourceMethodBoundary.fromSnapshotFacts(facts, context.getArtifactSha256())); }
    }
    private Map<String, Object> map(Object raw) { return (Map<String, Object>) raw; }
    private List<Map<String, Object>> rows(Map<String, Object> raw, String name) { return (List<Map<String, Object>>) raw.get(name); }
}
