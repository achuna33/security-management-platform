package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.php.*;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.file.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.php.fixtureDir", matches = ".+")
class AuditPhpAuthorizationPlannerTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualPhpImporterAndGraphPreserveControllerLocationsAndCrossFileSourceObligations() throws Exception {
        Fixture fixture = fixture("base"); assertEquals(4, fixture.entries.size());
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); assertEquals("FLOW", scope.getKind()); assertEquals(4, scope.getObservations().size());
            assertTrue(scope.getDiscoveryDebts().contains("PHP_AUTHZ_SOURCE_RECHECK_NOT_INDEPENDENT_PHP_AST_OR_EXECUTION_PROOF"));
            AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(source -> "RESOLVED".equals(source.getResolution())));
            Set<String> files = new TreeSet<String>(); validation.getSourceRequirements().values().forEach(source -> files.add(source.getFile()));
            assertEquals(new TreeSet<String>(Arrays.asList("app/Models/Order.php", "app/Http/Controllers/Orders.php", "routes/web.php")), files);
            assertTrue(validation.getTrustedReceipts().isEmpty()); assertFalse(mapper.writeValueAsString(scope).contains("AST_RECHECKED"));
            AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class); assertEquals(scope, restored);
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-flow-scope.json").toFile(), scope);
            mapper.writerWithDefaultPrettyPrinter().writeValue(fixture.directory.resolve("server-source-requirements.json").toFile(), validation.getSourceRequirements());
        }
    }

    @Test
    void actualSingleUnicodeAndDifferentConnectionsRemainSeparateNativeCandidates() throws Exception {
        for (String variant : Arrays.asList("single", "coordinates", "second-connection")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                List<AuditPlanUnit> scopes = plan(fixture, session, new TreeSet<String>()); assertEquals("second-connection".equals(variant) ? 2 : 1, scopes.size(), variant);
                for (AuditPlanUnit unit : scopes) {
                    AuditScopeDefinition scope = unit.getScopeDefinition(); if ("single".equals(variant)) assertTrue(AuditPhpAuthorizationPlanner.executableDiscovery(scope));
                    AssessmentValidator.ValidationContext validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
                    assertTrue(validation.getSourceRequirements().values().stream().allMatch(source -> "RESOLVED".equals(source.getResolution())), variant);
                }
            }
        }
    }

    @Test
    void wrongImportsImplicitDuplicateModelsAndDynamicRoutesCannotCreateExecutableScopes() throws Exception {
        for (String variant : Arrays.asList("wrong-model-import", "wrong-route-import", "dynamic-path", "implicit-table", "duplicate-model")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                Set<String> debts = new TreeSet<String>(); assertTrue(plan(fixture, session, debts).isEmpty(), variant); assertFalse(debts.isEmpty(), variant);
            }
        }
    }

    @Test
    void actualConditionPairOrAndScopeBypassReachObserversWithoutSemanticPromotion() throws Exception {
        Fixture before = fixture("base"); Fixture after = fixture("object-fixed");
        PhpAuthorizationFacts first = PhpAuthorizationFacts.decode(before.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
        PhpAuthorizationFacts second = PhpAuthorizationFacts.decode(after.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
        assertEquals(1, first.getOperations().get(0).getPredicates().size()); assertEquals(2, second.getOperations().get(0).getPredicates().size());
        for (String variant : Arrays.asList("object-fixed", "or-predicate", "scope-bypass", "query-alias", "nested-operation")) {
            Fixture fixture = fixture(variant);
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = scope(fixture, session); assertFalse(scope.getObservations().isEmpty());
                assertTrue(scope.getDiscoveryDebts().stream().anyMatch(debt -> debt.contains("POLICY")));
            }
        }
    }

    @Test
    void floatBooleanMissingUnknownKeysAndOverLimitContractsAreRejectedBeforeSourceReads() throws Exception {
        for (String attack : Arrays.asList("FLOAT", "BOOLEAN", "MISSING", "EXTRA", "ENUM", "LIMIT", "TABLE", "FILE", "ROUTE_FILE", "CONNECTION", "SOURCE_LIST")) {
            Fixture fixture = fixture("base"); Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
            Map<String, Object> source = map(rows(raw, "operations").get(0).get("source"));
            if ("FLOAT".equals(attack)) source.put("byteStart", 1.5);
            if ("BOOLEAN".equals(attack)) source.put("line", true);
            if ("MISSING".equals(attack)) rows(raw, "resources").get(0).remove("modelImportSource");
            if ("EXTRA".equals(attack)) raw.put("trusted", true);
            if ("ENUM".equals(attack)) raw.put("completeness", "COMPLETE");
            if ("LIMIT".equals(attack)) raw.put("routes", Collections.nCopies(5001, rows(raw, "routes").get(0)));
            if ("TABLE".equals(attack)) rows(raw, "resources").get(0).put("table", String.join("", Collections.nCopies(257, "x")));
            if ("FILE".equals(attack)) source.put("file", String.join("", Collections.nCopies(1025, "x")) + ".php");
            if ("ROUTE_FILE".equals(attack)) rows(raw, "routes").get(0).put("file", String.join("", Collections.nCopies(1025, "x")) + ".php");
            if ("CONNECTION".equals(attack)) rows(raw, "resources").get(0).put("connection", "");
            if ("SOURCE_LIST".equals(attack)) rows(raw, "routes").get(0).put("middlewareSources", Collections.nCopies(129, source));
            assertThrows(IllegalArgumentException.class, () -> PhpAuthorizationFacts.decode(raw), attack);
            Set<String> debts = new TreeSet<String>(); assertTrue(plan(fixture, null, debts).isEmpty()); assertTrue(debts.contains("PHP_AUTHZ_FACTS_CONTRACT_INVALID"));
        }
    }

    @Test
    void tamperedHashesCoordinatesWrongHandlerOrMissingArtifactBindingCannotCreateTrustedScopes() throws Exception {
        for (String attack : Arrays.asList("HASH", "RANGE", "HANDLER", "DUPLICATE", "ARTIFACT", "INCREMENTAL")) {
            Fixture fixture = fixture("base"); Map<String, Object> raw = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
            if ("HASH".equals(attack)) map(rows(raw, "resources").get(0).get("tableSource")).put("sourceSha256", String.join("", Collections.nCopies(64, "0")));
            if ("RANGE".equals(attack)) map(rows(raw, "resources").get(0).get("tableSource")).put("column", 99);
            if ("HANDLER".equals(attack)) for (Map<String, Object> route : rows(raw, "routes")) route.put("handlerRef", "other-controller");
            if ("DUPLICATE".equals(attack)) { List<Map<String, Object>> nodes = rows(fixture.facts, "nodes"); nodes.addAll(new ArrayList<Map<String, Object>>(nodes)); }
            if ("ARTIFACT".equals(attack)) fixture.facts.remove("_snapshotSourceBinding");
            if ("INCREMENTAL".equals(attack)) ((List<String>) raw.get("discoveryDebts")).add("INCREMENTAL_FACTS_NOT_A_COMPLETE_SCOPE");
            try (ProjectArchiveSession session = fixture.open()) { Set<String> debts = new TreeSet<String>(); assertTrue(plan(fixture, session, debts).isEmpty(), attack); assertFalse(debts.isEmpty()); }
        }
    }

    @Test
    void observationMutationBecomesUnresolvedAndControllerOnlyReadCannotCoverCrossFileRequirements() throws Exception {
        Fixture fixture = fixture("base");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = scope(fixture, session); AssessmentValidator.ValidationContext validation = validation(scope);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            SourceEvidenceBundle controller = session.readEntryRange("app/Http/Controllers/Orders.php", 1, 1, Integer.MAX_VALUE, 24000);
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(source -> !source.coveredBy(controller)));
            scope.getObservations().get(0).put("sourceContract", "made-up-contract");
            validation = validation(scope); AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session);
            assertTrue(validation.getSourceRequirements().values().stream().anyMatch(source -> "PHP_AUTHZ_SOURCE_OR_OBSERVATION_INVALID".equals(source.getReasonCode())));
        }
    }

    @Test
    void scopeAndSourceBudgetsLeaveOpenDebtsInsteadOfSilentlyDisappearing() throws Exception {
        Fixture fixture = fixture("base"); EntryVariant template = fixture.entries.get(0);
        for (int index = 0; index < 14; index++) {
            EntryVariant extra = mapper.convertValue(template, EntryVariant.class); extra.setEntryKey(template.getEntryKey() + "-" + index); fixture.entries.add(extra);
        }
        try (ProjectArchiveSession session = fixture.open()) {
            List<AuditPlanUnit> units = plan(fixture, session, new TreeSet<String>()); assertEquals(2, units.size());
            assertTrue(units.stream().allMatch(unit -> unit.getScopeDefinition().getEntryKeys().size() <= 12));
            assertTrue(units.stream().allMatch(unit -> unit.getScopeDefinition().getDiscoveryDebts().contains("FLOW_CROSS_SHARD_RELATIONS_UNRESOLVED")));
        }
    }

    static AnalysisResult productionResult(Map<String, Object> envelope) {
        Map<String, Object> facts = (Map<String, Object>) envelope.get("facts");
        if (!Objects.equals(envelope.get(AuditWorkerFacts.BUSINESS_FACTS), facts.get(AuditWorkerFacts.BUSINESS_FACTS))) throw new IllegalArgumentException("PHP_ENVELOPE_FACTS_CONFLICT");
        PhpFactsIndex index = new PhpFactImportService().importFacts(facts);
        AnalysisResult result = new AnalysisResult(); result.setEngine("PHP_SAST"); result.setCallGraph(new PhpCallGraphPersistenceService(null, null, null).buildGraph(index));
        result.setBusinessRelationFacts(new ObjectMapper().convertValue(PhpAuthorizationFacts.decode(facts.get(AuditWorkerFacts.BUSINESS_FACTS)), Map.class)); return result;
    }

    private Fixture fixture(String variant) throws Exception {
        Fixture fixture = new Fixture(); fixture.directory = Paths.get(System.getProperty("authz.php.fixtureDir"), variant);
        Map<String, Object> envelope = mapper.readValue(fixture.directory.resolve("worker-result.json").toFile(), Map.class); AnalysisResult result = productionResult(envelope);
        fixture.facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        AuditRunContext run = new AuditRunContext(); run.setSnapshotId(3L); run.setProjectId(7L); run.setOwnerKind("ENTRY_PATROL"); run.setOwnerId(11L);
        run.setArtifactRef(fixture.directory.resolve("source.zip").toString()); run.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(run.getArtifactRef()))));
        run.setInventoryVersion("inventory/2"); run.setExtractorVersion("php-authz/1"); run.setFactsDigest("facts"); run.setPolicyDigest("policy"); run.setConfigDigest("config");
        run.setModelFingerprint("scripted"); run.setPromptDigest("prompt"); run.setSkillDigest("skills"); run.setToolsetDigest("tools"); run.setEvaluationMode("mock"); fixture.context = run;
        fixture.facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", run.getArtifactSha256(), true));
        fixture.entries = new ArrayList<EntryVariant>();
        for (EntryRecord entry : FactsRouteEntryNormalizer.normalize(rows(result.getCallGraph(), "routes"), rows(result.getCallGraph(), "nodes"), "php", "LARAVEL")) fixture.entries.add(EntryVariant.from(3L, entry));
        return fixture;
    }
    private List<AuditPlanUnit> plan(Fixture fixture, ProjectArchiveSession session, Set<String> debts) { return AuditPhpAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, debts); }
    private AuditScopeDefinition scope(Fixture fixture, ProjectArchiveSession session) {
        Set<String> debts = new TreeSet<String>(); List<AuditPlanUnit> units = plan(fixture, session, debts); assertFalse(units.isEmpty(), debts.toString()); return units.get(0).getScopeDefinition();
    }
    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext result = new AssessmentValidator.ValidationContext(); result.setScope(scope.unitKey()); AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim();
        claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects"); result.getRequiredClaims().add(claim); return result;
    }
    private class Fixture {
        Path directory; Map<String, Object> facts; AuditRunContext context; List<EntryVariant> entries;
        ProjectArchiveSession open() throws Exception { return ProjectArchiveSession.openSnapshot(context, null, SourceMethodBoundary.fromSnapshotFacts(facts, context.getArtifactSha256())); }
    }
    private Map<String, Object> map(Object raw) { return (Map<String, Object>) raw; }
    private List<Map<String, Object>> rows(Map<String, Object> raw, String name) { return (List<Map<String, Object>>) raw.get(name); }
}
