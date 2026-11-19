package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.python.PythonFactMapper;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.file.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
class AuditPythonDiscoveryCoverageTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void allActualV5FixturesMatchTheirEnumeratedDomainWithoutAcquiringRuntimeProof() throws Exception {
        Path directory = Paths.get(System.getProperty("authz.python.discovery.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(21, variants.size());
        for (Path variant : variants) {
            Fixture fixture = fixture(variant.getFileName().toString());
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = coverage(fixture, session, python(fixture, session));
                assertEquals("MATCHED_IN_ENUMERATED_DOMAIN", report(scope).get("alignment"), variant.toString());
                assertFalse(AuditFlowScopePlanner.executableDiscovery(scope)); assertTrue(scope.getEntryKeys().isEmpty());
                assertTrue(scope.getDiscoveryDebts().stream().anyMatch(debt -> debt.contains("NOT_COMPLETE_DEPLOYMENT")));
                assertTrue(AuditPythonDiscoveryCoverage.requirements(scope, fixture.context, fixture.facts, fixture.entries, session).stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("discovery-coverage-scope.json").toFile(), scope);
            }
        }
    }

    @Test
    void deletingAnEntireRouteRetainsIndependentExpectedCountsAndAnExecutableInvestigation() throws Exception {
        Fixture fixture = fixture("router-only-two-applications"); businessRows(fixture, "routes").remove(0); fixture.bindDigest();
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = coverage(fixture, session, python(fixture, session));
            assertEquals("GAPS", report(scope).get("alignment")); assertTrue(AuditFlowScopePlanner.executableDiscovery(scope));
            assertEquals(2, map(report(scope).get("counts")).get("expectedRoutes"));
            assertEquals(1, differences(scope, "missingReportedRoutes").size()); assertEquals(1, differences(scope, "missingPlannedOperationBindings").size());
            assertTrue(AuditPythonDiscoveryCoverage.requirements(scope, fixture.context, fixture.facts, fixture.entries, session).stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
        }
    }

    @Test
    void deletingAllRoutesAndAllOperationsDoesNotEraseTheSourceDomain() throws Exception {
        for (String field : Arrays.asList("routes", "operations")) {
            Fixture fixture = fixture("router-only-cross-file"); businessRows(fixture, field).clear(); fixture.bindDigest();
            try (ProjectArchiveSession session = fixture.open()) {
                AuditScopeDefinition scope = coverage(fixture, session, python(fixture, session));
                assertEquals("GAPS", report(scope).get("alignment")); assertTrue(AuditFlowScopePlanner.executableDiscovery(scope));
                assertEquals(1, map(report(scope).get("counts")).get("expectedOperationCandidates"));
                assertFalse(differences(scope, field.equals("routes") ? "missingReportedRoutes" : "missingReportedOperationCandidates").isEmpty());
            }
        }
    }

    @Test
    void deletingAllFactsAndAllEntriesStillCreatesAZeroHttpSourceInvestigation() throws Exception {
        Fixture fixture = fixture("router-only-cross-file"); fixture.facts.clear(); fixture.entries.clear(); fixture.bindDigest();
        try (ProjectArchiveSession session = fixture.open()) {
            List<AuditPlanUnit> units = AuditFlowScopePlanner.plan(fixture.context, session, fixture.entries, fixture.facts);
            AuditScopeDefinition scope = units.stream().map(AuditPlanUnit::getScopeDefinition).filter(AuditPythonDiscoveryCoverage::recognizes).findFirst().get();
            assertEquals("UNKNOWN", report(scope).get("alignment")); assertEquals("MISSING", report(scope).get("factsState"));
            assertTrue(AuditFlowScopePlanner.executableDiscovery(scope)); assertTrue(scope.getEntryKeys().isEmpty());
            assertEquals(1, differences(scope, "missingInventoryRoutes").size());
            assertTrue(AuditPythonDiscoveryCoverage.requirements(scope, fixture.context, fixture.facts, fixture.entries, session).stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
        }
    }

    @Test
    void equalCountsCannotHideARewrittenRouteOrDuplicateCandidate() throws Exception {
        Fixture fixture = fixture("router-only-two-applications");
        List<Map<String, Object>> routes = businessRows(fixture, "routes"); routes.set(1, mapper.convertValue(routes.get(0), Map.class)); fixture.bindDigest();
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = coverage(fixture, session, python(fixture, session));
            assertEquals("GAPS", report(scope).get("alignment"));
            assertEquals(1, differences(scope, "missingReportedRoutes").size()); assertEquals(1, differences(scope, "unexpectedReportedRoutes").size());
        }
    }

    @Test
    void missingInventoryAndMissingPlanAreReportedInDifferentUnits() throws Exception {
        Fixture fixture = fixture("router-only-cross-file");
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition noPlan = coverage(fixture, session, Collections.emptyList());
            assertEquals(1, differences(noPlan, "missingPlannedOperationBindings").size()); assertTrue(differences(noPlan, "missingInventoryRoutes").isEmpty());
            fixture.entries.clear(); AuditScopeDefinition noInventory = coverage(fixture, session, Collections.emptyList());
            assertEquals(1, differences(noInventory, "missingInventoryRoutes").size());
            assertEquals(0, map(report(noInventory).get("counts")).get("inventoryBindings"));
        }
    }

    @Test
    void reportRewritingDigestChangesAndMissingAuthoritativeFactsCannotAcquireSourceQualification() throws Exception {
        Fixture fixture = fixture("router-only-cross-file"); businessRows(fixture, "operations").clear(); fixture.bindDigest();
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition original = coverage(fixture, session, python(fixture, session));
            for (String mutation : Arrays.asList("COUNTS", "DIFFERENCES", "ALIGNMENT", "SOURCES", "DEBTS", "VERSION", "FACTS")) {
                AuditScopeDefinition scope = mapper.readValue(mapper.writeValueAsBytes(original), AuditScopeDefinition.class);
                if (mutation.equals("COUNTS")) map(report(scope).get("counts")).put("expectedOperationCandidates", 0);
                if (mutation.equals("DIFFERENCES")) map(report(scope).get("differences")).clear();
                if (mutation.equals("ALIGNMENT")) report(scope).put("alignment", "MATCHED_IN_ENUMERATED_DOMAIN");
                if (mutation.equals("SOURCES")) map(report(scope).get("sourceIndex")).put("readableModuleSources", Collections.emptyList());
                if (mutation.equals("DEBTS")) scope.getDiscoveryDebts().clear();
                if (mutation.equals("VERSION")) scope.getObservations().get(0).put("sourceContract", "python-frozen-discovery-coverage/0");
                List<SourceEvidenceRequirement> targets = AuditPythonDiscoveryCoverage.requirements(scope, fixture.context, mutation.equals("FACTS") ? null : fixture.facts, fixture.entries, session);
                assertEquals(1, targets.size(), mutation); assertEquals("PY_AUTHZ_DISCOVERY_REPORT_OR_SOURCE_INVALID", targets.get(0).getReasonCode(), mutation);
            }
        }
    }

    @Test
    void sourceObligationsSurviveJsonRecoveryAndAreSharedAcrossAllInvestigationClaims() throws Exception {
        Fixture fixture = fixture("router-only-unmounted"); businessRows(fixture, "operations").clear(); fixture.bindDigest();
        try (ProjectArchiveSession session = fixture.open()) {
            AuditScopeDefinition scope = coverage(fixture, session, python(fixture, session));
            scope = mapper.readValue(mapper.writeValueAsBytes(scope), AuditScopeDefinition.class);
            AssessmentValidator.ValidationContext validation = new AssessmentValidator.ValidationContext(); validation.setRunContext(fixture.context);
            AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("discovery"); claim.setSubjectRef("flow-execution-subjects"); validation.getRequiredClaims().add(claim);
            AuditClaimSourceRequirements.bind(validation, fixture.entries, scope, session, fixture.facts);
            assertEquals(4, validation.getSourceRequirements().size());
            assertEquals(4, validation.getClaimSourceRequirements().get("discovery").size());
            assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution()) && "DECLARATION".equals(target.getRangeKind())));
        }
    }

    @Test
    void selfReportedLegacyVersionCannotDisableNewSourceDiscoveryOrUpgradeLegacyEvidence() throws Exception {
        Fixture fixture = fixture("router-only-cross-file"); Map<String, Object> business = map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS));
        business.put("schemaVersion", PythonAuthorizationFacts.SCHEMA_V4); business.put("adapterVersion", PythonAuthorizationFacts.ADAPTER_V4);
        for (Map<String, Object> route : businessRows(fixture, "routes")) route.remove("assemblyBinding"); fixture.bindDigest();
        try (ProjectArchiveSession session = fixture.open()) {
            List<AuditPlanUnit> planned = python(fixture, session);
            AuditScopeDefinition scope = coverage(fixture, session, planned);
            assertEquals("UNKNOWN", report(scope).get("alignment"));
            assertEquals("CONTRACT_UNRESOLVED", report(scope).get("factsState"));
            assertNull(map(report(scope).get("counts")).get("reportedRoutes"));
            assertNull(map(report(scope).get("differences")).get("missingReportedRoutes"));
            assertTrue(((Number) map(report(scope).get("counts")).get("expectedRoutes")).intValue() > 0);
            assertTrue(AuditFlowScopePlanner.executableDiscovery(scope));
            assertTrue(scope.getEntryKeys().isEmpty());
            assertTrue(AuditPythonDiscoveryCoverage.requirements(scope, fixture.context, fixture.facts, fixture.entries, session)
                    .stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            assertTrue(planned.stream().noneMatch(unit -> AuditPythonDiscoveryCoverage.recognizes(unit.getScopeDefinition())));
        }
    }

    @Test
    void bindingDetailLimitsPreserveCountsWithoutClaimingCompleteComparison() throws Exception {
        Fixture fixture = fixture("router-only-cross-file");
        try (ProjectArchiveSession session = fixture.open()) {
            Map<String, Object> index = new AuditPythonDiscoveryIndex().check(session);
            Map<String, Object> report = reportFor(fixture, index, repeatedBindings(fixture, 513, 0));
            assertEquals("UNKNOWN", report.get("alignment")); assertEquals("COVERAGE_OPERATION_BINDING_LIMIT", report.get("reasonCode"));
            assertEquals(true, report.get("comparisonDetailsPartial"));
            assertEquals(513, map(report.get("counts")).get("plannedOperationBindings"));
            assertEquals(512, ((List<?>) report.get("plannedOperationBindings")).size());
        }
    }

    @Test
    void byteLimitsOmitComparisonDetailsButRetainSourceObligationsAndActualCounts() throws Exception {
        Fixture fixture = fixture("router-only-cross-file");
        try (ProjectArchiveSession session = fixture.open()) {
            Map<String, Object> index = new AuditPythonDiscoveryIndex().check(session);
            Map<String, Object> report = reportFor(fixture, index, repeatedBindings(fixture, 512, 4096));
            assertEquals("UNKNOWN", report.get("alignment")); assertEquals("COVERAGE_REPORT_BYTES_LIMIT", report.get("reasonCode"));
            assertEquals(true, report.get("comparisonDetailsOmitted")); assertFalse(report.containsKey("differences"));
            assertFalse(report.containsKey("plannedOperationBindings"));
            assertEquals(512, map(report.get("counts")).get("plannedOperationBindings"));
            assertEquals(index.get("readableModuleSources"), map(report.get("sourceIndex")).get("readableModuleSources"));
            assertTrue(mapper.writeValueAsBytes(report).length < 1048576);
        }
    }

    @Test
    void failedEnumerationDoesNotTurnUnknownExpectedDenominatorsIntoZero() throws Exception {
        Fixture fixture = fixture("router-only-cross-file");
        Map<String, Object> index = new TreeMap<String, Object>(); index.put("status", "UNRESOLVED"); index.put("reasonCode", "AST_RUNTIME_TIMEOUT");
        Map<String, Object> report = reportFor(fixture, index, Collections.emptyList());
        assertEquals("UNKNOWN", report.get("alignment"));
        for (String count : Arrays.asList("expectedRoutes", "expectedOperationCandidates", "expectedOperationBindings"))
            assertNull(map(report.get("counts")).get(count), count);
        assertTrue(map(report.get("differences")).values().stream().allMatch(Objects::isNull));
    }

    private List<AuditPlanUnit> repeatedBindings(Fixture fixture, int count, int paddingSize) {
        Map<String, Object> rawRoute = new TreeMap<String, Object>(businessRows(fixture, "routes").get(0));
        if (paddingSize == 0) rawRoute.clear();
        if (paddingSize > 0) rawRoute.put("assemblyBinding", Collections.singletonMap("padding", String.join("", Collections.nCopies(paddingSize, "x"))));
        Map<String, Object> observation = new TreeMap<String, Object>(); observation.put("kind", AuditPythonAuthorizationPlanner.KIND);
        observation.put("entryKey", fixture.entries.get(0).getEntryKey()); observation.put("pythonRoute", rawRoute);
        observation.put("pythonOperation", paddingSize == 0 ? Collections.emptyMap() : businessRows(fixture, "operations").get(0));
        AuditScopeDefinition scope = new AuditScopeDefinition(); scope.getObservations().addAll(Collections.nCopies(count, observation));
        AuditPlanUnit unit = AuditPlanUnit.of("synthetic-budget-test", com.codeaudit.code_audit_backend.analysis.plan.AuditPlanOrigin.BUSINESS_FLOW, 1.0, Collections.emptyList());
        unit.setScopeDefinition(scope); return Collections.singletonList(unit);
    }

    private Map<String, Object> reportFor(Fixture fixture, Map<String, Object> index, List<AuditPlanUnit> planned) {
        return org.springframework.test.util.ReflectionTestUtils.invokeMethod(AuditPythonDiscoveryCoverage.class, "report", fixture.context, fixture.facts, index, fixture.entries, planned);
    }

    private List<AuditPlanUnit> python(Fixture fixture, ProjectArchiveSession session) { return AuditPythonAuthorizationPlanner.plan(fixture.context, fixture.facts, session, fixture.entries, new TreeSet<String>()); }
    private AuditScopeDefinition coverage(Fixture fixture, ProjectArchiveSession session, List<AuditPlanUnit> planned) { return AuditPythonDiscoveryCoverage.plan(fixture.context, fixture.facts, session, fixture.entries, planned).get(0).getScopeDefinition(); }
    private Map<String, Object> report(AuditScopeDefinition scope) { return map(scope.getObservations().get(0).get("coverage")); }
    private List<?> differences(AuditScopeDefinition scope, String name) { return (List<?>) map(report(scope).get("differences")).get(name); }
    @SuppressWarnings("unchecked") private Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
    @SuppressWarnings("unchecked") private List<Map<String, Object>> businessRows(Fixture fixture, String name) { return (List<Map<String, Object>>) map(fixture.facts.get(AuditWorkerFacts.BUSINESS_FACTS)).get(name); }

    private Fixture fixture(String variant) throws Exception {
        Fixture fixture = new Fixture(); Path directory = Paths.get(System.getProperty("authz.python.discovery.fixtureDir"), variant);
        Map<String, Object> envelope = mapper.readValue(directory.resolve("worker-result.json").toFile(), Map.class);
        Map<String, Object> worker = PythonFactMapper.extractFacts(envelope); AnalysisResult result = PythonFactMapper.toResult("actual-python", worker);
        fixture.facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        fixture.context = new AuditRunContext(); fixture.context.setSnapshotId(3L); fixture.context.setProjectId(7L); fixture.context.setArtifactRef(directory.resolve("source.zip").toString());
        fixture.context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(directory.resolve("source.zip"))));
        fixture.context.setOwnerKind("ENTRY_PATROL"); fixture.context.setOwnerId(11L); fixture.context.setInventoryVersion("inventory/2"); fixture.context.setExtractorVersion("python-authz/1");
        fixture.context.setPolicyDigest("policy"); fixture.context.setConfigDigest("config"); fixture.context.setModelFingerprint("scripted"); fixture.context.setPromptDigest("prompt");
        fixture.context.setSkillDigest("skills"); fixture.context.setToolsetDigest("tools"); fixture.context.setEvaluationMode("mock");
        for (EntryRecord entry : FactsRouteEntryNormalizer.normalize((List<Map<String, Object>>) worker.get("routes"), (List<Map<String, Object>>) worker.get("symbols"), "python", "FASTAPI")) fixture.entries.add(EntryVariant.from(3L, entry));
        fixture.bindDigest(); return fixture;
    }

    private class Fixture {
        Map<String, Object> facts; AuditRunContext context; List<EntryVariant> entries = new ArrayList<EntryVariant>();
        void bindDigest() { facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)); context.setFactsDigest(AuditRunContext.digest(facts)); }
        ProjectArchiveSession open() throws Exception { return ProjectArchiveSession.openSnapshot(context, null, SourceMethodBoundary.fromSnapshotFacts(facts, context.getArtifactSha256())); }
    }
}
