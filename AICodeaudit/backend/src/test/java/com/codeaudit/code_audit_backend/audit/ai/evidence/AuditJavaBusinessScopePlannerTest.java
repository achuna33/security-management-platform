package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.AnalysisResult;
import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.stream.Collectors;
import java.util.zip.ZipFile;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named = "authz.java.singleton.fixtureDir", matches = ".+")
class AuditJavaBusinessScopePlannerTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void actualSingleUnicodeAndDownstreamOperationsRemainExecutableWithCompleteSourceObligations() throws Exception {
        for (String variant : Arrays.asList("single", "unicode-receiver", "downstream")) {
            Path directory = fixture(variant); AuditRunContext context = context(directory);
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
                List<EntryVariant> entries = entries(directory); assertEquals(1, entries.size());
                List<AuditScopeDefinition> scopes = entityScopes(AuditFlowScopePlanner.plan(context, session, entries, facts(directory, context)));
                assertEquals(1, scopes.size(), variant); AuditScopeDefinition scope = restore(scopes.get(0));
                assertTrue(AuditJavaBusinessScopePlanner.executableDiscovery(scope), variant + scope.getDiscoveryDebts());
                assertEquals(entries.get(0).getEntryKey(), scope.getEntryKeys().get(0));
                assertEquals(1, scope.getObservations().stream().filter(row -> AuditJavaBusinessScopePlanner.KIND.equals(row.get("kind"))).count());
                AssessmentValidator.ValidationContext validation = validation(scope);
                AuditClaimSourceRequirements.bind(validation, entries, scope, session);
                assertEquals("downstream".equals(variant) ? 4 : 3, validation.getSourceRequirements().size(), variant + validation.getSourceRequirements());
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())), variant);
                if ("single".equals(variant)) assertTrue(scope.getObservations().stream().anyMatch(row -> row.containsKey("predicateRelations")));
                if ("unicode-receiver".equals(variant)) assertEquals(1, scope.getObservations().size());
                if ("downstream".equals(variant)) assertEquals(1, scope.getCallBindings().size());
                mapper.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("server-scopes.json").toFile(), scopes);
            }
        }
    }

    @Test
    void sixtyActualWorkerOperationsAreNotLimitedByFiftyLexicalResources() throws Exception {
        Path directory = fixture("sixty-resources"); AuditRunContext context = context(directory);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            List<EntryVariant> entries = entries(directory); assertEquals(60, entries.size());
            List<AuditPlanUnit> units = AuditFlowScopePlanner.plan(context, session, entries, facts(directory, context));
            List<AuditScopeDefinition> scopes = entityScopes(units); assertEquals(5, scopes.size());
            assertEquals(60, scopes.stream().mapToInt(scope -> scope.getEntryKeys().size()).sum());
            assertEquals(entries.stream().map(EntryVariant::getEntryKey).collect(Collectors.toSet()),
                    scopes.stream().flatMap(scope -> scope.getEntryKeys().stream()).collect(Collectors.toSet()));
            assertEquals(60, scopes.stream().flatMap(scope -> scope.getObservations().stream()).filter(row -> AuditJavaBusinessScopePlanner.KIND.equals(row.get("kind"))).count());
            assertTrue(units.stream().map(AuditPlanUnit::getScopeDefinition).flatMap(scope -> scope.getDiscoveryDebts().stream())
                    .anyMatch(reason -> reason.startsWith("FLOW_RESOURCE_LIMIT:")));
            for (AuditScopeDefinition scope : scopes) {
                assertEquals("FLOW", scope.getKind()); restore(scope);
                AssessmentValidator.ValidationContext validation = validation(scope);
                AuditClaimSourceRequirements.bind(validation, entries, scope, session);
                assertTrue(validation.getSourceRequirements().values().stream().allMatch(target -> "RESOLVED".equals(target.getResolution())));
            }
            mapper.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("server-scopes.json").toFile(), scopes);
        }
    }

    @Test
    void thirteenActualMountsRetainTheirSingletonTailAndCrossShardDebt() throws Exception {
        Path directory = fixture("thirteen-mounts"); AuditRunContext context = context(directory);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            List<EntryVariant> entries = entries(directory); assertEquals(13, entries.size());
            List<AuditScopeDefinition> scopes = entityScopes(AuditFlowScopePlanner.plan(context, session, entries, facts(directory, context)));
            assertEquals(2, scopes.size()); assertEquals(13, scopes.stream().mapToInt(scope -> scope.getEntryKeys().size()).sum());
            AuditScopeDefinition tail = scopes.stream().filter(scope -> scope.getEntryKeys().size() == 1).findFirst().get();
            assertTrue(AuditJavaBusinessScopePlanner.executableDiscovery(restore(tail)));
            assertTrue(tail.getDiscoveryDebts().contains("FLOW_SINGLETON_SHARD_RELATIONSHIPS_UNRESOLVED"));
            assertTrue(scopes.stream().allMatch(scope -> scope.getDiscoveryDebts().contains("FLOW_CROSS_SHARD_RELATIONSHIPS:13")));
            assertEquals(13, scopes.stream().flatMap(scope -> scope.getObservations().stream()).filter(row -> AuditJavaBusinessScopePlanner.KIND.equals(row.get("kind"))).count());
            mapper.writerWithDefaultPrettyPrinter().writeValue(directory.resolve("server-scopes.json").toFile(), scopes);
        }
    }

    @Test
    void sharedLegacyEntryInstancesDoNotOverwriteDifferentFrozenMountOwners() throws Exception {
        Path directory = fixture("single"); AuditRunContext context = context(directory);
        List<EntryVariant> original = entries(directory); EntryRecord shared = original.get(0).getLegacyEntry();
        shared.setRoute("/first"); EntryVariant first = EntryVariant.from(3L, shared);
        shared.setRoute("/second"); EntryVariant second = EntryVariant.from(3L, shared);
        assertSame(first.getLegacyEntry(), second.getLegacyEntry()); assertNotEquals(first.getEntryKey(), second.getEntryKey());
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            List<AuditScopeDefinition> scopes = entityScopes(AuditFlowScopePlanner.plan(context, session, Arrays.asList(first, second), facts(directory, context)));
            assertEquals(1, scopes.size()); AuditScopeDefinition scope = scopes.get(0); assertEquals("FLOW", scope.getKind());
            assertEquals(new HashSet<String>(Arrays.asList(first.getEntryKey(), second.getEntryKey())), new HashSet<String>(scope.getEntryKeys()));
            assertEquals(2, scope.getObservations().stream().filter(row -> AuditJavaBusinessScopePlanner.KIND.equals(row.get("kind"))).count());
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void invalidDiscoveryMarkersOrResourceOwnershipCannotEnableExecution() throws Exception {
        Path directory = fixture("single"); AuditRunContext context = context(directory);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition original = entityScopes(AuditFlowScopePlanner.plan(context, session, entries(directory), facts(directory, context))).get(0);
            for (String mutation : Arrays.asList("VERSION", "MISSING_VERSION", "OWNER", "RESOURCE", "OPERATION_RESOURCE", "NO_DEBT", "EMPTY", "TEXT_ONLY", "FOREIGN_KIND")) {
                AuditScopeDefinition scope = restore(original);
                Map<String, Object> observation = scope.getObservations().stream().filter(row -> AuditJavaBusinessScopePlanner.KIND.equals(row.get("kind"))).findFirst().get();
                if ("VERSION".equals(mutation)) observation.put("javaBusinessScopeVersion", "java-business-scope-planner/999");
                if ("MISSING_VERSION".equals(mutation)) observation.remove("javaBusinessScopeVersion");
                if ("OWNER".equals(mutation)) observation.put("entryKey", "other");
                if ("RESOURCE".equals(mutation)) scope.setResourceCandidate("entity-candidate:other");
                if ("OPERATION_RESOURCE".equals(mutation)) ((Map<String, Object>) observation.get("operation")).put("resourceId", "other");
                if ("NO_DEBT".equals(mutation)) scope.getDiscoveryDebts().remove(AuditJavaBusinessScopePlanner.SINGLE_ENTRY_DEBT);
                if ("EMPTY".equals(mutation)) scope.getObservations().clear();
                if ("TEXT_ONLY".equals(mutation)) scope.getObservations().remove(observation);
                if ("FOREIGN_KIND".equals(mutation)) observation.put("kind", "SOURCE_BOUND_PRISMA_OPERATION");
                assertFalse(AuditJavaBusinessScopePlanner.executableDiscovery(scope), mutation);
            }
            AuditScopeDefinition malformed = restore(original); malformed.setEntryKeys(null);
            assertFalse(AuditFlowScopePlanner.executableDiscovery(malformed));
            malformed = restore(original); malformed.setObservations(Collections.singletonList(null));
            assertFalse(AuditFlowScopePlanner.executableDiscovery(malformed));
            malformed = restore(original); malformed.setObservations(null);
            assertFalse(AuditFlowScopePlanner.executableDiscovery(malformed));
        }
    }

    private List<AuditScopeDefinition> entityScopes(List<AuditPlanUnit> units) {
        return units.stream().map(AuditPlanUnit::getScopeDefinition).filter(scope -> scope.getResourceCandidate() != null
                && scope.getResourceCandidate().startsWith("entity-candidate:")).collect(Collectors.toList());
    }

    private AuditScopeDefinition restore(AuditScopeDefinition original) throws Exception {
        AuditScopeDefinition restored = mapper.readValue(mapper.writeValueAsBytes(original), AuditScopeDefinition.class);
        restored.validate(3L); assertEquals(original.unitKey(), restored.unitKey()); return restored;
    }

    private AssessmentValidator.ValidationContext validation(AuditScopeDefinition scope) {
        AssessmentValidator.ValidationContext validation = new AssessmentValidator.ValidationContext(); validation.setScope(scope.unitKey());
        AuditUnitAssessment.Claim claim = new AuditUnitAssessment.Claim(); claim.setClaimId("relation"); claim.setSubjectRef("flow-execution-subjects");
        validation.getRequiredClaims().add(claim); return validation;
    }

    private Map<String, Object> facts(Path directory, AuditRunContext context) throws Exception {
        AnalysisResult result = mapper.readValue(directory.resolve("worker-result.json").toFile(), AnalysisResult.class);
        Map<String, Object> facts = AuditWorkerFacts.combine(result.getCallGraph(), result.getBusinessRelationFacts());
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true)); return facts;
    }

    private List<EntryVariant> entries(Path directory) throws Exception {
        byte[] bytes;
        try (ZipFile archive = new ZipFile(directory.resolve("source.zip").toFile()); java.io.InputStream input = archive.getInputStream(archive.getEntry("Handler.java"))) {
            java.io.ByteArrayOutputStream output = new java.io.ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count); bytes = output.toByteArray();
        }
        List<EntryVariant> entries = new ArrayList<EntryVariant>();
        for (EntryRecord record : AnnotationRouteEntryExtractor.extract(new String(bytes, StandardCharsets.UTF_8), "Handler.java")) {
            record.setLanguage("java"); entries.add(EntryVariant.from(3L, record));
        }
        return entries;
    }

    private Path fixture(String variant) { return Paths.get(System.getProperty("authz.java.singleton.fixtureDir"), variant); }

    private AuditRunContext context(Path directory) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setSnapshotId(3L); context.setProjectId(7L);
        context.setArtifactRef(directory.resolve("source.zip").toString()); context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(directory.resolve("source.zip"))));
        context.setOwnerKind("ENTRY_PATROL"); context.setOwnerId(11L); context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2");
        context.setFactsDigest("facts"); context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools"); context.setEvaluationMode("mock"); return context;
    }
}
