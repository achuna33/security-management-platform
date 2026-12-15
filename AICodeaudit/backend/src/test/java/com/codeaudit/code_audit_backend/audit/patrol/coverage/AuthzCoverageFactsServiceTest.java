package com.codeaudit.code_audit_backend.audit.patrol.coverage;

import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.audit.ai.evidence.AuditRunContext;
import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.audit.knowledge.ProjectKnowledgeService;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class AuthzCoverageFactsServiceTest {
    @TempDir Path directory;
    ObjectMapper mapper = new ObjectMapper();
    EvidenceSnapshotBuilder snapshots = mock(EvidenceSnapshotBuilder.class);
    AuthzCoverageFactsService service = new AuthzCoverageFactsService();
    AuditEvidenceSnapshot snapshot;
    List<EntryVariant> entries;

    @BeforeEach
    void setup() throws Exception {
        writeArchive("class Security { void setup() { registry.addInterceptor(control).addPathPatterns(\"/api/**\"); } }");
        entries = Arrays.asList(entry("app-a", "GET"), entry("app-b", "GET"), entry("app-a", "POST"));
        snapshot = new AuditEvidenceSnapshot(); snapshot.setId(3L); snapshot.setProjectId(7L); snapshot.setState("READY");
        snapshot.setArtifactRef(directory.resolve("source.zip").toString());
        snapshot.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(Paths.get(snapshot.getArtifactRef()))));
        snapshot.setFactsJson("{}"); snapshot.setFactsDigest(AuditRunContext.digest(Collections.emptyMap()));
        snapshot.setEntriesJson(mapper.writeValueAsString(entries));
        when(snapshots.requireReady(7L, 3L)).thenReturn(snapshot);
        ReflectionTestUtils.setField(service, "snapshots", snapshots);
        ReflectionTestUtils.setField(service, "factsInjectionEnabled", true);
    }

    @Test
    void disabledFeatureDoesNotInspectSourceOrSnapshot() {
        ReflectionTestUtils.setField(service, "factsInjectionEnabled", false);
        ProjectArchiveSession session = mock(ProjectArchiveSession.class);
        assertNull(service.observationsForEntries(7L, session, null));
        assertNull(service.factsForFile(7L, "Orders.java", session));
        verifyNoInteractions(session, snapshots);
    }

    @Test
    void sameFileHandlerAndUrlRetainAllApplicationAndMethodVariants() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            Map<String, Object> result = service.observationsForEntries(7L, session, keys());
            assertEquals(3, rows(result, "entries").size());
            assertEquals(3, result.get("selectedEntryCount"));
            Set<String> observed = new HashSet<String>();
            for (Map<String, Object> entry : rows(result, "entries")) {
                observed.add((String) entry.get("entryKey"));
                assertEquals("UNRESOLVED", entry.get("applicability"));
                assertEquals("UNRESOLVED", entry.get("effectiveness"));
                assertEquals("COVERED", entry.get("pathCandidate"));
            }
            assertEquals(new HashSet<String>(keys()), observed);
            Map<?, ?> binding = (Map<?, ?>) result.get("binding");
            assertEquals("FROZEN_SNAPSHOT", binding.get("kind"));
            assertEquals(3, binding.get("snapshotId"));
            assertEquals(snapshot.getArtifactSha256(), binding.get("artifactSha256"));
            String fileFacts = service.factsForFile(7L, "./Orders.java", session);
            for (String key : keys()) assertTrue(fileFacts.contains(key));
            assertFalse(fileFacts.contains("存在性与层级"));
        }
    }

    @Test
    void exactEntrySelectionDoesNotPromoteOtherApplications() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            Map<String, Object> result = service.observationsForEntries(7L, session, Collections.singleton(keys().get(1)));
            assertEquals(1, rows(result, "entries").size());
            assertEquals(keys().get(1), rows(result, "entries").get(0).get("entryKey"));
            Map<String, Object> missing = service.observationsForEntries(7L, session, Collections.singleton("missing"));
            assertEquals(1, missing.get("missingRequestedEntryCount"));
            assertTrue(((List<?>) missing.get("debts")).contains("REQUESTED_ENTRY_NOT_IN_SNAPSHOT"));
        }
    }

    @Test
    void unboundHitSessionStillReceivesSameSourceRegistrationsWithoutBorrowingLegacyEntries() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            String facts = service.factsForFile(7L, "Orders.java", session);
            assertTrue(facts.contains("SOURCE_ONLY")); assertTrue(facts.contains("ENTRY_SNAPSHOT_UNBOUND"));
            assertTrue(facts.contains("Security.java:L1"));
            Map<String, Object> result = service.observationsForEntries(7L, session, null);
            assertEquals(1, rows(result, "registrations").size()); assertTrue(rows(result, "entries").isEmpty());
            verifyNoInteractions(snapshots);
        }
    }

    @Test
    void cachedResultStillVerifiesReadyAndCannotBeMutatedByAConsumer() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            Map<String, Object> first = service.observationsForEntries(7L, session, keys());
            rows(first, "entries").get(0).put("applicability", "FORGED");
            Map<String, Object> second = service.observationsForEntries(7L, session, keys());
            assertEquals("UNRESOLVED", rows(second, "entries").get(0).get("applicability"));
            assertEquals(1, cache().size());
            verify(snapshots, times(2)).requireReady(7L, 3L);
            when(snapshots.requireReady(7L, 3L)).thenThrow(new java.io.IOException("not ready"));
            assertDebt(service.observationsForEntries(7L, session, keys()), "COVERAGE_SOURCE_UNAVAILABLE");
        }
    }

    @Test
    void sameUuidReplacementRejectsOldSessionEvenAfterCacheHit() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            service.observationsForEntries(7L, session, keys());
            writeArchive("class Security {}");
            assertDebt(service.observationsForEntries(7L, session, keys()), "COVERAGE_SOURCE_UNAVAILABLE");
        }
    }

    @Test
    void changedFactsOrVersionsCannotReplaceTheFrozenSessionBinding() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            service.observationsForEntries(7L, session, keys());
            snapshot.setFactsDigest("changed");
            assertDebt(service.observationsForEntries(7L, session, keys()), "COVERAGE_SNAPSHOT_SOURCE_CHANGED");
            snapshot.setFactsDigest(AuditRunContext.digest(Collections.emptyMap())); snapshot.setExtractorVersion("different");
            assertDebt(service.observationsForEntries(7L, session, keys()), "COVERAGE_SNAPSHOT_SOURCE_CHANGED");
        }
    }

    @Test
    void changedInventoryContentProducesAnotherCacheIdentityWithoutRekeyingEntries() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            service.observationsForEntries(7L, session, keys());
            snapshot.setEntriesJson(mapper.writeValueAsString(Collections.singletonList(entries.get(0))));
            Map<String, Object> result = service.observationsForEntries(7L, session, null);
            assertEquals(1, rows(result, "entries").size());
            assertEquals(entries.get(0).getEntryKey(), rows(result, "entries").get(0).get("entryKey"));
            assertEquals(2, cache().size());
        }
    }

    @Test
    void crossProjectMissingDependencyAndMalformedInventoryDoNotUseCachedFacts() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            service.observationsForEntries(7L, session, keys());
            assertDebt(service.observationsForEntries(8L, session, keys()), "COVERAGE_SNAPSHOT_BINDING_INVALID");
            snapshot.setEntriesJson("{}");
            assertDebt(service.observationsForEntries(7L, session, keys()), "COVERAGE_SOURCE_UNAVAILABLE");
            ReflectionTestUtils.setField(service, "snapshots", null);
            assertDebt(service.observationsForEntries(7L, session, keys()), "COVERAGE_SNAPSHOT_BINDING_INVALID");
        }
    }

    @Test
    void partialReadIsNotCachedAndLaterReadCanRecover() throws Exception {
        try (ProjectArchiveSession actual = ProjectArchiveSession.openSnapshot(context(), null)) {
            ProjectArchiveSession session = spy(actual);
            doReturn(null).doCallRealMethod().when(session).readEntryText("Security.java", 512 * 1024L);
            Map<String, Object> failed = service.observationsForEntries(7L, session, keys());
            assertEquals("PARTIAL", failed.get("extractionState")); assertTrue(cache().isEmpty());
            Map<String, Object> recovered = service.observationsForEntries(7L, session, keys());
            assertEquals("COMPLETE_BOUNDED_SCAN", recovered.get("extractionState"));
            assertEquals(1, rows(recovered, "registrations").size());
        }
    }

    @Test
    void boundedPresentationReportsEveryOmittedEntryRatherThanCollapsingByFile() throws Exception {
        List<EntryVariant> many = new ArrayList<EntryVariant>();
        for (int index = 0; index < 90; index++) many.add(entry("app-" + index, "GET"));
        snapshot.setEntriesJson(mapper.writeValueAsString(many));
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            Map<String, Object> result = service.observationsForEntries(7L, session, null);
            assertEquals(90, result.get("selectedEntryCount"));
            assertEquals(90, rows(result, "entries").size() + ((Number) result.get("omittedEntryCount")).intValue());
            assertEquals("PARTIAL", result.get("presentationState"));
            assertTrue(mapper.writeValueAsString(result).length() <= 16000);
        }
    }

    @Test
    void concurrentRequestsShareImmutableCacheAndRemainBoundToTheSameSnapshot() throws Exception {
        ExecutorService threads = Executors.newFixedThreadPool(6);
        try (ProjectArchiveSession actual = ProjectArchiveSession.openSnapshot(context(), null)) {
            ProjectArchiveSession session = spy(actual);
            List<Future<Map<String, Object>>> results = new ArrayList<Future<Map<String, Object>>>();
            for (int index = 0; index < 12; index++) results.add(threads.submit(() -> service.observationsForEntries(7L, session, keys())));
            for (Future<Map<String, Object>> result : results) assertEquals(3, rows(result.get(10, TimeUnit.SECONDS), "entries").size());
            assertEquals(1, cache().size());
            verify(session, times(1)).readEntryText("Security.java", 512 * 1024L);
        } finally { threads.shutdownNow(); }
    }

    @Test
    void invalidOrAmbiguousFindingPathCannotSelectAnotherSourceFile() throws Exception {
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            assertTrue(service.factsForFile(7L, "../Orders.java", session).contains("COVERAGE_SOURCE_PATH_INVALID"));
            assertTrue(service.factsForFile(7L, "/Orders.java", session).contains("COVERAGE_SOURCE_PATH_INVALID"));
            assertTrue(service.factsForFile(7L, null, session).contains("COVERAGE_SOURCE_PATH_INVALID"));
            assertTrue(service.factsForFile(7L, "other/Orders.java", session).contains("FINDING_ENTRY_ASSOCIATION_UNRESOLVED"));
        }
    }

    @Test
    void featureStateAndRuleVersionsParticipateInExecutionQualification() {
        String enabled = service.executionFingerprint();
        ReflectionTestUtils.setField(service, "factsInjectionEnabled", false);
        assertNotEquals(enabled, service.executionFingerprint());
    }

    @Test
    void newlyOpenedSameUuidUsesNewSourceWhileTheOldSessionRemainsInvalid() throws Exception {
        try (ProjectArchiveSession first = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            Map<String, Object> before = service.observationsForEntries(7L, first, null);
            writeArchive("class Security {}");
            try (ProjectArchiveSession second = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
                Map<String, Object> after = service.observationsForEntries(7L, second, null);
                assertNotEquals(((Map<?, ?>) before.get("binding")).get("artifactSha256"),
                        ((Map<?, ?>) after.get("binding")).get("artifactSha256"));
                assertTrue(rows(after, "registrations").isEmpty());
                assertDebt(service.observationsForEntries(7L, first, null), "COVERAGE_SOURCE_UNAVAILABLE");
            }
        }
    }

    @Test
    void deterministicSeedIsWrittenAfterTheCoverageComputationOncePerSource() throws Exception {
        ProjectKnowledgeService knowledge = mock(ProjectKnowledgeService.class);
        ReflectionTestUtils.setField(service, "projectKnowledgeService", knowledge);
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            Map<String, Object> first = service.observationsForEntries(7L, session, null);
            assertEquals("COMPLETE_BOUNDED_SCAN", first.get("extractionState"));
            // 种子来自这次计算的结果；命中缓存不再写
            service.observationsForEntries(7L, session, null);
            List<ProjectKnowledge> seeds = seeds(knowledge);
            assertEquals(1, seeds.size()); assertSeed(seeds.get(0), rows(first, "registrations").size());
        }
        // 制品变化后重新计算，种子随之重写（旧行此前已置 STALE，同键覆盖）；注册按行提取，两条注册各占一行
        writeArchive("class Security { void setup() {\n registry.addInterceptor(control).addPathPatterns(\"/api/**\");\n"
                + " registry.addInterceptor(other).addPathPatterns(\"/mapi/**\"); } }");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            Map<String, Object> second = service.observationsForEntries(7L, session, null);
            assertEquals("COMPLETE_BOUNDED_SCAN", second.get("extractionState"));
            List<ProjectKnowledge> seeds = seeds(knowledge);
            assertEquals(2, seeds.size()); assertSeed(seeds.get(1), rows(second, "registrations").size());
            assertEquals(2, rows(second, "registrations").size());
        }
    }

    @Test
    void deterministicSeedIsNotWrittenFromAPartialReadOrWithoutRegistrations() throws Exception {
        ProjectKnowledgeService knowledge = mock(ProjectKnowledgeService.class);
        ReflectionTestUtils.setField(service, "projectKnowledgeService", knowledge);
        try (ProjectArchiveSession actual = ProjectArchiveSession.openSnapshot(context(), null)) {
            ProjectArchiveSession session = spy(actual);
            doReturn(null).doCallRealMethod().when(session).readEntryText("Security.java", 512 * 1024L);
            assertEquals("PARTIAL", service.observationsForEntries(7L, session, keys()).get("extractionState"));
            assertTrue(seeds(knowledge).isEmpty());
            // 提取不完整时不写，读全之后补写
            assertEquals("COMPLETE_BOUNDED_SCAN", service.observationsForEntries(7L, session, keys()).get("extractionState"));
            assertEquals(1, seeds(knowledge).size());
        }
        // 没有提取到注册时不写：「0 条」不携带信息
        writeArchive("class Security {}");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            assertEquals("COMPLETE_BOUNDED_SCAN", service.observationsForEntries(7L, session, null).get("extractionState"));
            assertEquals(1, seeds(knowledge).size());
        }
    }

    private List<ProjectKnowledge> seeds(ProjectKnowledgeService knowledge) {
        ArgumentCaptor<ProjectKnowledge> captor = ArgumentCaptor.forClass(ProjectKnowledge.class);
        verify(knowledge, atLeast(0)).record(captor.capture()); return captor.getAllValues();
    }

    private void assertSeed(ProjectKnowledge seed, int registrations) {
        assertEquals(Long.valueOf(7L), seed.getProjectId()); assertEquals(ProjectKnowledge.Kind.AUTHZ_CONTROL, seed.getKind());
        assertEquals(ProjectKnowledge.Origin.DETERMINISTIC, seed.getOrigin()); assertEquals(AuthzCoverageFactsService.SEED_TITLE, seed.getTitle());
        assertNull(seed.getSourceFile()); assertNull(seed.getFileHash());
        assertTrue(seed.getContent().startsWith("制品内提取到鉴权控制注册 " + registrations + " 条"), seed.getContent());
    }

    @Test
    void cachedObservationMemoryHasBothCountAndTotalCharacterBounds() {
        String value = String.join("", Collections.nCopies(100000, "x"));
        for (int index = 0; index < 80; index++) ReflectionTestUtils.invokeMethod(service, "remember", "key-" + index, value);
        assertTrue(cache().size() <= 32);
        int total = 0; for (Object cached : cache().values()) total += cached.toString().length();
        assertTrue(total <= 2 * 1024 * 1024); assertFalse(cache().containsKey("key-0"));
        ReflectionTestUtils.invokeMethod(service, "remember", "too-large", value + value + value);
        assertFalse(cache().containsKey("too-large"));
        service.clearCache(); assertTrue(cache().isEmpty());
    }

    @Test
    void exhaustedComputationSlotsProduceDebtAndAreReusableAfterCapacityReturns() throws Exception {
        Semaphore slots = (Semaphore) ReflectionTestUtils.getField(service, "computationSlots");
        assertNotNull(slots); assertTrue(slots.tryAcquire(32));
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context(), null)) {
            assertDebt(service.observationsForEntries(7L, session, keys()), "COVERAGE_COMPUTE_LIMIT");
            assertTrue(cache().isEmpty()); slots.release(32);
            assertEquals(3, rows(service.observationsForEntries(7L, session, keys()), "entries").size());
            assertEquals(32, slots.availablePermits());
        } finally { if (slots.availablePermits() == 0) slots.release(32); }
    }

    private void writeArchive(String security) throws Exception {
        Map<String, String> files = new LinkedHashMap<String, String>();
        files.put("Orders.java", "class Orders { void read() {} }"); files.put("Security.java", security);
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            for (Map.Entry<String, String> file : files.entrySet()) {
                output.putNextEntry(new ZipEntry(file.getKey()));
                output.write(file.getValue().getBytes(StandardCharsets.UTF_8)); output.closeEntry();
            }
        }
    }

    private EntryVariant entry(String application, String method) {
        EntryRecord entry = new EntryRecord(); entry.setLogicalId("Orders#read"); entry.setFilePath("Orders.java");
        entry.setLine(1); entry.setRoute("/api/orders"); entry.setHttpMethod(method);
        entry.getTransportBinding().put("applicationRef", application);
        return EntryVariant.from(3L, entry);
    }

    private AuditRunContext context() {
        AuditRunContext context = new AuditRunContext(); context.setProjectId(7L); context.setSnapshotId(3L);
        context.setOwnerKind("TEST"); context.setOwnerId(1L); context.setArtifactRef(snapshot.getArtifactRef());
        context.setArtifactSha256(snapshot.getArtifactSha256()); context.setFactsDigest(snapshot.getFactsDigest());
        context.setInventoryVersion(snapshot.getInventoryVersion()); context.setExtractorVersion(snapshot.getExtractorVersion());
        context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools");
        context.setEvaluationMode("TEST"); return context;
    }

    private List<String> keys() {
        List<String> keys = new ArrayList<String>(); for (EntryVariant entry : entries) keys.add(entry.getEntryKey()); return keys;
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> rows(Map<String, Object> result, String field) {
        assertTrue(result.containsKey(field), result.toString()); return (List<Map<String, Object>>) result.get(field);
    }

    private Map<?, ?> cache() { return (Map<?, ?>) ReflectionTestUtils.getField(service, "cache"); }
    private void assertDebt(Map<String, Object> result, String reason) { assertTrue(((List<?>) result.get("debts")).contains(reason), result.toString()); }
}
