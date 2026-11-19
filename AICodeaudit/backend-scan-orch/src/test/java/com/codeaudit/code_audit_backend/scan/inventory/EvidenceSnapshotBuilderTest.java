package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.repository.AuditEvidenceSnapshotRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.any;

class EvidenceSnapshotBuilderTest {
    @TempDir
    Path temporary;
    AuditEvidenceSnapshotRepository repository;
    EvidenceSnapshotBuilder builder;
    ObjectMapper mapper = new ObjectMapper();

    @BeforeEach
    void setup() {
        repository = mock(AuditEvidenceSnapshotRepository.class);
        builder = new EvidenceSnapshotBuilder(repository, mapper, temporary.resolve("snapshots").toString());
        when(repository.saveAndFlush(any(AuditEvidenceSnapshot.class))).thenAnswer(invocation -> {
            AuditEvidenceSnapshot snapshot = invocation.getArgument(0);
            if (snapshot.getId() == null) {
                snapshot.setId(31L);
            }
            return snapshot;
        });
    }

    @Test
    void freezesBytesAndRejectsMismatchedWorkerArtifact() throws Exception {
        Path input = archive("app.zip", "src/Orders.java", "class Orders {}");
        String expected = SourceEvidenceBundle.sha256(Files.readAllBytes(input));
        EvidenceSnapshotBuilder.FrozenArtifact frozen = builder.freeze(7L, input, expected);
        assertEquals(expected, frozen.getSha256());
        assertTrue(frozen.isWorkerArtifactBound());
        assertEquals("src/Orders.java", frozen.getManifest().get(0).getFile());
        Files.write(input, "replaced".getBytes(StandardCharsets.UTF_8));
        try (ZipFile zip = new ZipFile(frozen.getArtifactPath().toFile())) {
            assertNotNull(zip.getEntry("src/Orders.java"));
        }
        Path other = archive("other.zip", "src/Orders.java", "class Changed {}");
        assertThrows(IOException.class, () -> builder.freeze(7L, other, expected));
    }

    @Test
    void canonicalDirectoryArchiveIsStableAndSymlinksAreRejected() throws Exception {
        Path directory = Files.createDirectories(temporary.resolve("source/src"));
        Files.write(directory.resolve("a.py"), "def run(): pass".getBytes(StandardCharsets.UTF_8));
        EvidenceSnapshotBuilder.FrozenArtifact first = builder.freeze(7L, directory.getParent(), null);
        EvidenceSnapshotBuilder.FrozenArtifact second = builder.freeze(7L, directory.getParent(), null);
        assertEquals(first.getSha256(), second.getSha256());
        assertEquals("src/a.py", first.getManifest().get(0).getFile());
        Files.createSymbolicLink(directory.resolve("escape.py"), temporary.resolve("outside.py"));
        assertThrows(IOException.class, () -> builder.freeze(7L, directory.getParent(), null));
    }

    @Test
    void unsafeArchivePathsAreNotPublished() throws Exception {
        Path input = archive("bad.zip", "../outside.py", "x");
        assertThrows(IOException.class, () -> builder.freeze(7L, input, null));
        verify(repository, never()).saveAndFlush(any());
    }

    @Test
    void variantIdentityPreservesMethodsPathsMountsAndControlScopes() {
        EntryRecord base = entry("/Orders", "GET");
        String original = EntryVariant.from(31L, base).getEntryKey();
        assertNotEquals(original, EntryVariant.from(32L, base).getEntryKey());
        base.setHttpMethod("HEAD");
        assertNotEquals(original, EntryVariant.from(31L, base).getEntryKey());
        base.setHttpMethod("GET");
        base.setRoute("/orders");
        assertNotEquals(original, EntryVariant.from(31L, base).getEntryKey());
        base.setRoute("/Orders");
        base.getMountChain().add(Collections.<String, Object>singletonMap("prefix", "/public"));
        assertNotEquals(original, EntryVariant.from(31L, base).getEntryKey());
        base.getMountChain().clear();
        base.getControlBindings().add(Collections.<String, Object>singletonMap("status", "EXCLUDED"));
        assertNotEquals(original, EntryVariant.from(31L, base).getEntryKey());
    }

    @Test
    void persistsMultipleVariantsAndUnknownLocationAsDebt() throws Exception {
        Path input = archive("app.zip", "src/Orders.java", "class Orders {}");
        EvidenceSnapshotBuilder.FrozenArtifact frozen = builder.freeze(7L, input, null);
        EntryRecord unresolved = entry("/public/orders", "POST");
        unresolved.setFilePath(null);
        unresolved.setLine(0);
        AuditEvidenceSnapshot snapshot = builder.publish(frozen, 2L,
                Collections.<String, Object>singletonMap("routes", Collections.emptyList()),
                Arrays.asList(entry("/orders", "GET"), entry("/orders", "GET"), unresolved),
                Collections.emptyList());
        assertEquals("READY", snapshot.getState());
        assertEquals("PARTIAL", snapshot.getInventoryCompleteness());
        assertEquals(2, mapper.readTree(snapshot.getEntriesJson()).size());
        assertTrue(snapshot.getDebtsJson().contains("UNRESOLVED_LOCATION"));
        assertTrue(snapshot.getDebtsJson().contains("WORKER_ARTIFACT_BINDING_UNKNOWN"));
        assertEquals(7L, snapshot.getProjectId());
    }

    @Test
    void rejectsCrossProjectAndCorruptedSnapshotReads() throws Exception {
        Path input = archive("app.zip", "a.py", "print('hi')");
        EvidenceSnapshotBuilder.FrozenArtifact frozen = builder.freeze(7L, input, null);
        AuditEvidenceSnapshot snapshot = builder.publish(frozen, 2L, null,
                Collections.singletonList(entry("/orders", "GET")), Collections.emptyList());
        when(repository.findByIdAndProjectIdAndState(31L, 7L, "READY")).thenReturn(Optional.of(snapshot));
        assertEquals(snapshot, builder.requireReady(7L, 31L));
        String originalFacts = snapshot.getFactsJson();
        snapshot.setFactsJson("{\"nodes\":[]}");
        assertThrows(IOException.class, () -> builder.requireReady(7L, 31L));
        snapshot.setFactsJson(originalFacts);
        when(repository.findByIdAndProjectIdAndState(31L, 8L, "READY")).thenReturn(Optional.empty());
        assertThrows(IllegalArgumentException.class, () -> builder.requireReady(8L, 31L));
        Files.write(frozen.getArtifactPath(), "corrupted".getBytes(StandardCharsets.UTF_8));
        assertThrows(IOException.class, () -> builder.requireReady(7L, 31L));
    }

    @Test
    void factsLimitPreservesArtifactBindingOmissionCountsAndDebtInsteadOfEmptyFacts() throws Exception {
        Path input = archive("large-facts.zip", "Orders.java", "class Orders {}");
        String sha = SourceEvidenceBundle.sha256(Files.readAllBytes(input));
        EvidenceSnapshotBuilder.FrozenArtifact frozen = builder.freeze(7L, input, sha);
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("nodes", Arrays.asList("one", "two")); facts.put("edges", Collections.emptyList());
        Map<String, Object> relations = new LinkedHashMap<String, Object>();
        relations.put("resources", Collections.singletonList("entity")); relations.put("values", Arrays.asList("first", "second"));
        relations.put("keyBindings", Collections.singletonList("binding")); facts.put("businessRelationFacts", relations);
        relations.put("predicates", Arrays.asList("condition-a", "condition-b"));
        relations.put("controlBindings", Collections.singletonList("control"));
        facts.put("oversized", new String(new char[16 * 1024 * 1024]).replace('\0', 'x'));
        AuditEvidenceSnapshot snapshot = builder.publish(frozen, 2L, facts,
                Collections.singletonList(entry("/orders", "GET")), Collections.emptyList());
        com.fasterxml.jackson.databind.JsonNode stored = mapper.readTree(snapshot.getFactsJson());
        assertEquals("WORKER_FACTS_LIMIT", stored.path("_omittedFacts").path("reason").asText());
        assertTrue(stored.path("_omittedFacts").path("originalFactsSha256").asText().matches("[0-9a-f]{64}"));
        assertTrue(stored.path("_omittedFacts").path("originalSerializedChars").asInt() > 16 * 1024 * 1024);
        assertEquals(sha, stored.path("_snapshotSourceBinding").get(1).asText());
        assertTrue(stored.path("_snapshotSourceBinding").get(2).asBoolean());
        assertEquals(2, stored.path("_omittedFactCounts").path("nodes").asInt());
        assertEquals(1, stored.path("_omittedFactCounts").path("business.resources").asInt());
        assertEquals(2, stored.path("_omittedFactCounts").path("business.values").asInt());
        assertEquals(1, stored.path("_omittedFactCounts").path("business.keyBindings").asInt());
        assertEquals(2, stored.path("_omittedFactCounts").path("business.predicates").asInt());
        assertEquals(1, stored.path("_omittedFactCounts").path("business.controlBindings").asInt());
        assertTrue(snapshot.getDebtsJson().contains("WORKER_FACTS_LIMIT"));
        assertFalse(stored.has("nodes")); assertFalse(stored.has("businessRelationFacts"));
        facts.put("oversized", new String(new char[16 * 1024 * 1024]).replace('\0', 'y'));
        AuditEvidenceSnapshot changed = builder.publish(frozen, 2L, facts,
                Collections.singletonList(entry("/orders", "GET")), Collections.emptyList());
        assertNotEquals(snapshot.getFactsDigest(), changed.getFactsDigest());
        assertNotEquals(snapshot.getSnapshotKey(), changed.getSnapshotKey());
    }

    private EntryRecord entry(String route, String method) {
        EntryRecord entry = new EntryRecord();
        entry.setLogicalId("src/Orders.java#load#2");
        entry.setFilePath("src/Orders.java");
        entry.setLine(2);
        entry.setMethodName("load");
        entry.setFramework("spring-mvc");
        entry.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
        entry.setRoute(route);
        entry.setHttpMethod(method);
        return entry;
    }

    private Path archive(String filename, String entry, String source) throws Exception {
        Path path = temporary.resolve(filename);
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(path))) {
            output.putNextEntry(new ZipEntry(entry));
            output.write(source.getBytes(StandardCharsets.UTF_8));
            output.closeEntry();
        }
        return path;
    }
}
