package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.audit.ai.evidence.SourceEvidenceBundle;
import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.codeaudit.code_audit_backend.repository.AuditEvidenceSnapshotRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.mockito.ArgumentMatchers.any;

class EntryInventorySnapshotIntegrationTest {
    @TempDir
    Path temporary;

    @Test
    @EnabledIfSystemProperty(named = "authz.python.discovery.fixtureDir", matches = ".+")
    void actualPythonV5EngineCollectionAndReadySnapshotPreserveAssemblyWhileLegacyRowsRemainLocationOnly() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        AuditEvidenceSnapshotRepository repository = mock(AuditEvidenceSnapshotRepository.class);
        Map<Long, AuditEvidenceSnapshot> saved = new LinkedHashMap<Long, AuditEvidenceSnapshot>();
        AtomicLong ids = new AtomicLong();
        when(repository.saveAndFlush(any(AuditEvidenceSnapshot.class))).thenAnswer(invocation -> {
            AuditEvidenceSnapshot snapshot = invocation.getArgument(0);
            if (snapshot.getId() == null) snapshot.setId(ids.incrementAndGet());
            saved.put(snapshot.getId(), snapshot); return snapshot;
        });
        when(repository.findByIdAndProjectIdAndState(anyLong(), eq(7L), eq("READY"))).thenAnswer(invocation -> Optional.ofNullable(saved.get(invocation.getArgument(0))));
        EvidenceSnapshotBuilder builder = new EvidenceSnapshotBuilder(repository, mapper, temporary.resolve("python-frozen").toString());
        org.springframework.jdbc.datasource.DriverManagerDataSource dataSource = new org.springframework.jdbc.datasource.DriverManagerDataSource(
                "jdbc:h2:mem:" + UUID.randomUUID() + ";MODE=MySQL;DB_CLOSE_DELAY=-1", "sa", "");
        JdbcTemplate jdbc = new JdbcTemplate(dataSource);
        EntryInventoryService inventory = new EntryInventoryService(jdbc, mapper);
        ReflectionTestUtils.setField(inventory, "enabled", true); ReflectionTestUtils.setField(inventory, "snapshotBuilder", builder); inventory.ensureSchema();
        Path root = Paths.get(System.getProperty("authz.python.discovery.fixtureDir"));
        List<Path> variants = new ArrayList<Path>();
        try (java.util.stream.Stream<Path> children = Files.list(root)) { children.filter(Files::isDirectory).sorted().forEach(variants::add); }
        assertEquals(21, variants.size());
        try {
            for (Path variant : variants) {
                Map<String, Object> envelope = mapper.readValue(variant.resolve("worker-result.json").toFile(), Map.class);
                com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient client = mock(com.codeaudit.code_audit_backend.analysis.worker.PythonAnalysisWorkerClient.class);
                when(client.remoteAvailable()).thenReturn(true); when(client.analyzeRemote(any(), any())).thenReturn(envelope);
                com.codeaudit.code_audit_backend.analysis.python.PythonGraphCandidateService candidates = mock(com.codeaudit.code_audit_backend.analysis.python.PythonGraphCandidateService.class);
                when(candidates.collectCandidateSinkMethods(7L)).thenReturn(Collections.emptyList());
                com.codeaudit.code_audit_backend.analysis.AnalysisRunService runs = mock(com.codeaudit.code_audit_backend.analysis.AnalysisRunService.class);
                com.codeaudit.code_audit_backend.analysis.PythonStaticAnalysisEngine engine = new com.codeaudit.code_audit_backend.analysis.PythonStaticAnalysisEngine(
                        client, new com.codeaudit.code_audit_backend.analysis.worker.PythonWorkerProperties(),
                        mock(com.codeaudit.code_audit_backend.analysis.python.PythonFindingPersistenceService.class),
                        new com.codeaudit.code_audit_backend.analysis.python.PythonCallGraphPersistenceService(mock(com.codeaudit.code_audit_backend.neo4j.service.MethodCallGraphService.class)), candidates, runs);
                String runId = "python-v5-" + variant.getFileName();
                Path archive = variant.resolve("source.zip"); String artifactSha = SourceEvidenceBundle.sha256(Files.readAllBytes(archive));
                engine.submit(com.codeaudit.code_audit_backend.analysis.AnalysisRequest.builder().analysisRunId(runId).projectId(7L).language("python")
                        .artifactPath(archive.toString()).artifactSha256(artifactSha).build());
                com.codeaudit.code_audit_backend.analysis.AnalysisResult result = engine.collect(runId);
                assertNotNull(result); assertEquals("COMPLETED", result.getState().name());
                Map<?, ?> worker = (Map<?, ?>) envelope.get("facts");
                assertEquals(worker.get("routes"), result.getCallGraph().get("routes"));
                assertEquals("python-fastapi-sqlalchemy-facts/5", result.getBusinessRelationFacts().get("schemaVersion"));
                int count = inventory.collectAndPersist(7L, ids.get() + 1, archive, result.getCallGraph(), "PYTHON_SAST", artifactSha, result.getBusinessRelationFacts());
                assertTrue(count >= ((List<?>) worker.get("routes")).size(), variant.toString());
                AuditEvidenceSnapshot snapshot = builder.requireReady(7L, ids.get());
                List<EntryVariant> discovered = new ArrayList<EntryVariant>();
                for (EntryVariant entry : FrozenEntryInventory.read(snapshot, 7L, snapshot.getId(), mapper))
                    if (entry.getTransportBinding().containsKey("sourceDeclarationRouteId")) discovered.add(entry);
                assertEquals(((List<?>) worker.get("routes")).size(), discovered.size(), variant.toString());
                assertEquals(discovered.size(), discovered.stream().map(EntryVariant::getEntryKey).distinct().count());
                for (EntryVariant entry : discovered) {
                    assertFalse(entry.getMountChain().isEmpty()); assertEquals("PYTHON_ASSEMBLY_ENTRY", entry.getMountChain().get(0).get("kind"));
                    if ("PYTHON_HANDLER_DECLARATION".equals(entry.getTransportBinding().get("discoveryKind"))) {
                        assertEquals("CONFIG_DECLARED", entry.getEntryKind()); assertNull(entry.getTransportBinding().get("httpMethod")); assertNull(entry.getTransportBinding().get("route"));
                    }
                }
                List<EntryRecord> legacy = inventory.loadEntries(7L);
                assertEquals(count, legacy.size()); assertTrue(legacy.stream().allMatch(entry -> entry.getTransportBinding().isEmpty() && entry.getMountChain().isEmpty()));
                mapper.writerWithDefaultPrettyPrinter().writeValue(variant.resolve("scan-collected-snapshot.json").toFile(), row(
                        "id", snapshot.getId(), "snapshotKey", snapshot.getSnapshotKey(), "state", snapshot.getState(),
                        "artifactSha256", snapshot.getArtifactSha256(), "factsDigest", snapshot.getFactsDigest(),
                        "entries", mapper.readTree(snapshot.getEntriesJson()), "facts", mapper.readTree(snapshot.getFactsJson())));
                verify(runs).complete(result);
            }
            assertEquals(21, saved.size());
        } finally { jdbc.execute("SET DB_CLOSE_DELAY 0"); }
    }

    @Test
    void scanCollectsFrozenSourcesAndWorkerRoutesWithoutErasingHistoricalSnapshots() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        AuditEvidenceSnapshotRepository repository = mock(AuditEvidenceSnapshotRepository.class);
        Map<Long, AuditEvidenceSnapshot> saved = new LinkedHashMap<Long, AuditEvidenceSnapshot>();
        AtomicLong ids = new AtomicLong();
        when(repository.saveAndFlush(any(AuditEvidenceSnapshot.class))).thenAnswer(invocation -> {
            AuditEvidenceSnapshot snapshot = invocation.getArgument(0);
            if (snapshot.getId() == null) {
                snapshot.setId(ids.incrementAndGet());
            }
            saved.put(snapshot.getId(), snapshot);
            return snapshot;
        });
        EvidenceSnapshotBuilder builder = new EvidenceSnapshotBuilder(repository, mapper,
                temporary.resolve("frozen").toString());
        EntryInventoryService inventory = new EntryInventoryService(mock(JdbcTemplate.class), mapper);
        ReflectionTestUtils.setField(inventory, "enabled", true);
        ReflectionTestUtils.setField(inventory, "snapshotBuilder", builder);
        Path artifact = temporary.resolve("app.zip");
        String source = "class Orders { @GetMapping(\"/orders\") public void load() {} }";
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(artifact))) {
            zip.putNextEntry(new ZipEntry("src/Orders.java"));
            zip.write(source.getBytes(StandardCharsets.UTF_8));
            zip.closeEntry();
        }
        Map<String, Object> graph = new LinkedHashMap<String, Object>();
        graph.put("nodes", Collections.singletonList(row("logicalId", "handler:load", "file", "src/orders.ts", "line", 9, "name", "load")));
        graph.put("routes", Collections.singletonList(row("handlerLogicalId", "handler:load", "method", "GET", "path", "/public/orders")));
        String artifactSha = SourceEvidenceBundle.sha256(Files.readAllBytes(artifact));
        Map<String, Object> business = Collections.<String, Object>singletonMap("schemaVersion", "business-relation-graph/1");
        assertEquals(2, inventory.collectAndPersist(7L, 1L, artifact, graph, "node", artifactSha, business));
        assertEquals("business-relation-graph/1", mapper.readTree(saved.get(1L).getFactsJson())
                .path("businessRelationFacts").path("schemaVersion").asText());
        assertFalse(graph.containsKey("businessRelationFacts"));
        String originalEntries = saved.get(1L).getEntriesJson();
        assertTrue(originalEntries.contains("/orders"));
        assertTrue(originalEntries.contains("/public/orders"));
        assertTrue(originalEntries.contains("src/orders.ts"));
        assertTrue(originalEntries.contains("worker:routes"));
        assertEquals("READY", saved.get(1L).getState());
        assertTrue(Files.exists(Paths.get(saved.get(1L).getArtifactRef())));
        graph.put("routes", Collections.singletonList(row("handlerLogicalId", "handler:load", "method", "POST", "path", "/changed")));
        assertEquals(2, inventory.collectAndPersist(7L, 2L, artifact, graph, "node", artifactSha));
        assertEquals(2, saved.size());
        assertFalse(mapper.readTree(saved.get(2L).getFactsJson()).has("businessRelationFacts"));
        assertEquals(originalEntries, saved.get(1L).getEntriesJson());
        assertNotEquals(saved.get(1L).getSnapshotKey(), saved.get(2L).getSnapshotKey());
        verify(repository, never()).delete(any(AuditEvidenceSnapshot.class));
    }

    private Map<String, Object> row(Object... fields) {
        Map<String, Object> row = new LinkedHashMap<String, Object>();
        for (int index = 0; index < fields.length; index += 2) {
            row.put(String.valueOf(fields[index]), fields[index + 1]);
        }
        return row;
    }
}
