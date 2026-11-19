package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

class JavaSourceCallGraphExporterTest {
    @TempDir Path directory;

    @Test
    void actualWorkerSerializesTypedCrossFileSourceCandidatesAndOptionalCrossJvmFixture() throws Exception {
        Path archive = directory.resolve("source.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            zip(output, "Orders.java", "class Orders {\n Store service;\n @GetMapping(\"/orders\") Object load(Object id) { return service.fetch(id); }\n"
                    + " @PostMapping(\"/orders\") void save(Object id) { service.commit(id); }\n}");
            zip(output, "Store.java", "class Store {\n Repository repository;\n Object fetch(Object id) { return repository.load(id); }\n"
                    + " void commit(Object id) { repository.save(id); }\n}");
        }
        AnalysisRequest request = request(archive);
        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request);
        assertEquals("java-analysis-worker-0.21.0", result.getAnalyzerVersion());
        Map<String, Object> graph = result.getCallGraph();
        assertEquals(JavaSourceCallGraphExporter.VERSION, graph.get("schemaVersion"));
        assertEquals(4, rows(graph, "nodes").size());
        assertEquals(2, rows(graph, "edges").size());
        assertTrue(graph.get("discoveryDebts").toString().contains("CALL_TARGET_UNRESOLVED"));
        ObjectMapper mapper = new ObjectMapper();
        String json = mapper.writeValueAsString(result);
        assertEquals(2, mapper.readTree(json).path("callGraph").path("edges").size());
        String fixture = System.getProperty("authz.java.worker.fixtureDir");
        if (fixture != null) {
            Path destination = Path.of(fixture); Files.createDirectories(destination);
            Files.copy(archive, destination.resolve("source.zip"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            Files.writeString(destination.resolve("worker-result.json"), json, StandardCharsets.UTF_8);
        }
    }

    @Test
    void preservesOriginalUtf8BomCrLfTabsUnicodeAndSameLineMethodBoundaries() throws Exception {
        String method = "@Deprecated void load() { String text = \"订单😀\"; }";
        String source = "\uFEFFclass Orders {\r\n\t" + method + " void next() {}\r\n}";
        Path file = directory.resolve("Orders.java"); Files.write(file, source.getBytes(StandardCharsets.UTF_8));
        Map<String, Object> graph = export(request(file));
        assertEquals(2, rows(graph, "nodes").size(), graph.toString());
        Map<String, Object> boundary = map(rows(graph, "nodes").get(0).get("sourceBoundary"));
        byte[] bytes = Files.readAllBytes(file);
        assertEquals(java.util.HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)), boundary.get("sourceSha256"));
        assertEquals(method, new String(Arrays.copyOfRange(bytes, (Integer) boundary.get("byteStart"),
                (Integer) boundary.get("byteEndExclusive")), StandardCharsets.UTF_8));
        assertEquals("BODY_PRESENT", boundary.get("bodyState"));
    }

    @Test
    void keepsOverloadsAsAmbiguousCandidatesWithoutJoiningUnrelatedSameNames() throws Exception {
        Files.writeString(directory.resolve("Handler.java"), "package app; import other.Store; class Handler { "
                + "void run(Store store) { store.fetch(1); } }");
        Files.writeString(directory.resolve("Store.java"), "package other; class Store { "
                + "Object fetch(int id) { return null; } Object fetch(String id) { return null; } }");
        Files.writeString(directory.resolve("Unrelated.java"), "package wrong; class Store { Object fetch(int id) { return null; } }");
        Map<String, Object> graph = export(request(directory));
        assertEquals(2, rows(graph, "edges").size());
        assertTrue(graph.get("discoveryDebts").toString().contains("CALL_TARGET_AMBIGUOUS"));
        for (Map<String, Object> edge : rows(graph, "edges")) {
            Map<String, Object> target = rows(graph, "nodes").stream().filter(node -> node.get("id").equals(edge.get("calleeId"))).findFirst().orElseThrow();
            assertEquals("other.Store", target.get("className"));
            assertEquals(2, edge.get("candidateCount"));
            assertEquals("SOURCE_CANDIDATE_NOT_EXECUTION_PROOF", edge.get("resolution"));
        }
    }

    @Test
    void rejectsReconstructedTruncatedAndMalformedSourceInsteadOfInventingBoundaries() throws Exception {
        ArtifactExtractionResult extraction = new ArtifactExtractionResult();
        extraction.addTextArtifact(new TextArtifact("Inline.java", Collections.singletonList("class Inline { void run() {} }")));
        extraction.addTextArtifact(new TextArtifact("Cut.java", "class Cut { void run() {} }".getBytes(StandardCharsets.UTF_8), false));
        extraction.addTextArtifact(new TextArtifact("Bad.java", new byte[]{(byte) 0xc3, 0x28}, true));
        Map<String, Object> graph = new JavaSourceCallGraphExporter().export(extraction, CancellationSignal.NONE);
        assertTrue(rows(graph, "nodes").isEmpty());
        assertTrue(graph.get("discoveryDebts").toString().contains("SOURCE_BYTES_UNAVAILABLE_OR_PARTIAL:Inline.java"));
        assertTrue(graph.get("discoveryDebts").toString().contains("SOURCE_BYTES_UNAVAILABLE_OR_PARTIAL:Cut.java"));
        assertTrue(graph.get("discoveryDebts").toString().contains("SOURCE_ENCODING_INVALID:Bad.java"));
    }

    @Test
    void actualExtractorTruncationAndInlineInputRemainUnbound() throws Exception {
        Path file = directory.resolve("Cut.java"); Files.writeString(file, "class Cut { void run() {} }\n".repeat(10));
        ArtifactTextExtractor extractor = new ArtifactTextExtractor();
        ReflectionTestUtils.setField(extractor, "maxTextFileBytes", 32);
        ArtifactExtractionResult extraction = extractor.extractDetailed(request(file));
        assertFalse(extraction.getTextArtifacts().get(0).isSourceComplete());
        Map<String, Object> graph = new JavaSourceCallGraphExporter().export(extraction, CancellationSignal.NONE);
        assertTrue(rows(graph, "nodes").isEmpty());
        assertTrue(graph.get("discoveryDebts").toString().contains("ARTIFACT_SCAN_TRUNCATED"));
    }

    @Test
    void doesNotAttributeDeferredOrAnonymousBodiesToOuterExecution() throws Exception {
        Files.writeString(directory.resolve("Handler.java"), "class Handler { void run() { "
                + "Runnable task = () -> helper(); Object value = new Object() { void nested() { helper(); } }; "
                + "class Local { void local() { helper(); } } } void helper() {} }");
        Map<String, Object> graph = export(request(directory));
        assertTrue(rows(graph, "edges").isEmpty(), graph.toString());
        assertTrue(graph.get("discoveryDebts").toString().contains("DEFERRED_CALLABLE_UNINDEXED"));
        assertTrue(graph.get("discoveryDebts").toString().contains("DECLARATION_OWNER_UNINDEXED"));
        assertEquals(2, rows(graph, "nodes").size());
    }

    @Test
    void tracksLexicalLocalShadowingWithoutBorrowingOtherBlocksOrErasedTypeParameters() throws Exception {
        Files.writeString(directory.resolve("Handler.java"), "class Handler<Other> { Store receiver; "
                + "void run(Other generic) { { Alternative receiver = null; receiver.fetch(); } receiver.fetch(); generic.fetch(); } } "
                + "class Store { void fetch() {} } class Alternative { void fetch() {} } class Other { void fetch() {} }");
        Map<String, Object> graph = export(request(directory));
        assertEquals(2, rows(graph, "edges").size(), graph.toString());
        List<String> owners = new ArrayList<>();
        for (Map<String, Object> edge : rows(graph, "edges"))
            owners.add((String) rows(graph, "nodes").stream().filter(node -> node.get("id").equals(edge.get("calleeId")))
                    .findFirst().orElseThrow().get("className"));
        assertEquals(Arrays.asList("Alternative", "Store"), owners);
        assertTrue(graph.get("discoveryDebts").toString().contains("CALL_TARGET_UNRESOLVED"));
    }

    @Test
    void parseFailuresUnicodeEscapesAndFileLimitsStayExplicitAndBounded() throws Exception {
        ArtifactExtractionResult extraction = new ArtifactExtractionResult();
        extraction.addTextArtifact(new TextArtifact("A.java", "class A {".getBytes(StandardCharsets.UTF_8), true));
        extraction.addTextArtifact(new TextArtifact("B.java", ("class B { void " + "\\u0066" + "() {} }").getBytes(StandardCharsets.UTF_8), true));
        for (int index = 0; index < 600; index++) extraction.addTextArtifact(new TextArtifact("Type" + index + ".java",
                ("class Type" + index + " { void run() {} }").getBytes(StandardCharsets.UTF_8), true));
        Map<String, Object> graph = new JavaSourceCallGraphExporter().export(extraction, CancellationSignal.NONE);
        assertTrue(rows(graph, "nodes").size() <= 512);
        assertTrue(graph.get("discoveryDebts").toString().contains("SOURCE_PARSE_FAILED"));
        assertTrue(graph.get("discoveryDebts").toString().contains("SOURCE_UNICODE_ESCAPE_UNSUPPORTED"));
        assertTrue(graph.get("discoveryDebts").toString().contains("SOURCE_INDEX_LIMIT"));
    }

    @Test
    void observesCancellationBeforeParsing() {
        assertThrows(AnalysisCancelledException.class, () -> new JavaSourceCallGraphExporter().export(new ArtifactExtractionResult(), () -> true));
    }

    @Test
    void retainsConstructorInheritanceStaticImportAndAbstractBodyGaps() throws Exception {
        String source = "import static java.util.Collections.emptyList; class Handler extends Parent { "
                + "Handler() { super(); } void run() { Store.fetch(); inherited(); emptyList(); new Store(); } } "
                + "class Parent { void inherited() {} } class Store { static void fetch() {} } "
                + "interface Contract { void missing(); }";
        Files.writeString(directory.resolve("Handler.java"), source);
        Map<String, Object> graph = export(request(directory));
        assertEquals(1, rows(graph, "edges").size());
        assertEquals("DIRECT_SOURCE_CANDIDATE", rows(graph, "edges").get(0).get("dispatchType"));
        String debts = graph.get("discoveryDebts").toString();
        assertTrue(debts.contains("INHERITED_OR_INTERFACE_DISPATCH_UNRESOLVED"));
        assertTrue(debts.contains("STATIC_IMPORT_DISPATCH_UNRESOLVED"));
        assertTrue(debts.contains("CONSTRUCTOR_CHAIN_UNRESOLVED"));
        assertTrue(debts.contains("CONSTRUCTOR_DISPATCH_UNRESOLVED"));
        Map<String, Object> boundary = map(rows(graph, "nodes").stream().filter(node -> "missing".equals(node.get("name")))
                .findFirst().orElseThrow().get("sourceBoundary"));
        assertEquals("BODY_ABSENT", boundary.get("bodyState"));
    }

    @Test
    void duplicateReceiverTypesRemainAmbiguousAndInputOrderDoesNotChangeGraph() throws Exception {
        TextArtifact handler = new TextArtifact("Handler.java", "class Handler { void run(Store store) { store.fetch(); } }".getBytes(StandardCharsets.UTF_8), true);
        TextArtifact first = new TextArtifact("one/Store.java", "class Store { void fetch() {} }".getBytes(StandardCharsets.UTF_8), true);
        TextArtifact second = new TextArtifact("two/Store.java", "class Store { void fetch() {} }".getBytes(StandardCharsets.UTF_8), true);
        ArtifactExtractionResult extraction = new ArtifactExtractionResult();
        extraction.addTextArtifact(handler); extraction.addTextArtifact(first); extraction.addTextArtifact(second);
        Map<String, Object> graph = new JavaSourceCallGraphExporter().export(extraction, CancellationSignal.NONE);
        ArtifactExtractionResult reversed = new ArtifactExtractionResult();
        reversed.addTextArtifact(second); reversed.addTextArtifact(first); reversed.addTextArtifact(handler);
        assertEquals(graph, new JavaSourceCallGraphExporter().export(reversed, CancellationSignal.NONE));
        assertEquals(2, rows(graph, "edges").size());
        assertTrue(graph.get("discoveryDebts").toString().contains("RECEIVER_TYPE_AMBIGUOUS"));
        assertEquals(3, rows(graph, "nodes").stream().map(node -> node.get("id")).distinct().count());
    }

    @Test
    void nestedArchiveSourceNeverBorrowsOuterZipAddressOrHash() throws Exception {
        java.io.ByteArrayOutputStream inner = new java.io.ByteArrayOutputStream();
        try (ZipOutputStream nested = new ZipOutputStream(inner)) {
            zip(nested, "Hidden.java", "class Hidden { void run() {} }");
        }
        Path archive = directory.resolve("nested.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            zip(output, "Visible.java", "class Visible { void run() {} }");
            output.putNextEntry(new ZipEntry("lib/inner.jar")); output.write(inner.toByteArray()); output.closeEntry();
        }
        AnalysisRequest request = request(archive);
        Map<String, Object> options = new LinkedHashMap<>(request.getAnalyzerOptions());
        options.put("scanComponentVulnerabilities", true); request.setAnalyzerOptions(options);
        ArtifactExtractionResult extraction = new ArtifactTextExtractor().extractDetailed(request);
        Map<String, Object> graph = new JavaSourceCallGraphExporter().export(extraction, CancellationSignal.NONE);
        assertTrue(rows(graph, "nodes").stream().noneMatch(node -> "Hidden.java".equals(node.get("file"))));
        assertTrue(rows(graph, "nodes").stream().anyMatch(node -> "Visible.java".equals(node.get("file"))));
        assertTrue(graph.get("discoveryDebts").toString().contains("NESTED_ARCHIVE_SOURCE_UNINDEXED"));
    }

    @Test
    void rawByteRetentionLimitPreservesLegacyLineAnalysisAndOnlyDebtClosesTheGap() throws Exception {
        Files.writeString(directory.resolve("First.java"), "class First { void run() {} }");
        Files.writeString(directory.resolve("Second.java"), "class Second { void run() {} }");
        Files.writeString(directory.resolve("config.xml"), "<configuration/>".repeat(10));
        ArtifactTextExtractor extractor = new ArtifactTextExtractor();
        ReflectionTestUtils.setField(extractor, "maxRetainedSourceBytes", 32L);
        ArtifactExtractionResult extraction = extractor.extractDetailed(request(directory));
        assertEquals(3, extraction.getTextArtifacts().size());
        assertTrue(extraction.getTextArtifacts().stream().allMatch(artifact -> !artifact.getLines().isEmpty()));
        long retained = extraction.getTextArtifacts().stream().map(TextArtifact::getSourceBytes)
                .filter(java.util.Objects::nonNull).mapToLong(bytes -> bytes.length).sum();
        assertTrue(retained <= 32);
        assertFalse(extraction.isScanTruncated());
        Map<String, Object> graph = new JavaSourceCallGraphExporter().export(extraction, CancellationSignal.NONE);
        assertEquals(1, rows(graph, "nodes").size());
        assertTrue(graph.get("discoveryDebts").toString().contains("JAVA_SOURCE_BYTES_RETENTION_LIMIT"));
        assertTrue(graph.get("discoveryDebts").toString().contains("SOURCE_BYTES_UNAVAILABLE_OR_PARTIAL:Second.java"));
        assertNull(extraction.getTextArtifacts().stream().filter(artifact -> artifact.getPath().equals("config.xml"))
                .findFirst().orElseThrow().getSourceBytes());
    }

    @Test
    void carriesExtractionWarningsEvenWhenOtherDeclarationsArePresent() throws Exception {
        ArtifactExtractionResult extraction = new ArtifactExtractionResult();
        extraction.addTextArtifact(new TextArtifact("Good.java", "class Good { void run() {} }".getBytes(StandardCharsets.UTF_8), true));
        extraction.addWarning("ANALYSIS_ARTIFACT_CORRUPTED", "untrusted detail", "MATERIALIZE_ARTIFACT", "bad.jar");
        Map<String, Object> graph = new JavaSourceCallGraphExporter().export(extraction, CancellationSignal.NONE);
        assertEquals(1, rows(graph, "nodes").size());
        assertTrue(graph.get("discoveryDebts").toString().contains("ARTIFACT_EXTRACTION_WARNING:ANALYSIS_ARTIFACT_CORRUPTED"));
        assertFalse(graph.get("discoveryDebts").toString().contains("untrusted detail"));
    }

    private Map<String, Object> export(AnalysisRequest request) throws Exception {
        return new JavaSourceCallGraphExporter().export(new ArtifactTextExtractor().extractDetailed(request), CancellationSignal.NONE);
    }

    private AnalysisRequest request(Path path) {
        AnalysisRequest request = new AnalysisRequest(); request.setArtifactPath(path.toString());
        request.setEngine("JAVA_DEEP"); request.setProfile("DEEP");
        request.setAnalyzerOptions(Collections.singletonMap("rulePack", Collections.singletonMap("rules", Collections.emptyList())));
        return request;
    }

    private void zip(ZipOutputStream output, String name, String source) throws Exception {
        output.putNextEntry(new ZipEntry(name)); output.write(source.getBytes(StandardCharsets.UTF_8)); output.closeEntry();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> graph, String name) { return (List<Map<String, Object>>) graph.get(name); }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
}
