package com.codeaudit.javaanalysisworker.analysis;

import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class JavaBusinessRelationExporterTest {
    @TempDir Path directory;
    private static final String ENTITY = "import jakarta.persistence.Entity; import jakarta.persistence.Id; "
            + "import jakarta.persistence.Table; @Entity @Table(name=\"orders\", schema=\"sales\") "
            + "class Order { @Id Long id; }";
    private static final String REPOSITORIES = "import org.springframework.data.jpa.repository.JpaRepository; "
            + "interface ReadRepository extends JpaRepository<Order,Long> {} "
            + "interface WriteRepository extends JpaRepository<Order,Long> {}";
    private static final String HANDLER = "class Handler { ReadRepository first; WriteRepository second;\n"
            + " @GetMapping(\"/read\") Object read(Long id) { return first.findById(id); }\n"
            + " @PostMapping(\"/write\") void write(Order order) { second.save(order); }\n}";

    @Test
    void actualAnalyzerExportsIndependentFactsAndWritesOptionalCrossJvmFixture() throws Exception {
        Path archive = fixture(ENTITY, REPOSITORIES, HANDLER);
        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
        Map<String, Object> facts = result.getBusinessRelationFacts();
        assertEquals("java-analysis-worker-0.21.0", result.getAnalyzerVersion());
        assertEquals("business-relation-graph/4", facts.get("schemaVersion"));
        assertEquals(JavaBusinessRelationExporter.VERSION, facts.get("adapterVersion"));
        assertEquals("PARTIAL", facts.get("completeness"));
        assertEquals(1, rows(facts, "resources").size()); assertEquals(2, rows(facts, "operations").size());
        Map<String, Object> resource = rows(facts, "resources").get(0);
        assertEquals("orders", resource.get("table")); assertEquals("sales", resource.get("schema"));
        assertEquals("UNRESOLVED", resource.get("connectionResolution"));
        assertEquals("id", rows(resource, "keys").get(0).get("field"));
        assertTrue(rows(facts, "operations").stream().allMatch(operation -> resource.get("resourceId").equals(operation.get("resourceId"))));
        assertEquals("READ", rows(facts, "operations").get(0).get("kind"));
        assertEquals("WRITE", rows(facts, "operations").get(1).get("kind"));
        assertNotNull(result.getCallGraph()); assertFalse(result.getCallGraph().containsKey("businessRelationFacts"));
        String destination = System.getProperty("authz.java.business.fixtureDir");
        if (destination != null && !destination.isBlank()) {
            Path target = Files.createDirectories(Paths.get(destination));
            Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
            new ObjectMapper().writeValue(target.resolve("worker-result.json").toFile(), result);
        }
    }

    @Test
    void pairedJpaCorpusReachesTheRealRepositoryOperation() throws Exception {
        Path packager = Path.of("../eval/authz-operation-pairs/package-pairs.py").toAbsolutePath();
        Path corpus = directory.resolve("corpus");
        Process packaging = new ProcessBuilder("python3", "-B", packager.toString(), "--out", corpus.toString())
                .redirectErrorStream(true).redirectOutput(directory.resolve("packaging.log").toFile()).start();
        assertTrue(packaging.waitFor(30, java.util.concurrent.TimeUnit.SECONDS));
        assertEquals(0, packaging.exitValue(), Files.readString(directory.resolve("packaging.log")));
        int verified = 0;
        for (com.fasterxml.jackson.databind.JsonNode item : new ObjectMapper().readTree(corpus.resolve("truth.json").toFile()).path("cases")) {
            if (!"java".equals(item.path("language").asText())) continue;
            Path archive = corpus.resolve("artifacts").resolve(item.path("artifactSha256").asText() + ".zip");
            String kind = "java-H12".equals(item.path("pairId").asText()) ? "WRITE" : "READ";
            Map<String, Object> facts = export(archive);
            assertTrue(rows(facts, "operations").stream().anyMatch(operation -> kind.equals(operation.get("kind"))
                    && "process".equals(operation.get("methodName"))), item.toString() + facts.get("discoveryDebts"));
            verified++;
        }
        assertEquals(24, verified);
    }

    @Test
    void preservesBomTabsCrLfUnicodeAndExactCallByteCoordinates() throws Exception {
        String handler = "\uFEFFclass Handler { ReadRepository first;\r\n\tObject read(Long id) { String note=\"订单😀\"; return first.findById(id); } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        Map<String, Object> source = map(rows(facts, "operations").get(0).get("source"));
        byte[] bytes = handler.getBytes(StandardCharsets.UTF_8);
        assertEquals("first.findById(id)", new String(Arrays.copyOfRange(bytes,
                (Integer) source.get("byteStart"), (Integer) source.get("byteEndExclusive")), StandardCharsets.UTF_8));
        assertEquals(2, source.get("line"));
        assertEquals(handler.substring(handler.indexOf('\n') + 1).indexOf("first.findById") + 1, source.get("column"));
    }

    @Test
    void ignoresCommentsStringsDeferredBodiesAndShadowedReceiver() throws Exception {
        String handler = "class Handler { ReadRepository first; void run(ReadRepository first) { first.findById(id); } "
                + "void other() { String fake=\"first.findById(id)\"; /* first.findById(id); */ "
                + "Runnable task=()->first.findById(id); "
                + "Object deferred=new Object() { Object value=first.findById(id); }; } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        assertTrue(rows(facts, "operations").isEmpty());
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_RECEIVER_SHADOWED"));
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_DEFERRED_BODY_UNINDEXED"));
    }

    @Test
    void unrelatedAnnotationsWildcardsAndRepositoryNamesDoNotCreateMappings() throws Exception {
        Map<String, Object> facts = export(fixture("@Entity class Order { @Id Long id; }", REPOSITORIES, HANDLER));
        assertTrue(rows(facts, "resources").isEmpty()); assertTrue(rows(facts, "operations").isEmpty());
        facts = export(fixture("import jakarta.persistence.*; @Entity class Order { @Id Long id; }", REPOSITORIES, HANDLER));
        assertTrue(rows(facts, "resources").isEmpty());
        facts = export(fixture(ENTITY, "interface ReadRepository {} interface WriteRepository {}", HANDLER));
        assertEquals(1, rows(facts, "resources").size()); assertTrue(rows(facts, "operations").isEmpty());
    }

    @Test
    void repositoryOverridesAndUnknownOperationsRemainUnresolved() throws Exception {
        String repositories = REPOSITORIES.replace("ReadRepository extends JpaRepository<Order,Long> {}",
                "ReadRepository extends JpaRepository<Order,Long> { Object findById(Long id); }");
        Map<String, Object> facts = export(fixture(ENTITY, repositories, HANDLER.replace("second.save(order)", "second.findByTenant(order)")));
        assertTrue(rows(facts, "operations").isEmpty());
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_REPOSITORY_OVERRIDE_UNRESOLVED"));
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_REPOSITORY_OPERATION_UNRESOLVED"));
    }

    @Test
    void distinctEntityNamespacesAndDuplicateTypesNeverMergeBySimpleNameOrTable() throws Exception {
        Path archive = directory.resolve("source.zip");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
            write(zip, "a/Order.java", "package a; " + ENTITY);
            write(zip, "b/Order.java", "package b; " + ENTITY);
            write(zip, "a/Repository.java", "package a; " + REPOSITORIES);
            write(zip, "b/Repository.java", "package b; " + REPOSITORIES);
            write(zip, "a/Handler.java", "package a; " + HANDLER);
            write(zip, "b/Handler.java", "package b; " + HANDLER);
        }
        Map<String, Object> facts = export(archive);
        assertEquals(2, rows(facts, "resources").size()); assertEquals(4, rows(facts, "operations").size());
        assertNotEquals(rows(facts, "resources").get(0).get("resourceId"), rows(facts, "resources").get(1).get("resourceId"));
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
            write(zip, "one/Order.java", ENTITY); write(zip, "two/Order.java", ENTITY);
            write(zip, "Repositories.java", REPOSITORIES); write(zip, "Handler.java", HANDLER);
        }
        facts = export(archive);
        assertTrue(rows(facts, "resources").isEmpty()); assertTrue(rows(facts, "operations").isEmpty());
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_TYPE_AMBIGUOUS"));
    }

    @Test
    void unresolvedGenericRepositoryAndPropertyKeysDoNotAcquireFieldKeyProof() throws Exception {
        String entity = "import jakarta.persistence.Entity; import jakarta.persistence.Id; @Entity class Order { @Id Long getId() { return id; } }";
        Map<String, Object> facts = export(fixture(entity, REPOSITORIES, HANDLER));
        assertTrue(rows(rows(facts, "resources").get(0), "keys").isEmpty());
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_PROPERTY_ACCESS_KEYS_UNRESOLVED"));
        facts = export(fixture(ENTITY, REPOSITORIES.replace("JpaRepository<Order,Long>", "JpaRepository<Other,Long>"), HANDLER));
        assertTrue(rows(facts, "operations").isEmpty());
    }

    @Test
    void unrelatedSourceTextChangesProofHashButNotDeclaredEntityCandidateIdentity() throws Exception {
        Map<String, Object> first = rows(export(fixture(ENTITY, REPOSITORIES, HANDLER)), "resources").get(0);
        Map<String, Object> second = rows(export(fixture(ENTITY + " // unrelated note", REPOSITORIES, HANDLER)), "resources").get(0);
        assertEquals(first.get("resourceId"), second.get("resourceId"));
        assertNotEquals(map(first.get("source")).get("sourceSha256"), map(second.get("source")).get("sourceSha256"));
    }

    @Test
    void incompleteBytesBadEncodingUnicodeEscapesAndCancellationFailClosed() throws Exception {
        ArtifactExtractionResult extraction = new ArtifactExtractionResult();
        extraction.addTextArtifact(new TextArtifact("Partial.java", ENTITY.getBytes(StandardCharsets.UTF_8), false));
        extraction.addTextArtifact(new TextArtifact("Bad.java", new byte[] {(byte) 0xc3, 0x28}, true));
        extraction.addTextArtifact(new TextArtifact("Escape.java", (ENTITY + " // \\u0041").getBytes(StandardCharsets.UTF_8), true));
        Map<String, Object> facts = new JavaBusinessRelationExporter().export(extraction, CancellationSignal.NONE);
        assertTrue(rows(facts, "resources").isEmpty());
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_SOURCE_UNAVAILABLE"));
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_ENCODING_INVALID"));
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_UNICODE_ESCAPE_UNSUPPORTED"));
        assertThrows(AnalysisCancelledException.class, () -> new JavaBusinessRelationExporter().export(extraction, () -> true));
    }

    @Test
    void boundedOperationAndKeyExtractionRetainsExplicitOmissionDebt() throws Exception {
        String entity = ENTITY.replace("@Id Long id;", "@Id Long id; ".repeat(33));
        Map<String, Object> facts = export(fixture(entity, REPOSITORIES, HANDLER));
        assertEquals(32, rows(rows(facts, "resources").get(0), "keys").size());
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_ENTITY_KEY_LIMIT"));
        String handler = "class Handler { ReadRepository first; void read(Long id) { " + "first.findById(id);".repeat(10001) + " } }";
        facts = export(fixture(ENTITY, REPOSITORIES, handler));
        assertEquals(10000, rows(facts, "operations").size());
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_OPERATION_LIMIT"));
    }

    @Test
    void lexicalCopiesReassignmentAndSiblingScopesKeepCheckedAndUsedValuesDistinct() throws Exception {
        String handler = "class Handler { ReadRepository first; WriteRepository second; void edit(Long checked, Long used) { "
                + "Long selected=checked; first.findById(selected); selected=used; second.deleteById(selected); "
                + "{ Long local=checked; first.existsById(local); } { Long local=used; second.deleteById(local); } } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        List<Map<String, Object>> operations = rows(facts, "operations"); assertEquals(4, operations.size());
        assertNotEquals(root(facts, operations.get(0)), root(facts, operations.get(1)));
        assertEquals(root(facts, operations.get(0)), root(facts, operations.get(2)));
        assertEquals(root(facts, operations.get(1)), root(facts, operations.get(3)));
        Map<String, Object> first = argument(facts, operations.get(0)); Map<String, Object> second = argument(facts, operations.get(1));
        assertEquals("COPY", first.get("kind")); assertEquals("TRACKED", first.get("resolution"));
        assertEquals(1, first.get("assignmentVersion")); assertEquals(2, second.get("assignmentVersion"));
        assertNotEquals(argument(facts, operations.get(2)).get("lexicalScopeRef"), argument(facts, operations.get(3)).get("lexicalScopeRef"));
        assertTrue(rows(facts, "keyBindings").stream().allMatch(binding -> "PRIMARY_KEY_ARGUMENT".equals(binding.get("role"))
                && "id".equals(binding.get("keyField")) && "DECLARED_ARGUMENT_ROLE".equals(binding.get("resolution"))));
    }

    @Test
    void controlRegionsMutationCallsAndEntityArgumentsNeverAcquireKeyOrPolicyProof() throws Exception {
        for (String region : Arrays.asList("if(flag){selected=used;}", "while(flag){selected=used;break;}",
                "try{selected=used;}catch(Exception ignored){}", "selected=lookup(used);", "selected++;")) {
            String handler = "class Handler { ReadRepository first; void edit(Long checked,Long used,boolean flag) { Long selected=checked; "
                    + region + " first.findById(selected); } }";
            Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
            assertEquals("UNRESOLVED", argument(facts, rows(facts, "operations").get(0)).get("resolution"), region);
        }
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, HANDLER));
        Map<String, Object> save = rows(facts, "keyBindings").stream().filter(binding -> "ENTITY_ARGUMENT".equals(binding.get("role"))).findFirst().orElseThrow();
        assertFalse(save.containsKey("keyField")); assertEquals("DECLARED_ARGUMENT_ROLE", save.get("resolution"));
        assertEquals("UNRESOLVED", rows(facts, "resources").get(0).get("connectionResolution"));
        assertTrue(rows(facts, "values").stream().noneMatch(value -> value.containsKey("authenticated") || value.containsKey("policy")));
        facts = export(fixture(ENTITY.replace("@Id Long id;", "@Id Long id; @Id Long other;"), REPOSITORIES, HANDLER));
        assertTrue(rows(facts, "keyBindings").stream().filter(binding -> "PRIMARY_KEY_ARGUMENT".equals(binding.get("role")))
                .allMatch(binding -> !binding.containsKey("keyField") && "UNRESOLVED".equals(binding.get("resolution"))));
    }

    @Test
    void branchCallsDeferredBodiesAndValueLimitsRemainExplicitlyUnresolved() throws Exception {
        String handler = "class Handler { ReadRepository first; void edit(Long id,boolean flag) { if(flag) first.findById(id); "
                + "Runnable deferred=()->first.findById(id); Object after=first.findById(id); } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler)); assertEquals(2, rows(facts, "operations").size());
        for (Map<String, Object> operation : rows(facts, "operations")) assertEquals("UNRESOLVED", argument(facts, operation).get("resolution"));
        handler = "class Handler { ReadRepository first; void edit(Long id) { " + "first.findById(id);".repeat(600) + "} }";
        facts = export(fixture(ENTITY, REPOSITORIES, handler)); assertTrue(rows(facts, "values").size() <= 512);
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_VALUE_FLOW_LIMIT"));
        assertTrue(rows(facts, "operations").stream().allMatch(operation -> ((List<?>) operation.get("argumentValueRefs")).isEmpty()));
    }

    @Test
    void actualValueWorkerWritesOptionalCrossJvmFixtureWithRealAliases() throws Exception {
        String handler = HANDLER.replace("return first.findById(id);", "Long selected=id; return first.findById(selected);")
                .replace("second.save(order);", "Order selected=order; second.save(selected);");
        Path archive = fixture(ENTITY, REPOSITORIES, handler);
        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
        assertEquals(2, rows(result.getBusinessRelationFacts(), "keyBindings").size());
        assertTrue(rows(result.getBusinessRelationFacts(), "operations").stream().allMatch(operation -> "COPY".equals(argument(result.getBusinessRelationFacts(), operation).get("kind"))));
        String output = System.getProperty("authz.java.values.fixtureDir");
        if (output != null) {
            Path target = Paths.get(output); Files.createDirectories(target);
            Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
            new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
        }
    }

    @Test
    void literalsBatchAndInheritedKeysKeepTheirOwnRolesWithoutInferringObjectIdentity() throws Exception {
        String handler = "class Handler { ReadRepository first; WriteRepository second; void edit(java.util.List<Long> ids) { "
                + "first.findById(42L); first.findAllById(ids); } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        assertEquals("LITERAL", argument(facts, rows(facts, "operations").get(0)).get("kind"));
        Map<String, Object> batch = rows(facts, "keyBindings").stream().filter(binding -> "BATCH_KEY_ARGUMENT".equals(binding.get("role"))).findFirst().orElseThrow();
        assertEquals("UNRESOLVED", batch.get("resolution")); assertFalse(batch.containsKey("keyField"));
        facts = export(fixture(ENTITY.replace("class Order {", "class Order extends Base {"), REPOSITORIES, handler));
        assertEquals("UNRESOLVED", rows(facts, "resources").get(0).get("keyResolution"));
        assertTrue(rows(facts, "keyBindings").stream().allMatch(binding -> "UNRESOLVED".equals(binding.get("resolution"))));
    }

    @Test
    void nestedMutationShortCircuitAndFieldReadsNeverReuseStaleTrackedParameters() throws Exception {
        for (String expression : Arrays.asList("flag && ((selected=used)!=null)", "flag ? (selected=used) : checked",
                "new Long[] { selected=used }", "switch(mode) { default -> (selected=used); }",
                "new Container(selected=used) { Long deferred=checked; }")) {
            String handler = "class Handler { ReadRepository first; void edit(Long checked,Long used,boolean flag,int mode) { "
                    + "Long selected=checked; Object outcome=" + expression + "; first.findById(selected); } }";
            Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
            assertEquals("UNRESOLVED", argument(facts, rows(facts, "operations").get(0)).get("resolution"), expression);
        }
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES,
                "class Handler { ReadRepository first; void edit(Order order) { first.findById(order.id); } }"));
        assertEquals("UNRESOLVED", argument(facts, rows(facts, "operations").get(0)).get("resolution"));
    }

    @Test
    void actualControlWorkerWritesOptionalCrossJvmFixture() throws Exception {
        String handler = controlHandler();
        Path archive = fixture(ENTITY, REPOSITORIES, handler);
        AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
        Map<String, Object> facts = result.getBusinessRelationFacts();
        assertEquals("java-analysis-worker-0.21.0", result.getAnalyzerVersion());
        assertEquals(2, rows(facts, "predicates").size()); assertEquals(2, rows(facts, "controlBindings").size());
        assertEquals("GUARD_FALLTHROUGH", rows(facts, "controlBindings").get(0).get("kind"));
        assertEquals("FALSE", rows(facts, "controlBindings").get(0).get("requiredOutcome"));
        assertEquals("BRANCH_CONTAINMENT", rows(facts, "controlBindings").get(1).get("kind"));
        assertEquals("TRUE", rows(facts, "controlBindings").get(1).get("requiredOutcome"));
        assertTrue(rows(facts, "predicates").stream().allMatch(predicate -> "WORKER_REPORTED_LEXICAL".equals(predicate.get("inputResolution"))));
        assertTrue(rows(facts, "controlBindings").stream().allMatch(binding -> "WORKER_REPORTED_STRUCTURAL".equals(binding.get("resolution"))));
        String output = System.getProperty("authz.java.controls.fixtureDir");
        if (output != null && !output.isBlank()) {
            Path target = Files.createDirectories(Paths.get(output));
            Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
            new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
        }
    }

    @Test
    void actualControlBoundaryVariantsHaveSeparateCrossJvmArtifacts() throws Exception {
        Map<String, String> handlers = new LinkedHashMap<>();
        handlers.put("coordinates", "\uFEFFclass Handler { ReadRepository first; WriteRepository second;\r\n"
                + "\t@GetMapping(\"/read\") @Deprecated Object read(Long id,boolean allowed) {String note=\"订单😀\";"
                + "{if(!allowed)return null;return first.findById(id);}} @PostMapping(\"/write\") void write(Order order,boolean allowed)"
                + "{if(allowed){second.save(order);}}\r\n}");
        handlers.put("long-method", controlHandler().replace("if (!allowed)", "/*" + "padding".repeat(4000) + "*/ if (!allowed)"));
        handlers.put("many-conditions", controlHandler().replace("Long selected=id;", "if(allowed)audit();".repeat(130) + "Long selected=id;"));
        handlers.put("non-exit", controlHandler().replace("return null;", "audit();    "));
        for (Map.Entry<String, String> variant : handlers.entrySet()) {
            Path archive = fixture(ENTITY, REPOSITORIES, variant.getValue());
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals(2, rows(result.getBusinessRelationFacts(), "operations").size(), variant.getKey());
            assertEquals("non-exit".equals(variant.getKey()) ? 1 : 2, rows(result.getBusinessRelationFacts(), "controlBindings").size(), variant.getKey());
            String output = System.getProperty("authz.java.controls.fixtureDir");
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey()));
                Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    private String controlHandler() {
        return HANDLER.replace("read(Long id)", "read(Long id, boolean allowed)")
                .replace("return first.findById(id);", "{ if (!allowed) return null; Long selected=id; return first.findById(selected); }")
                .replace("write(Order order)", "write(Order order, boolean allowed)")
                .replace("second.save(order);", "if (allowed) { Order selected=order; second.save(selected); }");
    }

    @Test
    void branchOutcomesAndNestedGuardsAreSeparateStructuralFacts() throws Exception {
        String handler = "class Handler { ReadRepository first; WriteRepository second; void edit(Long id, Order order, boolean flag) { "
                + "if(flag) { if(id==null) { return; } first.findById(id); } else { second.save(order); } first.findById(id); } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        assertEquals(3, rows(facts, "operations").size()); assertEquals(3, rows(facts, "controlBindings").size());
        String first = (String) rows(facts, "operations").get(0).get("operationId");
        List<Map<String, Object>> controls = rows(facts, "controlBindings");
        assertEquals(2, controls.stream().filter(binding -> first.equals(binding.get("operationId"))).count());
        assertTrue(controls.stream().anyMatch(binding -> "BRANCH_CONTAINMENT".equals(binding.get("kind")) && "FALSE".equals(binding.get("requiredOutcome"))));
        assertTrue(controls.stream().noneMatch(binding -> rows(facts, "operations").get(2).get("operationId").equals(binding.get("operationId"))));
    }

    @Test
    void onlyDirectReturnOrThrowCreatesFallthroughWithoutElse() throws Exception {
        for (String body : Arrays.asList("return;", "throw new IllegalStateException();", "{{return;}}")) {
            Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES,
                    "class Handler { ReadRepository first; void edit(Long id, boolean flag) { if(flag){" + body + "} first.findById(id); } }"));
            assertEquals(1, rows(facts, "controlBindings").size(), body);
            assertEquals("GUARD_FALLTHROUGH", rows(facts, "controlBindings").get(0).get("kind"));
        }
        for (String guard : Arrays.asList("if(flag){audit();}", "if(flag){id=42L;}", "if(flag){check();}",
                "if(flag){return;} else {audit();}", "if(flag){try{return;}finally{audit();}}", "if(flag){if(id==null)return;}")) {
            Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES,
                    "class Handler { ReadRepository first; void edit(Long id, boolean flag) { " + guard + " first.findById(id); } }"));
            assertTrue(rows(facts, "controlBindings").isEmpty(), guard);
        }
    }

    @Test
    void conditionCallsDeferredBodiesAndCrossBlockGuardsDoNotBorrowControl() throws Exception {
        String handler = "class Handler { ReadRepository first; WriteRepository second; void edit(Long id, Order order, boolean flag) { "
                + "if(first.existsById(id)) { second.save(order); } "
                + "{if(flag)return;} first.findById(id); "
                + "Runnable deferred=()->{if(flag)second.save(order);}; "
                + "Object inner=new Object(){void run(){if(flag)second.save(order);}}; } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        assertEquals(3, rows(facts, "operations").size()); assertEquals(1, rows(facts, "controlBindings").size());
        assertEquals(rows(facts, "operations").get(1).get("operationId"), rows(facts, "controlBindings").get(0).get("operationId"));
    }

    @Test
    void structuralControlDoesNotResolveChangedKeysOrPolicyInputs() throws Exception {
        String handler = "class Handler { ReadRepository first; void edit(Long checked, Long used, boolean allowed) { "
                + "if(!allowed)return; checked=used; first.findById(checked); } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        assertEquals(1, rows(facts, "controlBindings").size());
        assertEquals("WORKER_REPORTED_LEXICAL", rows(facts, "predicates").get(0).get("inputResolution"));
        assertEquals("WORKER_REPORTED_STRUCTURAL", rows(facts, "controlBindings").get(0).get("resolution"));
        assertNotEquals(rows(facts, "values").get(0).get("valueId"), argument(facts, rows(facts, "operations").get(0)).get("valueId"));
    }

    @Test
    void controlSourcesPreserveCrLfTabsUnicodeAndSamePhysicalLineMethods() throws Exception {
        String handler = "\uFEFFclass Handler { ReadRepository first;\r\n\t@Deprecated void edit(Long id,boolean allowed){String note=\"订单😀\";"
                + "if(!allowed){return;}first.findById(id);} void other(Long id,boolean allowed){if(allowed)first.findById(id);} }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        assertEquals(2, rows(facts, "controlBindings").size());
        byte[] bytes = handler.getBytes(StandardCharsets.UTF_8);
        for (Map<String, Object> predicate : rows(facts, "predicates")) {
            Map<String, Object> source = map(predicate.get("source"));
            String condition = new String(Arrays.copyOfRange(bytes, (Integer) source.get("byteStart"), (Integer) source.get("byteEndExclusive")), StandardCharsets.UTF_8);
            assertTrue(Arrays.asList("!allowed", "allowed").contains(condition));
        }
        assertNotEquals(rows(facts, "predicates").get(0).get("methodRef"), rows(facts, "predicates").get(1).get("methodRef"));
    }

    @Test
    void controlPerOperationLimitAlwaysRecordsDebtBeforeReturning() throws Exception {
        String handler = "class Handler { ReadRepository first; void edit(Long id,boolean allowed) { "
                + "if(!allowed)return;".repeat(17) + "first.findById(id); } }";
        Map<String, Object> facts = export(fixture(ENTITY, REPOSITORIES, handler));
        assertEquals(16, rows(facts, "controlBindings").size()); assertEquals(16, rows(facts, "predicates").size());
        assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_CONTROL_PER_OPERATION_LIMIT"));
    }

    @Test
    void actualInputWorkerExportsCheckedAndUsedDefinitionsIntoSeparateVersionedFixtures() throws Exception {
        String handler = "class Handler { ReadRepository first; WriteRepository second;\n"
                + " @GetMapping(\"/read\") Object read(Long checked,Long used) { Long selected=checked; if(selected==null)return null; selected=used; return first.findById(selected); }\n"
                + " @PostMapping(\"/write\") void write(Order order,boolean allowed) { if(!allowed)return; second.save(order); }\n}";
        Map<String, String> variants = new LinkedHashMap<>(); variants.put("", handler);
        variants.put("same-root", handler.replace("selected=used;", "selected=checked;"));
        variants.put("side-effect", handler.replace("if(selected==null)", "if((selected=used)==null)"));
        variants.put("sibling", handler.replace("Long selected=checked; if(selected==null)return null; selected=used; return first.findById(selected);",
                "{Long selected=checked;if(selected==null)return null;first.findById(selected);} {Long selected=used;if(selected==null)return null;return first.findById(selected);}"));
        variants.put("prefix-write", handler.replace("selected=used; return first.findById(selected);", "outer((selected=used),first.findById(selected));return null;"));
        variants.put("scope-write", handler.replace("selected=used; return first.findById(selected);", "factory(selected=used).consume(first.findById(selected));return null;"));
        variants.put("coordinates", handler.replace("class Handler", "\uFEFFclass Handler").replace("Long selected=checked;", "String note=\"订单😀\"; Long selected=checked;")
                .replace("\n", "\r\n").replace(" @GetMapping", "\t@Deprecated @GetMapping"));
        variants.put("input-limit", handler.replace("selected==null", "selected==null" + "||checked==null".repeat(17)));
        variants.put("constant", handler.replace("selected==null", "false"));
        variants.put("deep-copy", handler.replace("Long selected=checked;", "Long selected=checked;" + "selected=checked;".repeat(80)));
        variants.put("constructor-scope", handler.replace("Long checked,Long used", "Order checked,Order used")
                .replace("Long selected=checked", "Order selected=checked")
                .replace("selected=used; return first.findById(selected);", "Object constructed=(selected=used).new Inner(){}; second.save(selected);return null;"));
        for (Map.Entry<String, String> variant : variants.entrySet()) {
            String entity = "constructor-scope".equals(variant.getKey()) ? ENTITY.replace("@Id Long id;", "@Id Long id; class Inner {}") : ENTITY;
            Path archive = fixture(entity, REPOSITORIES, variant.getValue());
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            Map<String, Object> facts = result.getBusinessRelationFacts();
            assertEquals("business-relation-graph/4", facts.get("schemaVersion"));
            assertEquals("java-analysis-worker-0.21.0", result.getAnalyzerVersion());
            if (variant.getKey().isEmpty()) {
                assertEquals(2, rows(facts, "predicates").size()); assertEquals(2, rows(facts, "operations").size());
                assertTrue(rows(facts, "predicates").stream().allMatch(predicate -> "WORKER_REPORTED_LEXICAL".equals(predicate.get("inputResolution"))));
                assertTrue(rows(facts, "operations").stream().allMatch(operation -> "WORKER_REPORTED_LEXICAL".equals(operation.get("argumentBindingResolution"))));
                Map<String, Object> predicate = rows(facts, "predicates").get(0);
                String checked = rootValue(facts, (String) rows(predicate, "inputs").get(0).get("valueId"));
                String used = root(facts, rows(facts, "operations").get(0)); assertNotEquals(checked, used);
            }
            if (Arrays.asList("side-effect", "input-limit").contains(variant.getKey()))
                assertEquals("UNRESOLVED", rows(facts, "predicates").get(0).get("inputResolution"));
            if ("input-limit".equals(variant.getKey())) assertTrue(facts.get("discoveryDebts").toString().contains("RELATION_PREDICATE_INPUT_LIMIT"));
            if ("scope-write".equals(variant.getKey())) {
                Map<String, Object> predicate = rows(facts, "predicates").get(0);
                assertNotEquals(rootValue(facts, (String) rows(predicate, "inputs").get(0).get("valueId")), root(facts, rows(facts, "operations").get(0)));
            }
            String output = System.getProperty("authz.java.inputs.fixtureDir");
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey()));
                Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    @Test
    void actualCrossFileCallsKeepIndependentArtifactsForServerArgumentAndReturnMapping() throws Exception {
        String handler = "class Handler { Gateway gateway;\n"
                + " @GetMapping(\"/read\") Object read(Long checked,Long used) { Long selected=checked; if(selected==null)return null; selected=used; return gateway.load(selected,checked); }\n"
                + " @PostMapping(\"/write\") void write(Order order) { gateway.update(order); }\n}";
        String gateway = "class Gateway { Service service;\n Object load(Long key,Long checked) { return service.load(key,checked); }\n void update(Order order) { service.update(order); }\n}";
        String service = "class Service { ReadRepository first; WriteRepository second;\n Object load(Long key,Long checked) { if(checked==null)return null; Long selected=key; first.findById(selected);return selected; }\n void update(Order order) { second.save(order); }\n}";
        Map<String, String> handlers = new LinkedHashMap<>(); handlers.put("", handler);
        handlers.put("same-line", handler.replace("return gateway.load(selected,checked);", "return gateway.load(selected,checked)==null?gateway.load(checked,selected):null;"));
        handlers.put("prefix-write", handler.replace("gateway.load(selected,checked)", "gateway.load(selected=checked,selected)"));
        handlers.put("field-argument", handler.replace("Gateway gateway;", "Gateway gateway; Long subject;").replace("gateway.load(selected,checked)", "gateway.load(this.subject,checked)"));
        handlers.put("coordinates", "\uFEFF" + handler.replace("Long selected=checked;", "String label=\"中文😀\"; Long selected=checked;").replace("\n", "\r\n").replace(" @GetMapping", "\t@Deprecated @GetMapping"));
        handlers.put("deep-copy", handler.replace("selected=used;", "selected=used;" + "selected=used;".repeat(80)));
        handlers.put("return-limit", handler); handlers.put("varargs", handler); handlers.put("shared-receiver", handler);
        for (Map.Entry<String, String> variant : handlers.entrySet()) {
            Path archive = directory.resolve("cross-file.zip");
            try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
                String actualHandler = variant.getValue().replace("Gateway gateway;", "Gateway reader; Gateway writer;")
                        .replace("gateway.load", "reader.load").replace("gateway.update", "writer.update");
                String actualGateway = "varargs".equals(variant.getKey()) ? gateway.replace("Long key,Long checked", "Long... keys").replace("service.load(key,checked)", "service.load(keys[0],keys[1])") : gateway;
                actualGateway = actualGateway.replace("Service service;", "Service reader; Service writer;").replace("service.load", "reader.load").replace("service.update", "writer.update");
                if ("shared-receiver".equals(variant.getKey())) { actualHandler = handler; actualGateway = gateway; }
                write(zip, "Order.java", ENTITY); write(zip, "Repositories.java", REPOSITORIES); write(zip, "Handler.java", actualHandler);
                write(zip, "Gateway.java", actualGateway);
                write(zip, "Service.java", "return-limit".equals(variant.getKey()) ? service.replace("Long selected=key;", java.util.stream.IntStream.range(0, 18).mapToObj(index -> "if(key==" + index + ")return key;").collect(java.util.stream.Collectors.joining()) + "Long selected=key;") : service);
                write(zip, "OtherGateway.java", "class OtherGateway { Object load(Long key,Long checked) { return checked; } }");
            }
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals(2, rows(result.getBusinessRelationFacts(), "operations").size());
            assertTrue(rows(result.getCallGraph(), "edges").size() >= 4);
            String output = System.getProperty("authz.java.calls.fixtureDir");
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey()));
                Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    @Test
    void actualReturnedValuesHaveIndependentArtifactsWithoutUpgradingWorkerLexicalProof() throws Exception {
        String handler = "class Handler { Gateway reader; Gateway writer;\n"
                + " @GetMapping(\"/read\") Object read(Long checked,Long used) { if(checked==null)return null; return reader.load(used,checked); }\n"
                + " @PostMapping(\"/write\") void write(Order order) { writer.update(order); }\n}";
        String gateway = "class Gateway { Service reader; Service writer;\n Object load(Long key,Long checked) { return reader.load(key,checked); }\n void update(Order order) { writer.update(order); }\n}";
        String service = "class Service { ReadRepository first; WriteRepository second; Picker picker;\n Object load(Long key,Long checked) { if(checked==null)return null; Long selected=picker.choose(key,checked); return first.findById(selected); }\n void update(Order order) { second.save(order); }\n}";
        String selectors = "class Picker { Relay relay;\n Long choose(Long primary,Long secondary) { Long selected=primary; return relay.echo(selected); }\n}\n"
                + "class Relay {\n Long echo(Long input) { return input; }\n}\nclass Decoy { Long choose(Long primary,Long secondary) { return secondary; } }";
        for (String variant : Arrays.asList("", "branches", "overload", "recursion", "field-return", "unknown-return", "prefix-write", "coordinates", "return-limit", "deep-copy")) {
            String actualSelectors = selectors, actualService = service, actualHandler = handler;
            if ("branches".equals(variant)) actualSelectors = selectors.replace("Long selected=primary;", "if(primary==null)return secondary; Long selected=primary;");
            if ("overload".equals(variant)) actualSelectors = selectors.replace("class Picker { Relay relay;", "class Picker { Relay relay; Long choose(Object primary,Object secondary) { return 99L; }");
            if ("recursion".equals(variant)) actualSelectors = selectors.replace("return relay.echo(selected);", "return choose(primary,secondary);");
            if ("field-return".equals(variant)) actualSelectors = selectors.replace("Relay relay;", "Relay relay; Long subject;").replace("return relay.echo(selected);", "return subject;");
            if ("unknown-return".equals(variant)) actualSelectors = selectors.replace("return relay.echo(selected);", "return external(selected);");
            if ("prefix-write".equals(variant)) { actualService = service.replace("picker.choose(key,checked)", "picker.choose(key=checked,key)"); actualSelectors = selectors.replace("Long selected=primary;", "Long selected=secondary;"); }
            if ("coordinates".equals(variant)) { actualSelectors = "\uFEFF" + selectors.replace("Long selected=primary;", "String label=\"中文😀\";Long selected=primary;").replace("\n", "\r\n"); actualHandler = handler.replace(" @GetMapping", "\t@Deprecated @GetMapping"); }
            if ("return-limit".equals(variant)) actualSelectors = selectors.replace("Long selected=primary;", java.util.stream.IntStream.range(0, 18).mapToObj(index -> "if(primary==" + index + ")return secondary;").collect(java.util.stream.Collectors.joining()) + "Long selected=primary;");
            if ("deep-copy".equals(variant)) actualSelectors = selectors.replace("Long selected=primary;", "Long selected=primary;" + "selected=primary;".repeat(80));
            Path archive = directory.resolve("returned-values.zip");
            try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
                write(zip, "Order.java", ENTITY); write(zip, "Repositories.java", REPOSITORIES); write(zip, "Handler.java", actualHandler);
                write(zip, "Gateway.java", gateway); write(zip, "Service.java", actualService); write(zip, "Selectors.java", actualSelectors);
            }
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals(2, rows(result.getBusinessRelationFacts(), "operations").size());
            assertEquals("UNRESOLVED", rows(result.getBusinessRelationFacts(), "operations").stream().filter(operation -> "load".equals(operation.get("methodName"))).findFirst().orElseThrow().get("argumentBindingResolution"));
            String output = System.getProperty("authz.java.returns.fixtureDir");
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant)); Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    private String rootValue(Map<String, Object> facts, String identity) {
        Map<String, Object> value = rows(facts, "values").stream().filter(row -> identity.equals(row.get("valueId"))).findFirst().orElseThrow();
        while ("COPY".equals(value.get("kind"))) {
            String previous = (String) ((List<?>) value.get("inputs")).get(0);
            value = rows(facts, "values").stream().filter(row -> previous.equals(row.get("valueId"))).findFirst().orElseThrow();
        }
        assertEquals("PARAMETER", value.get("kind")); return (String) value.get("valueId");
    }

    @Test
    void actualExpressionInputsRemainIndependentArtifactsWithoutClaimingWorkerEvaluation() throws Exception {
        String handler = "class Handler { Gateway reader; Gateway writer;\n"
                + " @GetMapping(\"/read\") Object read(Long checked,Long used) { if(checked==null)return null; return reader.load(used,checked); }\n"
                + " @PostMapping(\"/write\") void write(Order order) { writer.update(order); }\n}";
        String gateway = "class Gateway { Service reader; Service writer;\n Object load(Long key,Long checked) { return reader.load(key,checked); }\n void update(Order order) { writer.update(order); }\n}";
        String service = "class Service { ReadRepository first; WriteRepository second; Picker picker;\n Object load(Long key,Long checked) { if(checked==null)return null; Long selected=picker.choose(key,checked); return first.findById(selected); }\n void update(Order order) { second.save(order); }\n}";
        Map<String, String> expressions = new java.util.LinkedHashMap<>();
        expressions.put("", "relay.echo((primary == null ? secondary : selected) + 1L)");
        expressions.put("cast", "relay.echo((long)(primary+secondary))");
        expressions.put("unary", "relay.echo(~(-primary))");
        expressions.put("unary-plus", "relay.echo(+primary)");
        expressions.put("unary-not", "relay.echo(!(primary==null) ? primary : secondary)");
        expressions.put("short-and", "relay.echo(primary!=null && secondary!=null ? primary : secondary)");
        expressions.put("short-or", "relay.echo(primary==null || secondary==null ? primary : secondary)");
        expressions.put("branch-call", "primary==null ? secondary : relay.echo(selected)");
        expressions.put("local-copy", "relay.echo(selected)");
        expressions.put("condition-write", "relay.echo((primary=secondary)!=null ? primary : secondary)");
        expressions.put("binary-write", "relay.echo((primary=secondary)+primary)");
        expressions.put("increment", "relay.echo(primary++ + primary)");
        expressions.put("field", "relay.echo(this.subject + primary)");
        expressions.put("unknown-call", "relay.echo(external(primary)+secondary)");
        expressions.put("deep-expression", "relay.echo(primary" + "+1L".repeat(35) + ")");
        expressions.put("coordinates", expressions.get(""));
        for (com.github.javaparser.ast.expr.BinaryExpr.Operator operator : com.github.javaparser.ast.expr.BinaryExpr.Operator.values()) {
            String input = "primary" + operator.asString() + "secondary";
            if (Arrays.asList("OR", "AND").contains(operator.name())) input = "(primary!=null)" + operator.asString() + "(secondary!=null)";
            if (Arrays.asList("OR", "AND", "EQUALS", "NOT_EQUALS", "LESS", "GREATER", "LESS_EQUALS", "GREATER_EQUALS").contains(operator.name())) input = "(" + input + ")?primary:secondary";
            expressions.put("operator-" + operator.name().toLowerCase(java.util.Locale.ROOT), "relay.echo(" + input + ")");
        }
        for (Map.Entry<String, String> variant : expressions.entrySet()) {
            String selectors = "class Picker { Relay relay; Long subject;\n Long choose(Long primary,Long secondary) { Long selected=primary; return " + variant.getValue() + "; }\n}\n"
                    + "class Relay {\n Long echo(Long input) { return input; }\n}\nclass Decoy { Long choose(Long primary,Long secondary) { return secondary; } }";
            if ("local-copy".equals(variant.getKey())) selectors = selectors.replace("selected=primary;", "selected=primary+secondary;");
            if ("coordinates".equals(variant.getKey())) selectors = "\uFEFF" + selectors.replace("Long selected=primary;", "String label=\"中文😀\"; Long selected=primary;").replace("\n", "\r\n");
            Path archive = directory.resolve("expression-values.zip");
            try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
                write(zip, "Order.java", ENTITY); write(zip, "Repositories.java", REPOSITORIES); write(zip, "Handler.java", handler);
                write(zip, "Gateway.java", gateway); write(zip, "Service.java", service); write(zip, "Selectors.java", selectors);
            }
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals(2, rows(result.getBusinessRelationFacts(), "operations").size());
            assertEquals("UNRESOLVED", rows(result.getBusinessRelationFacts(), "operations").stream().filter(operation -> "load".equals(operation.get("methodName"))).findFirst().orElseThrow().get("argumentBindingResolution"));
            String output = System.getProperty("authz.java.expressions.fixtureDir");
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey())); Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    @Test
    void actualStatementJoinsHaveIndependentArtifactsWithoutUpgradingWorkerDefinitions() throws Exception {
        String handler = "class Handler { Gateway reader; Gateway writer;\n"
                + " @GetMapping(\"/read\") Object read(Long checked,Long used) { if(checked==null)return null; return reader.load(used,checked); }\n"
                + " @PostMapping(\"/write\") void write(Order order) { writer.update(order); }\n}";
        String gateway = "class Gateway { Service reader; Service writer;\n Object load(Long key,Long checked) { return reader.load(key,checked); }\n void update(Order order) { writer.update(order); }\n}";
        String service = "class Service { ReadRepository first; WriteRepository second; Picker picker;\n Object load(Long key,Long checked) { if(checked==null)return null; Long selected=picker.choose(key,checked); return first.findById(selected); }\n void update(Order order) { second.save(order); }\n}";
        Map<String, String> bodies = new java.util.LinkedHashMap<>();
        bodies.put("", "Long selected=primary; if(primary==null){selected=secondary;}else{selected=relay.echo(primary);} return selected;");
        bodies.put("no-else", "Long selected=primary; if(primary==null){selected=secondary;} return selected;");
        bodies.put("uninitialized", "Long selected; if(primary==null){selected=secondary;}else{selected=primary;} return selected;");
        bodies.put("uninitialized-no-else", "Long selected; if(primary==null){selected=secondary;} return selected;");
        bodies.put("call-condition", "Long selected=primary; if(chooseFirst(primary)){selected=secondary;}else{selected=relay.echo(primary);} return selected;");
        bodies.put("condition-other-write", "Long selected=primary; if((secondary=primary)!=null){selected=secondary;}else{selected=primary;} return selected;");
        bodies.put("then-exit", "Long selected=primary; if(primary==null){selected=secondary; return secondary;}else{selected=relay.echo(primary);} return selected;");
        bodies.put("else-exit", "Long selected=primary; if(primary==null){selected=secondary;}else{selected=primary; throw new IllegalStateException();} return selected;");
        bodies.put("both-exit", "Long selected=primary; if(primary==null){selected=secondary; return primary;}else{selected=primary; return secondary;} return selected;");
        bodies.put("nested", "Long selected=primary; if(primary==null){if(secondary==null){selected=1L;}else{selected=secondary;}}else{selected=relay.echo(primary);} return selected;");
        bodies.put("sequential", "Long selected=primary; if(primary==null){selected=secondary;} if(secondary==null){selected=2L;} return selected;");
        bodies.put("two-symbols", "Long selected=primary; Long other=secondary; if(primary==null){selected=secondary;other=primary;}else{selected=primary;other=secondary;} return selected+other;");
        bodies.put("compound", "Long selected=primary; if(primary==null){selected+=secondary;}else{selected=primary;} return selected;");
        bodies.put("condition-write", "Long selected=primary; if((selected=secondary)!=null){selected=primary;} return selected;");
        bodies.put("loop", "Long selected=primary; if(primary==null){for(int index=0;index<2;index++){selected=secondary;}}else{selected=primary;} return selected;");
        bodies.put("try-finally", "Long selected=primary; if(primary==null){try{selected=primary;}finally{selected=secondary;}}else{selected=primary;} return selected;");
        bodies.put("switch", "Long selected=primary; if(primary==null){switch(secondary.intValue()){case 1:selected=secondary;break;default:selected=primary;}}else{selected=primary;} return selected;");
        bodies.put("shadow", "Long selected=primary; if(primary==null){Long selected=secondary;}else{selected=primary;} return selected;");
        bodies.put("unknown-branch", "Long selected=primary; if(primary==null){selected=external(primary);}else{selected=primary;} return selected;");
        bodies.put("nested-exit", "Long selected=primary; if(primary==null){if(secondary==null){return 1L;}else{throw new IllegalStateException();}}else{selected=relay.echo(primary);} return selected;");
        bodies.put("opaque-before-return", "Long selected=primary; if(primary==null){for(int index=0;index<2;index++){selected=secondary;}return secondary;}else{selected=primary;} return selected;");
        bodies.put("deep-join", "Long selected=primary;" + "if(primary==null){".repeat(35) + "selected=secondary;" + "}".repeat(35) + "return selected;");
        bodies.put("coordinates", bodies.get(""));
        for (Map.Entry<String, String> variant : bodies.entrySet()) {
            String selectors = "class Picker { Relay relay;\n Long choose(Long primary,Long secondary) { " + variant.getValue() + " }\n}\n"
                    + "class Relay {\n Long echo(Long input) { return input; }\n}\nclass Decoy { Long choose(Long primary,Long secondary) { return secondary; } }";
            if ("call-condition".equals(variant.getKey())) selectors = selectors.replace("class Picker { Relay relay;", "class Picker { Relay relay; boolean chooseFirst(Long input) { return input==null; }");
            if ("coordinates".equals(variant.getKey())) selectors = "\uFEFF" + selectors.replace("Long selected=primary;", "String label=\"中文😀\"; Long selected=primary;").replace("\n", "\r\n");
            Path archive = directory.resolve("statement-join-values.zip");
            try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
                write(zip, "Order.java", ENTITY); write(zip, "Repositories.java", REPOSITORIES); write(zip, "Handler.java", handler);
                write(zip, "Gateway.java", gateway); write(zip, "Service.java", service); write(zip, "Selectors.java", selectors);
            }
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals(2, rows(result.getBusinessRelationFacts(), "operations").size());
            assertEquals("UNRESOLVED", rows(result.getBusinessRelationFacts(), "operations").stream().filter(operation -> "load".equals(operation.get("methodName"))).findFirst().orElseThrow().get("argumentBindingResolution"));
            String output = System.getProperty("authz.java.joins.fixtureDir");
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey())); Files.copy(archive, target.resolve("source.zip"), StandardCopyOption.REPLACE_EXISTING);
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    private Map<String, Object> argument(Map<String, Object> facts, Map<String, Object> operation) {
        String identity = (String) ((List<?>) operation.get("argumentValueRefs")).get(0);
        return rows(facts, "values").stream().filter(value -> identity.equals(value.get("valueId"))).findFirst().orElseThrow();
    }

    private String root(Map<String, Object> facts, Map<String, Object> operation) {
        Map<String, Object> current = argument(facts, operation);
        while ("COPY".equals(current.get("kind"))) {
            String identity = (String) ((List<?>) current.get("inputs")).get(0);
            current = rows(facts, "values").stream().filter(value -> identity.equals(value.get("valueId"))).findFirst().orElseThrow();
        }
        assertEquals("PARAMETER", current.get("kind")); return (String) current.get("valueId");
    }

    @Test
    void actualPredicateSyntaxVariantsEmitIndependentFixturesWithoutLabels() throws Exception {
        String handler = "class Handler { ReadRepository first; WriteRepository second;\n"
                + " @GetMapping(\"/read\") Object read(Long tenant,Long expected,Long id,boolean delegated) { if(tenant==expected && id!=null)return first.findById(id);return null; }\n"
                + " @PostMapping(\"/write\") void write(Order order,boolean allowed) { if(!allowed)return; second.save(order); }\n}";
        Map<String, String> variants = new LinkedHashMap<>(); variants.put("and", handler);
        variants.put("or", handler.replace("tenant==expected && id!=null", "tenant==expected || id!=null"));
        variants.put("negated-or", handler.replace("tenant==expected && id!=null", "!(tenant!=expected || id==null)"));
        variants.put("nested", handler.replace("tenant==expected && id!=null", "tenant==expected && (id!=null || delegated)"));
        variants.put("bitwise", handler.replace("tenant==expected && id!=null", "(tenant==expected) & (id!=null)"));
        variants.put("arithmetic", handler.replace("tenant==expected && id!=null", "tenant+1==expected && id!=null"));
        variants.put("constant", handler.replace("tenant==expected && id!=null", "false"));
        variants.put("coordinates", handler.replace("class Handler", "\uFEFFclass Handler").replace("if(tenant", "String note=\"订单😀\";if(tenant")
                .replace("\n", "\r\n").replace(" @GetMapping", "\t@Deprecated @GetMapping"));
        variants.put("reassigned", handler.replace("if(tenant==expected && id!=null)return first.findById(id);",
                "Long selected=tenant;if(selected==expected && id!=null){selected=id;return first.findById(selected);}"));
        String output = System.getProperty("authz.java.relations.fixtureDir");
        if (output != null && !output.isBlank()) assertFalse(Files.exists(Paths.get(output)), "new fixture directory required");
        for (Map.Entry<String, String> variant : variants.entrySet()) {
            Path archive = fixture(ENTITY, REPOSITORIES, variant.getValue());
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals("business-relation-graph/4", result.getBusinessRelationFacts().get("schemaVersion"));
            assertEquals(2, rows(result.getBusinessRelationFacts(), "predicates").size());
            assertEquals(2, rows(result.getBusinessRelationFacts(), "operations").size());
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey()));
                Files.copy(archive, target.resolve("source.zip"));
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    @Test
    void actualSingletonAndLexicalBoundaryFixturesRetainTheirWorkerOperations() throws Exception {
        String single = "class Handler { ReadRepository repository;\n"
                + " @GetMapping(\"/read\") Object read(Long id) { if(id==null)return null;return repository.findById(id); }\n}";
        Map<String, String> variants = new LinkedHashMap<>(); variants.put("single", single);
        variants.put("unicode-receiver", single.replace("repository", "仓库").replace("if(id==null)return null;", ""));
        StringBuilder many = new StringBuilder("class Handler {\n");
        for (int index = 0; index < 60; index++) many.append(" ReadRepository repository").append(index).append(";\n");
        for (int index = 0; index < 60; index++) many.append(" @GetMapping(\"/read/").append(index).append("\") Object read").append(index)
                .append("(Long id) { return repository").append(index).append(".findById(id); }\n");
        many.append("}\n"); variants.put("sixty-resources", many.toString());
        List<String> paths = new ArrayList<>();
        for (int index = 0; index < 13; index++) paths.add("\"/alias/" + index + "\"");
        variants.put("thirteen-mounts", single.replace("@GetMapping(\"/read\")", "@GetMapping({" + String.join(",", paths) + "})"));
        variants.put("downstream", "class Handler { Service service;\n @GetMapping(\"/read\") Object read(Long id) { return service.lookup(id); }\n}");
        String output = System.getProperty("authz.java.singleton.fixtureDir");
        if (output != null && !output.isBlank()) assertFalse(Files.exists(Paths.get(output)), "new fixture directory required");
        for (Map.Entry<String, String> variant : variants.entrySet()) {
            Path archive = fixture(ENTITY, REPOSITORIES, variant.getValue());
            if ("downstream".equals(variant.getKey())) {
                try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
                    write(zip, "Order.java", ENTITY); write(zip, "Repositories.java", REPOSITORIES); write(zip, "Handler.java", variant.getValue());
                    write(zip, "Service.java", "class Service { ReadRepository 仓库; Object lookup(Long id) { return 仓库.findById(id); } }");
                }
            }
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals("business-relation-graph/4", result.getBusinessRelationFacts().get("schemaVersion"));
            assertEquals("sixty-resources".equals(variant.getKey()) ? 60 : 1, rows(result.getBusinessRelationFacts(), "operations").size(), variant.getKey());
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey()));
                Files.copy(archive, target.resolve("source.zip"));
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    @Test
    void actualCheckUseFixturesRetainTypedAndUnresolvedSourceDistinctions() throws Exception {
        String signature = "long checked,long expected,long used,boolean allowed";
        Map<String, String> bodies = new LinkedHashMap<>();
        bodies.put("direct", "if(checked!=expected)return null;return repository.findById(checked);");
        bodies.put("different", "if(checked!=expected)return null;return repository.findById(used);");
        bodies.put("right", "if(expected<checked)return null;return repository.findById(checked);");
        bodies.put("or", "if(!(checked==expected||allowed))return null;return repository.findById(checked);");
        bodies.put("and", "if(!(checked==expected&&allowed))return null;return repository.findById(checked);");
        bodies.put("not", "if(!(checked==expected))return null;return repository.findById(checked);");
        bodies.put("copy", "long copied=checked;if(checked!=expected)return null;return repository.findById(copied);");
        bodies.put("reassigned", "if(checked!=expected)return null;checked=used;return repository.findById(checked);");
        bodies.put("boxed", bodies.get("direct")); bodies.put("string", bodies.get("direct"));
        bodies.put("floating", bodies.get("direct")); bodies.put("array", bodies.get("direct"));
        bodies.put("boolean", bodies.get("direct")); bodies.put("promoted", bodies.get("right"));
        bodies.put("varargs", bodies.get("direct")); bodies.put("unicode", bodies.get("direct"));
        for (String primitive : List.of("byte", "short", "int", "float")) bodies.put(primitive, bodies.get("direct"));
        bodies.put("branch", "if(checked==expected)return repository.findById(checked);return null;");
        bodies.put("branch-block", "if(checked==expected){return repository.findById(checked);}return null;");
        bodies.put("narrowing", "byte copied=(byte)checked;if(checked!=expected)return null;return repository.findById(copied);");
        String output = System.getProperty("authz.java.constraints.fixtureDir");
        if (output != null && !output.isBlank()) assertFalse(Files.exists(Paths.get(output)), "new fixture directory required");
        for (Map.Entry<String, String> variant : bodies.entrySet()) {
            String parameters = signature;
            if ("boxed".equals(variant.getKey())) parameters = signature.replace("long", "Long");
            if ("string".equals(variant.getKey())) parameters = signature.replace("long", "String");
            if ("floating".equals(variant.getKey())) parameters = signature.replace("long", "double");
            if ("array".equals(variant.getKey())) parameters = signature.replace("long", "long[]");
            if ("boolean".equals(variant.getKey())) parameters = signature.replace("long", "boolean");
            if ("promoted".equals(variant.getKey())) parameters = "char checked,int expected,long used,boolean allowed";
            if ("varargs".equals(variant.getKey())) parameters = "long[] checked,long... expected";
            if (List.of("byte", "short", "int", "float").contains(variant.getKey())) parameters = signature.replace("long", variant.getKey());
            String handler = "class Handler { ReadRepository repository;\n @GetMapping(\"/read\") Object read(" + parameters + ") { " + variant.getValue() + " }\n}";
            if ("unicode".equals(variant.getKey())) handler = handler.replace("\n", "\r\n\t").replace("if(", "String note=\"订单😀\";if(");
            Path archive = fixture(ENTITY, REPOSITORIES, handler);
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals(1, rows(result.getBusinessRelationFacts(), "operations").size(), variant.getKey());
            assertFalse(rows(result.getBusinessRelationFacts(), "predicates").isEmpty(), variant.getKey());
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey()));
                Files.copy(archive, target.resolve("source.zip"));
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    @Test
    void actualExitBranchFixturesPreserveLocalEvaluationAndFollowingPathState() throws Exception {
        Map<String, String> bodies = new LinkedHashMap<>();
        bodies.put("direct", "if(checked==expected)return repository.findById(checked);return null;");
        bodies.put("block", "if(checked==expected){return repository.findById(checked);}return null;");
        bodies.put("or", "if(checked==expected||allowed)return repository.findById(checked);return null;");
        bodies.put("and", "if(checked==expected&&allowed)return repository.findById(checked);return null;");
        bodies.put("assignment", "if(checked==expected)return repository.findById(checked=used);return repository.findById(checked);");
        bodies.put("nested-call", "if(checked==expected)return repository.findById(forward(checked=used));return repository.findById(checked);");
        bodies.put("throw", "if(checked==expected)throw error(repository.findById(checked));return null;");
        bodies.put("nested-return", "if(checked==expected)return forward(repository.findById(checked));return null;");
        bodies.put("statement", "if(checked==expected)repository.findById(checked);return null;");
        bodies.put("multi-statement", "if(checked==expected){long copied=checked;return repository.findById(copied);}return null;");
        bodies.put("else", "if(checked==expected)return repository.findById(checked);else return null;");
        bodies.put("impure", "if(allow(checked))return repository.findById(checked);return null;");
        bodies.put("narrowing", "if(checked==expected)return repository.findById((byte)checked);return null;");
        bodies.put("unicode", bodies.get("direct"));
        Set<String> unresolved = Set.of("nested-call", "statement", "multi-statement", "else", "impure", "narrowing");
        String output = System.getProperty("authz.java.exitbranch.fixtureDir");
        if (output != null && !output.isBlank()) assertFalse(Files.exists(Paths.get(output)), "new fixture directory required");
        for (Map.Entry<String, String> variant : bodies.entrySet()) {
            String handler = "class Handler { ReadRepository repository;\n @GetMapping(\"/read\") Object read(long checked,long expected,long used,boolean allowed) { " + variant.getValue() + " }\n}";
            if ("unicode".equals(variant.getKey())) handler = handler.replace("\n", "\r\n\t").replace("if(", "String note=\"订单😀\";if(");
            Path archive = fixture(ENTITY, REPOSITORIES, handler);
            AnalysisResult result = new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()).analyze(request(archive));
            assertEquals("java-analysis-worker-0.21.0", result.getAnalyzerVersion());
            Map<String, Object> facts = result.getBusinessRelationFacts(); List<Map<String, Object>> operations = rows(facts, "operations");
            boolean following = Set.of("assignment", "nested-call").contains(variant.getKey());
            assertEquals(following ? 2 : 1, operations.size(), variant.getKey());
            assertEquals(unresolved.contains(variant.getKey()) ? "UNRESOLVED" : "WORKER_REPORTED_LEXICAL",
                    operations.get(0).get("argumentBindingResolution"), variant.getKey());
            if (following) {
                assertEquals("WORKER_REPORTED_LEXICAL", operations.get(1).get("argumentBindingResolution"));
                assertEquals("PARAMETER", argument(facts, operations.get(1)).get("kind"));
                assertEquals(0, argument(facts, operations.get(1)).get("assignmentVersion"));
            }
            if ("assignment".equals(variant.getKey())) {
                assertEquals("COPY", argument(facts, operations.get(0)).get("kind"));
                assertNotEquals(root(facts, operations.get(0)), root(facts, operations.get(1)));
            }
            if (output != null && !output.isBlank()) {
                Path target = Files.createDirectories(Paths.get(output, variant.getKey()));
                Files.copy(archive, target.resolve("source.zip"));
                new ObjectMapper().writerWithDefaultPrettyPrinter().writeValue(target.resolve("worker-result.json").toFile(), result);
            }
        }
    }

    private Path fixture(String entity, String repositories, String handler) throws Exception {
        Path archive = directory.resolve("source.zip");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(archive))) {
            write(zip, "Order.java", entity); write(zip, "Repositories.java", repositories); write(zip, "Handler.java", handler);
        }
        return archive;
    }

    private void write(ZipOutputStream zip, String file, String source) throws Exception {
        zip.putNextEntry(new ZipEntry(file)); zip.write(source.getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
    }

    private AnalysisRequest request(Path archive) {
        AnalysisRequest request = new AnalysisRequest(); request.setArtifactPath(archive.toString()); request.setEngine("JAVA_DEEP");
        request.setAnalysisRunId("java-business-fixture");
        request.setProfile("DEEP"); request.setAnalyzerOptions(Collections.singletonMap("rulePack", Collections.singletonMap("rules", Collections.emptyList())));
        return request;
    }
    private Map<String, Object> export(Path archive) throws Exception {
        return new JavaBusinessRelationExporter().export(new ArtifactTextExtractor().extractDetailed(request(archive)), CancellationSignal.NONE);
    }
    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Map<String, Object> value, String key) { return (List<Map<String, Object>>) value.get(key); }
    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) { return (Map<String, Object>) value; }
}
