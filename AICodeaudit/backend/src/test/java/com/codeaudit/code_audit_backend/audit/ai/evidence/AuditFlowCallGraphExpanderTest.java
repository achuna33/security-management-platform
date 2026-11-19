package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.zip.*;
import static org.junit.jupiter.api.Assertions.*;

class AuditFlowCallGraphExpanderTest {
    @TempDir Path directory;

    @Test
    void carriesBoundWorkerDiscoveryDebtsAndRejectsMalformedOrOversizedDebtRows() {
        AuditRunContext context = new AuditRunContext(); context.setArtifactSha256("artifact");
        Map<String, Object> root = plainNode("root", "load");
        List<EntryVariant> entries = Arrays.asList(entry(root, "/one"), entry(root, "/two"));
        Map<String, Object> facts = facts(context, Collections.singletonList(root), Collections.emptyList());
        facts.put("completeness", "PARTIAL");
        facts.put("discoveryDebts", Arrays.asList("CALL_TARGET_UNRESOLVED:root:3", 17, "", new String(new char[1025]).replace('\0', 'x')));
        AuditFlowCallGraphExpander.Expansion expansion = AuditFlowCallGraphExpander.expand(context, facts, entries);
        assertTrue(expansion.debts.contains("FLOW_WORKER_GRAPH_PARTIAL"));
        assertTrue(expansion.debts.contains("FLOW_WORKER_GRAPH:CALL_TARGET_UNRESOLVED:root:3"));
        assertTrue(expansion.debts.contains("FLOW_WORKER_GRAPH_DEBT_INVALID"));
        facts.put("discoveryDebts", Collections.nCopies(501, "CALL_TARGET_UNRESOLVED:root:3"));
        assertTrue(AuditFlowCallGraphExpander.expand(context, facts, entries).debts.contains("FLOW_WORKER_GRAPH_DEBTS_LIMIT"));
        facts.put("discoveryDebts", "not-an-array");
        assertTrue(AuditFlowCallGraphExpander.expand(context, facts, entries).debts.contains("FLOW_WORKER_GRAPH_DEBTS_INVALID"));
        facts.remove("discoveryDebts"); facts.put("schemaVersion", "java-source-call-graph/1");
        assertTrue(AuditFlowCallGraphExpander.expand(context, facts, entries).debts.contains("FLOW_WORKER_GRAPH_DEBTS_INVALID"));
        assertTrue(AuditFlowCallGraphExpander.expand(context, facts, entries).debts.contains("FLOW_WORKER_GRAPH_PARTIAL"));
        facts.remove("_snapshotSourceBinding");
        assertEquals(Collections.singleton("FLOW_CALL_GRAPH_ARTIFACT_UNBOUND"),
                AuditFlowCallGraphExpander.expand(context, facts, entries).debts);
    }

    @Test
    void sixLanguageFrozenGraphReachesResourcesOutsideHandlersWithoutCallingWorkerEdgesProof() throws Exception {
        for (String extension : Arrays.asList("java", "go", "js", "py", "php", "cs")) {
            String first = method(extension, "read", "service.dispatch(id)");
            String second = method(extension, "write", "service.dispatch(id)");
            String downstream = method(extension, "dispatch", "store.save(id)");
            Map<String, String> files = new LinkedHashMap<String, String>();
            files.put("Handler." + extension, source(extension, "Handler", first + "\n" + second));
            files.put("Store." + extension, source(extension, "Store", downstream));
            Path archive = directory.resolve(extension + ".zip");
            try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
                for (Map.Entry<String, String> file : files.entrySet()) {
                    output.putNextEntry(new ZipEntry(file.getKey()));
                    output.write(file.getValue().getBytes(StandardCharsets.UTF_8)); output.closeEntry();
                }
            }
            AuditRunContext context = context(archive);
            List<Map<String, Object>> nodes = Arrays.asList(
                    node(files, "Handler." + extension, "read", first, extension),
                    node(files, "Handler." + extension, "write", second, extension),
                    node(files, "Store." + extension, "dispatch", downstream, extension));
            List<Map<String, Object>> edges = Arrays.asList(edge("Handler." + extension + "#read", "Store." + extension + "#dispatch"),
                    edge("Handler." + extension + "#write", "Store." + extension + "#dispatch"));
            Map<String, Object> facts = facts(context, nodes, edges);
            List<EntryVariant> entries = Arrays.asList(entry(nodes.get(0), "/one"), entry(nodes.get(1), "/two"));
            try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null,
                    SourceMethodBoundary.fromSnapshotFacts(facts, context.getArtifactSha256()))) {
                List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(context, session, entries, facts);
                AuditScopeDefinition scope = planned.stream().map(AuditPlanUnit::getScopeDefinition)
                        .filter(value -> "FLOW".equals(value.getKind())).findFirst().orElseThrow(AssertionError::new);
                assertEquals(2, scope.getEntryKeys().size(), extension);
                assertTrue(scope.getObservations().stream().allMatch(row -> ("Store." + extension).equals(row.get("file"))), extension);
                assertTrue(scope.getObservations().stream().allMatch(row -> row.get("callPath") instanceof List), extension);
                assertTrue(scope.getObservations().toString().contains("WORKER_REPORTED_CALL_NOT_EXECUTION_PROOF"));
                List<EntryVariant> reversed = new ArrayList<EntryVariant>(entries); Collections.reverse(reversed);
                List<Map<String, Object>> reversedNodes = new ArrayList<Map<String, Object>>(nodes); Collections.reverse(reversedNodes);
                List<Map<String, Object>> reversedEdges = new ArrayList<Map<String, Object>>(edges); Collections.reverse(reversedEdges);
                assertEquals(AuditRunContext.digest(planned), AuditRunContext.digest(AuditFlowScopePlanner.plan(context,
                        session, reversed, facts(context, reversedNodes, reversedEdges))));
                facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), false));
                List<AuditPlanUnit> unbound = AuditFlowScopePlanner.plan(context, session, entries, facts);
                assertTrue(unbound.stream().noneMatch(unit -> "FLOW".equals(unit.getScopeDefinition().getKind())));
                assertTrue(unbound.toString().contains("FLOW_CALL_GRAPH_ARTIFACT_UNBOUND"));
            }
        }
    }

    @Test
    void repeatedDownstreamMethodsAreRegroupedByExposedEntryBeforeMemberSharding() throws Exception {
        StringBuilder calls = new StringBuilder(); StringBuilder methods = new StringBuilder();
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> edges = new ArrayList<Map<String, Object>>();
        Map<String, Object> read = plainNode("Handler.java#read", "read");
        Map<String, Object> write = plainNode("Handler.java#write", "write");
        nodes.add(read); nodes.add(write);
        for (int index = 0; index < 12; index++) {
            calls.append(" store.helper").append(index).append("();");
            methods.append(" void helper").append(index).append("() { repository.save(id); }");
            Map<String, Object> node = plainNode("Store.java#helper" + index, "helper" + index);
            node.put("file", "Store.java"); nodes.add(node);
            edges.add(edge("Handler.java#read", "Store.java#helper" + index));
            edges.add(edge("Handler.java#write", "Store.java#helper" + index));
        }
        Path archive = directory.resolve("repeated.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) {
            output.putNextEntry(new ZipEntry("Handler.java"));
            output.write(("class Handler { void read() {" + calls + "} void write() {" + calls + "} }").getBytes(StandardCharsets.UTF_8));
            output.closeEntry(); output.putNextEntry(new ZipEntry("Store.java"));
            output.write(("class Store {" + methods + "}").getBytes(StandardCharsets.UTF_8)); output.closeEntry();
        }
        AuditRunContext context = context(archive); Map<String, Object> facts = facts(context, nodes, edges);
        try (ProjectArchiveSession session = ProjectArchiveSession.openSnapshot(context, null)) {
            AuditScopeDefinition flow = AuditFlowScopePlanner.plan(context, session, Arrays.asList(entry(read, "/one"), entry(write, "/two")), facts)
                    .stream().map(AuditPlanUnit::getScopeDefinition).filter(scope -> "FLOW".equals(scope.getKind())).findFirst().get();
            assertEquals(2, flow.getEntryKeys().size()); assertEquals(24, flow.getObservations().size());
            for (String member : flow.getEntryKeys()) {
                assertEquals(12, flow.getObservations().stream().filter(row -> member.equals(row.get("entryKey"))).count());
            }
        }
    }

    @Test
    void unresolvedTargetsCyclesAndDuplicateIdsRetainDiscoveryDebt() throws Exception {
        AuditRunContext context = context(emptyArchive());
        Map<String, Object> root = plainNode("root", "read");
        Map<String, Object> target = plainNode("target", "apply");
        List<EntryVariant> entries = Arrays.asList(entry(root, "/one"), entry(root, "/two"));
        Map<String, Object> facts = facts(context, Arrays.asList(root, target),
                Arrays.asList(edge("root", "target"), edge("target", "root"), edge("root", "missing")));
        AuditFlowCallGraphExpander.Expansion expansion = AuditFlowCallGraphExpander.expand(context, facts, entries);
        assertTrue(expansion.debts.toString().contains("FLOW_GRAPH_TARGET_UNRESOLVED"));
        assertTrue(expansion.debts.toString().contains("FLOW_ALTERNATE_OR_RECURSIVE_CALL_PATH"));
        facts.put("nodes", Arrays.asList(root, target, plainNode("target", "other")));
        expansion = AuditFlowCallGraphExpander.expand(context, facts, entries);
        assertTrue(expansion.debts.toString().contains("FLOW_GRAPH_ID_AMBIGUOUS"));
        assertTrue(expansion.targets.values().stream().allMatch(List::isEmpty));
    }

    @Test
    void depthTargetAndGraphInputLimitsAreExplicitRatherThanSilentTruncation() throws Exception {
        AuditRunContext context = context(emptyArchive());
        List<Map<String, Object>> nodes = new ArrayList<Map<String, Object>>();
        List<Map<String, Object>> edges = new ArrayList<Map<String, Object>>();
        for (int index = 0; index < 80; index++) {
            nodes.add(plainNode("method-" + index, "method" + index));
            if (index > 0) edges.add(edge("method-0", "method-" + index));
        }
        List<EntryVariant> entries = Arrays.asList(entry(nodes.get(0), "/one"), entry(nodes.get(0), "/two"));
        Map<String, Object> facts = facts(context, nodes, edges);
        AuditFlowCallGraphExpander.Expansion expansion = AuditFlowCallGraphExpander.expand(context, facts, entries);
        assertTrue(expansion.targets.values().stream().allMatch(targets -> targets.size() == 64));
        assertTrue(expansion.debts.toString().contains("FLOW_CALL_TARGET_LIMIT"));
        edges.clear();
        for (int index = 1; index < 10; index++) edges.add(edge("method-" + (index - 1), "method-" + index));
        expansion = AuditFlowCallGraphExpander.expand(context, facts, entries);
        assertTrue(expansion.targets.values().stream().allMatch(targets -> targets.size() == 6));
        assertTrue(expansion.debts.toString().contains("FLOW_CALL_DEPTH_LIMIT"));
        facts.put("edges", Collections.nCopies(100001, edges.get(0)));
        assertTrue(AuditFlowCallGraphExpander.expand(context, facts, entries).debts.toString().contains("FLOW_CALL_GRAPH_INPUT_LIMIT"));
    }

    private Map<String, Object> node(Map<String, String> files, String file, String name, String body, String extension) {
        Map<String, Object> node = plainNode(file + "#" + name, name); node.put("file", file);
        String source = files.get(file); int start = source.indexOf(body);
        node.put("startLine", source.substring(0, start).split("\n", -1).length);
        node.put("endLine", source.substring(0, start + body.length()).split("\n", -1).length);
        Map<String, Object> boundary = new LinkedHashMap<String, Object>();
        boundary.put("contractVersion", 2); boundary.put("file", file); boundary.put("methodName", name);
        boundary.put("qualifiedName", file + "#" + name);
        boundary.put("sourceSha256", SourceEvidenceBundle.sha256(source.getBytes(StandardCharsets.UTF_8)));
        boundary.put("byteStart", source.substring(0, start).getBytes(StandardCharsets.UTF_8).length);
        boundary.put("byteEndExclusive", source.substring(0, start + body.length()).getBytes(StandardCharsets.UTF_8).length);
        boundary.put("parser", parser(extension)); boundary.put("parserVersion", "fixture/1");
        boundary.put("parseStatus", "PARSED"); boundary.put("bodyState", "BODY_PRESENT"); node.put("sourceBoundary", boundary);
        return node;
    }

    private Map<String, Object> plainNode(String key, String name) {
        Map<String, Object> node = new LinkedHashMap<String, Object>();
        node.put("logicalId", key); node.put("id", "storage:" + key); node.put("file", "Handler.java");
        node.put("name", name); node.put("className", "Handler"); node.put("startLine", 1); node.put("endLine", 1); return node;
    }

    private EntryVariant entry(Map<String, Object> node, String route) {
        EntryRecord record = new EntryRecord(); record.setLogicalId((String) node.get("logicalId"));
        record.setFilePath((String) node.get("file")); record.setMethodName((String) node.get("name"));
        record.setClassName((String) node.get("className")); record.setLine(((Number) node.get("startLine")).intValue());
        record.setRoute(route); record.setHttpMethod("GET"); return EntryVariant.from(3L, record);
    }

    private Map<String, Object> edge(String caller, String callee) {
        Map<String, Object> edge = new LinkedHashMap<String, Object>();
        edge.put("callerId", caller); edge.put("calleeId", callee); edge.put("line", 1); return edge;
    }

    private Map<String, Object> facts(AuditRunContext context, List<Map<String, Object>> nodes, List<Map<String, Object>> edges) {
        Map<String, Object> facts = new LinkedHashMap<String, Object>();
        facts.put("_snapshotSourceBinding", Arrays.asList("worker-boundary/2", context.getArtifactSha256(), true));
        facts.put("nodes", nodes); facts.put("edges", edges); return facts;
    }

    private Path emptyArchive() throws Exception {
        Path archive = directory.resolve("empty.zip");
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(archive))) { }
        return archive;
    }

    private AuditRunContext context(Path archive) throws Exception {
        AuditRunContext context = new AuditRunContext(); context.setProjectId(7L); context.setOwnerId(11L);
        context.setOwnerKind("ENTRY_PATROL"); context.setSnapshotId(3L); context.setArtifactRef(archive.toString());
        context.setArtifactSha256(SourceEvidenceBundle.sha256(Files.readAllBytes(archive)));
        context.setInventoryVersion("inventory/2"); context.setExtractorVersion("extractor/2"); context.setFactsDigest("facts");
        context.setPolicyDigest("policy"); context.setConfigDigest("config"); context.setModelFingerprint("scripted-model");
        context.setPromptDigest("prompt"); context.setSkillDigest("skills"); context.setToolsetDigest("tools");
        context.setEvaluationMode("mock"); return context;
    }

    private String method(String extension, String name, String statement) {
        if ("py".equals(extension)) return "def " + name + "():\n    " + statement + "\n";
        if ("go".equals(extension)) return "func " + name + "() { " + statement + " }";
        if ("php".equals(extension)) return "function " + name + "() { $" + statement.replace(".", "->").replace("(id)", "($id)") + "; }";
        if ("js".equals(extension)) return "function " + name + "() { " + statement + "; }";
        return "void " + name + "() { " + statement + "; }";
    }

    private String source(String extension, String name, String body) {
        if ("py".equals(extension) || "js".equals(extension)) return body;
        if ("php".equals(extension)) return "<?php\n" + body;
        if ("go".equals(extension)) return "package demo\n" + body;
        return "class " + name + " {\n" + body + "\n}";
    }

    private String parser(String extension) {
        if ("go".equals(extension)) return "go/parser";
        if ("py".equals(extension)) return "python/ast";
        if ("php".equals(extension)) return "nikic/php-parser";
        if ("cs".equals(extension)) return "roslyn";
        return "typescript-api";
    }
}
