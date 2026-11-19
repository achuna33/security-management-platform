package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.codeaudit.code_audit_backend.analysis.plan.AuditPlanUnit;
import com.codeaudit.code_audit_backend.audit.ai.ProjectArchiveSession;
import com.codeaudit.code_audit_backend.scan.inventory.EntryRecord;
import com.codeaudit.code_audit_backend.scan.inventory.EntryVariant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import static org.junit.jupiter.api.Assertions.*;

class AuditFlowScopePlannerTest {
    @TempDir Path directory;

    @Test
    void sixLanguageObservedResourcesProduceBoundedCrossEntryCandidatesNotProvenOrder() throws Exception {
        Map<String, String> sources = new LinkedHashMap<String, String>();
        sources.put("java", "class Handler { void read() { store.load(id); } void write() { store.save(id); } }");
        sources.put("go", "package main\nfunc read() { store.Load(id) }\nfunc write() { store.Save(id) }");
        sources.put("ts", "function read() { store.load(id); }\nfunction write() { store.save(id); }");
        sources.put("py", "def read():\n    store.load(id)\ndef write():\n    store.save(id)\n");
        sources.put("php", "<?php function read() { $store->load($id); } function write() { $store->save($id); }");
        sources.put("cs", "class Handler { void read() { store.Load(id); } void write() { store.Save(id); } }");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            for (Map.Entry<String, String> source : sources.entrySet()) {
                zip.putNextEntry(new ZipEntry("Handler." + source.getKey()));
                zip.write(source.getValue().getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
            }
        }
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            for (String language : sources.keySet()) {
                List<EntryVariant> variants = Arrays.asList(entry(language, "read", "/api/a"), entry(language, "write", "/other/b"));
                List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(3L, session, variants);
                AuditScopeDefinition flow = planned.stream().map(AuditPlanUnit::getScopeDefinition)
                        .filter(scope -> "FLOW".equals(scope.getKind())).findFirst().orElseThrow(AssertionError::new);
                assertEquals(2, flow.getEntryKeys().size(), language);
                assertNotNull(flow.getBusinessInvariants(), language);
                assertFalse(flow.getBusinessInvariants().getOperationRefs().isEmpty(), language);
                assertEquals(6, flow.getBusinessInvariants().getInvariantObligations().size(), language);
                flow.validate(3L);
                assertFalse(flow.getObservations().isEmpty(), language);
                assertTrue(flow.getObservations().stream().allMatch(row ->
                        "OBSERVED_TEXT_NOT_PROVEN_RESOURCE_OR_ORDER".equals(row.get("relationship"))), language);
                assertTrue(flow.getDiscoveryDebts().contains("FLOW_RELATIONSHIP_AND_ORDER_UNRESOLVED"));
                List<EntryVariant> reversed = new ArrayList<EntryVariant>(variants); Collections.reverse(reversed);
                assertEquals(AuditRunContext.digest(planned), AuditRunContext.digest(AuditFlowScopePlanner.plan(3L, session, reversed)));
            }
        }
    }

    @Test
    void mountedVariantsSharingLegacyRecordRemainDistinctAndCapsRetainDebt() throws Exception {
        write("Handler.java", "class Handler { void read() { store.load(id); } }");
        EntryVariant first = entry("java", "read", "/public/read");
        EntryVariant second = entry("java", "read", "/private/read");
        second.setLegacyEntry(first.getLegacyEntry());
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            List<AuditPlanUnit> variants = AuditFlowScopePlanner.plan(3L, session, Arrays.asList(first, second));
            assertEquals(2, variants.get(0).getScopeDefinition().getEntryKeys().size());
            List<EntryVariant> many = new ArrayList<EntryVariant>();
            for (int index = 0; index < 27; index++) many.add(entry("java", "read", "/mount/" + index));
            List<AuditPlanUnit> shards = AuditFlowScopePlanner.plan(3L, session, many);
            assertTrue(shards.size() >= 2);
            assertTrue(shards.stream().allMatch(unit -> unit.getScopeDefinition().getEntryKeys().size() <= 12));
            assertTrue(shards.stream().flatMap(unit -> unit.getScopeDefinition().getDiscoveryDebts().stream())
                    .anyMatch(reason -> reason.startsWith("FLOW_CROSS_SHARD_RELATIONSHIPS")));
        }
    }

    @Test
    void differentResourceReceiversCannotTurnMissingAliasRelationshipsIntoAnEmptyFlowPopulation() throws Exception {
        write("Handler.java", "class Handler { void read() { orders.load(id); } void write() { repository.save(id); } }");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(3L, session,
                    Arrays.asList(entry("java", "read", "/one"), entry("java", "write", "/two")));
            assertEquals(1, planned.size());
            AuditScopeDefinition scope = planned.get(0).getScopeDefinition();
            assertEquals("FLOW_DISCOVERY", scope.getKind());
            assertEquals(2, scope.getDiscoveryDebts().stream()
                    .filter(reason -> reason.startsWith("FLOW_SINGLE_ENTRY_RESOURCE_UNRESOLVED:")).count());
        }
    }

    @Test
    void urlPrefixAndResourceSpellingCannotEraseUnenumeratedEntries() throws Exception {
        write("Handler.java", "class Handler { void read() {} void write() {} }");
        try (ProjectArchiveSession session = ProjectArchiveSession.open(directory.toString(), "source.zip", null)) {
            List<AuditPlanUnit> planned = AuditFlowScopePlanner.plan(3L, session,
                    Arrays.asList(entry("java", "read", "/api/same/a"), entry("java", "write", "/api/same/b")));
            assertEquals(1, planned.size());
            assertEquals("FLOW_DISCOVERY", planned.get(0).getScopeDefinition().getKind());
            assertTrue(planned.get(0).getScopeDefinition().getDiscoveryDebts().stream()
                    .anyMatch(reason -> reason.startsWith("NO_RESOURCE_FACTS_OBSERVED")));
        }
    }

    private EntryVariant entry(String language, String method, String route) {
        EntryRecord entry = new EntryRecord(); entry.setLogicalId("Handler." + language + "#" + method);
        entry.setFilePath("Handler." + language); entry.setClassName("Handler");
        entry.setMethodName(method); entry.setLine(1); entry.setLanguage(language);
        entry.setRoute(route); entry.setHttpMethod("GET");
        return EntryVariant.from(3L, entry);
    }

    private void write(String file, String source) throws Exception {
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(directory.resolve("source.zip")))) {
            zip.putNextEntry(new ZipEntry(file)); zip.write(source.getBytes(StandardCharsets.UTF_8)); zip.closeEntry();
        }
    }
}
