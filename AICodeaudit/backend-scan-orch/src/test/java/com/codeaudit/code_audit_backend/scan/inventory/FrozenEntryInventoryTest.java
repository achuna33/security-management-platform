package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import java.io.IOException;
import java.util.*;
import java.util.function.Consumer;
import static org.junit.jupiter.api.Assertions.*;

class FrozenEntryInventoryTest {
    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void preservesDistinctApplicationsWithTheSameHandlerAndUrlWithoutRekeying() throws Exception {
        EntryVariant first = entry("first"); EntryVariant second = entry("second");
        AuditEvidenceSnapshot snapshot = snapshot(mapper.writeValueAsString(Arrays.asList(first, second)));
        List<EntryVariant> restored = read(snapshot);
        assertEquals(Arrays.asList(first, second), restored); assertNotEquals(restored.get(0).getEntryKey(), restored.get(1).getEntryKey());
        assertEquals(restored.get(0).getHandlerRef(), restored.get(1).getHandlerRef());
        assertEquals(restored.get(0).getTransportBinding().get("route"), restored.get(1).getTransportBinding().get("route"));
        assertEquals(first.getMountChain(), restored.get(0).getMountChain());
        assertEquals(first.getControlBindings(), restored.get(0).getControlBindings());
        assertEquals(first.getProvenance(), restored.get(0).getProvenance());
    }

    @Test
    void declarationRemainsNonHttpAndEmptyInventoryDoesNotPreventSourceDiscovery() throws Exception {
        EntryRecord declaration = new EntryRecord(); declaration.setLogicalId("python:orders.py#read"); declaration.setFilePath("orders.py");
        declaration.setEntryKind(EntryRecord.EntryKind.CONFIG_DECLARED); declaration.setLine(3);
        declaration.getTransportBinding().put("discoveryKind", "PYTHON_HANDLER_DECLARATION");
        EntryVariant restored = read(snapshot(mapper.writeValueAsString(Collections.singletonList(EntryVariant.from(3L, declaration))))).get(0);
        assertEquals("CONFIG_DECLARED", restored.getEntryKind()); assertNull(restored.getTransportBinding().get("httpMethod")); assertNull(restored.getTransportBinding().get("route"));
        assertTrue(read(snapshot("[]")).isEmpty());
    }

    @Test
    void eachReadIsDetachedAndTheReturnedPopulationCannotBeResized() throws Exception {
        EntryVariant original = entry("first"); AuditEvidenceSnapshot snapshot = snapshot(mapper.writeValueAsString(Collections.singletonList(original)));
        String authority = snapshot.getEntriesJson(); List<EntryVariant> first = read(snapshot);
        assertThrows(UnsupportedOperationException.class, () -> first.add(original));
        first.get(0).getMountChain().clear(); first.get(0).getTransportBinding().put("route", "/changed"); first.get(0).getLegacyEntry().setRoute("/changed");
        assertEquals(authority, snapshot.getEntriesJson()); assertEquals(original, read(snapshot).get(0));
    }

    @Test
    void requiresExplicitProjectSnapshotReadyAndSupportedStoredContract() throws Exception {
        List<Consumer<AuditEvidenceSnapshot>> mutations = Arrays.asList(value -> value.setId(4L), value -> value.setProjectId(8L),
                value -> value.setState("BUILDING"), value -> value.setContractVersion(1), value -> value.setInventoryVersion("entry-variant/99"));
        for (Consumer<AuditEvidenceSnapshot> mutation : mutations) {
            AuditEvidenceSnapshot snapshot = snapshot("[]"); mutation.accept(snapshot); assertThrows(IOException.class, () -> read(snapshot));
        }
        assertThrows(IOException.class, () -> FrozenEntryInventory.read(snapshot("[]"), null, 3L, mapper));
        assertThrows(IOException.class, () -> FrozenEntryInventory.read(snapshot("[]"), 7L, null, mapper));
        assertThrows(IOException.class, () -> FrozenEntryInventory.read(null, 7L, 3L, mapper));
    }

    @Test
    void rejectsNullScalarObjectTrailingTokensAndDuplicateJsonProperties() {
        for (String json : Arrays.asList("null", "{}", "true", "\"entries\"", "[] {}", "[null]", "[{\"entryKey\":\"first\",\"entryKey\":\"second\",\"snapshotId\":3}]"))
            assertThrows(IOException.class, () -> read(snapshot(json)), json);
    }

    @Test
    void rejectsDuplicateKeysCrossSnapshotTypeCoercionAndFlowImpersonation() throws Exception {
        Map<String, Object> original = mapper.convertValue(entry("first"), Map.class);
        List<Map<String, Object>> mutations = new ArrayList<Map<String, Object>>();
        for (Object snapshotId : Arrays.asList(4, "3", 3.0, true, null)) mutations.add(changed(original, "snapshotId", snapshotId));
        for (Object key : Arrays.asList("", "  ", "flow:pretend", 123, null)) mutations.add(changed(original, "entryKey", key));
        for (Object line : Arrays.asList(-1, "3", 3.0, true)) mutations.add(changed(original, "startLine", line));
        for (String field : Arrays.asList("transportBinding", "mountChain", "controlBindings", "provenance")) mutations.add(changed(original, field, null));
        mutations.add(changed(original, "mountChain", Collections.singletonList("not-a-binding")));
        mutations.add(changed(original, "controlBindings", Collections.singletonList(true)));
        mutations.add(changed(original, "provenance", Collections.singletonList(7)));
        mutations.add(changed(original, "sourceFile", 7));
        for (Map<String, Object> mutation : mutations) {
            String json = mapper.writeValueAsString(Collections.singletonList(mutation)); assertThrows(IOException.class, () -> read(snapshot(json)), json);
        }
        String duplicate = mapper.writeValueAsString(Arrays.asList(original, original)); assertThrows(IOException.class, () -> read(snapshot(duplicate)));
    }

    @Test
    void limitsAreFailuresRatherThanTruncatedOrSuccessfulEmptyPopulations() throws Exception {
        String json = mapper.writeValueAsString(Collections.nCopies(5001, Collections.singletonMap("entryKey", "entry")));
        assertThrows(IOException.class, () -> read(snapshot(json)));
        char[] characters = new char[16 * 1024 * 1024 + 1]; Arrays.fill(characters, ' ');
        assertThrows(IOException.class, () -> read(snapshot(new String(characters))));
    }

    @Test
    void preservesHistoricalKeysAndDoesNotManufactureMissingAssemblyFields() throws Exception {
        List<EntryVariant> entries = read(snapshot("[{\"entryKey\":\"historical-location-key\",\"snapshotId\":3,\"sourceFile\":\"Orders.java\"}]"));
        assertEquals("historical-location-key", entries.get(0).getEntryKey()); assertTrue(entries.get(0).getTransportBinding().isEmpty());
        assertTrue(entries.get(0).getMountChain().isEmpty()); assertNull(entries.get(0).getResolution()); assertNull(entries.get(0).getLegacyEntry());
    }

    private EntryVariant entry(String application) {
        EntryRecord record = new EntryRecord(); record.setLogicalId("python:orders.py#read"); record.setFilePath("orders.py"); record.setMethodName("read");
        record.setLine(3); record.setLanguage("python"); record.setFramework("FASTAPI"); record.setEntryKind(EntryRecord.EntryKind.ANNOTATION_ROUTE);
        record.setHttpMethod("GET"); record.setRoute("/orders"); record.getTransportBinding().put("application", application);
        record.getMountChain().add(Collections.<String, Object>singletonMap("application", application));
        record.getControlBindings().add(Collections.<String, Object>singletonMap("kind", "DECLARATION_NOT_EFFECTIVE_POLICY")); record.getProvenance().add("worker:routes");
        return EntryVariant.from(3L, record);
    }

    private AuditEvidenceSnapshot snapshot(String json) {
        AuditEvidenceSnapshot snapshot = new AuditEvidenceSnapshot(); snapshot.setId(3L); snapshot.setProjectId(7L); snapshot.setState("READY"); snapshot.setEntriesJson(json); return snapshot;
    }

    private List<EntryVariant> read(AuditEvidenceSnapshot snapshot) throws IOException { return FrozenEntryInventory.read(snapshot, 7L, 3L, mapper); }
    private Map<String, Object> changed(Map<String, Object> original, String field, Object value) { Map<String, Object> changed = new LinkedHashMap<String, Object>(original); changed.put(field, value); return changed; }
}
