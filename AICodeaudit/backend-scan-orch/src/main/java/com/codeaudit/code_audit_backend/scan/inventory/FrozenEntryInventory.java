package com.codeaudit.code_audit_backend.scan.inventory;

import com.codeaudit.code_audit_backend.model.AuditEvidenceSnapshot;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.DeserializationFeature;
import java.io.IOException;
import java.util.*;

public final class FrozenEntryInventory {
    public static final String VERSION = "frozen-entry-inventory-reader/1";
    private static final int MAX_ENTRIES = 5000;
    private static final int MAX_JSON_CHARS = 16 * 1024 * 1024;

    private FrozenEntryInventory() { }

    public static List<EntryVariant> read(AuditEvidenceSnapshot snapshot, Long projectId, Long snapshotId,
            ObjectMapper mapper) throws IOException {
        if (snapshot == null || mapper == null || projectId == null || projectId <= 0 || snapshotId == null || snapshotId <= 0
                || !projectId.equals(snapshot.getProjectId()) || !snapshotId.equals(snapshot.getId())
                || !"READY".equals(snapshot.getState()) || snapshot.getContractVersion() != 2
                || !"entry-variant/2".equals(snapshot.getInventoryVersion())) throw invalid();
        String json = snapshot.getEntriesJson();
        if (json == null || json.length() > MAX_JSON_CHARS) throw invalid();
        JsonNode population = mapper.reader().with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                .with(DeserializationFeature.FAIL_ON_READING_DUP_TREE_KEY).readTree(json);
        if (population == null || !population.isArray() || population.size() > MAX_ENTRIES) throw invalid();
        List<EntryVariant> entries = new ArrayList<EntryVariant>(); Set<String> keys = new HashSet<String>();
        for (JsonNode raw : population) {
            if (!raw.isObject() || !raw.path("entryKey").isTextual() || raw.path("entryKey").asText().trim().isEmpty()
                    || raw.path("entryKey").asText().length() > 256 || raw.path("entryKey").asText().startsWith("flow:")
                    || !raw.path("snapshotId").isIntegralNumber() || !raw.path("snapshotId").canConvertToLong()
                    || snapshotId.longValue() != raw.path("snapshotId").longValue()) throw invalid();
            if (raw.has("startLine") && (!raw.path("startLine").isIntegralNumber() || !raw.path("startLine").canConvertToInt()
                    || raw.path("startLine").intValue() < 0)) throw invalid();
            for (String field : Arrays.asList("handlerRef", "logicalId", "sourceFile", "entryKind", "language", "framework", "resolution"))
                if (raw.has(field) && !raw.path(field).isNull() && !raw.path(field).isTextual()) throw invalid();
            for (String field : Arrays.asList("transportBinding", "legacyEntry"))
                if (raw.has(field) && !raw.path(field).isObject() && !("legacyEntry".equals(field) && raw.path(field).isNull())) throw invalid();
            for (String field : Arrays.asList("mountChain", "controlBindings", "provenance"))
                if (raw.has(field) && !raw.path(field).isArray()) throw invalid();
            for (String field : Arrays.asList("mountChain", "controlBindings"))
                for (JsonNode binding : raw.path(field)) if (!binding.isObject()) throw invalid();
            for (JsonNode provenance : raw.path("provenance")) if (!provenance.isTextual()) throw invalid();
            EntryVariant entry = mapper.treeToValue(raw, EntryVariant.class);
            if (!snapshotId.equals(entry.getSnapshotId()) || !keys.add(entry.getEntryKey())) throw invalid();
            entries.add(entry);
        }
        return Collections.unmodifiableList(entries);
    }

    private static IOException invalid() { return new IOException("SNAPSHOT_INVENTORY_INVALID"); }
}
