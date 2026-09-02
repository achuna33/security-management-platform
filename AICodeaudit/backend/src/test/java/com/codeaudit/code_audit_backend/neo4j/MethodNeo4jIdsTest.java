package com.codeaudit.code_audit_backend.neo4j;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MethodNeo4jIdsTest {

    @Test
    void storageId_roundTrip() {
        String logical = "com.foo.Bar.baz(Ljava/lang/String;)V";
        String sid = MethodNeo4jIds.storageId(42L, logical);
        assertEquals(42L, MethodNeo4jIds.projectIdFromStorageId(sid));
        assertEquals(logical, MethodNeo4jIds.logicalIdFromStorageId(sid));
        assertTrue(MethodNeo4jIds.isStorageForm(sid));
    }

    @Test
    void legacyId_noSeparator() {
        String legacy = "com.foo.Bar.baz()V";
        assertEquals(legacy, MethodNeo4jIds.logicalIdFromStorageId(legacy));
        assertNull(MethodNeo4jIds.projectIdFromStorageId(legacy));
        assertFalse(MethodNeo4jIds.isStorageForm(legacy));
    }

    @Test
    void rejectsEmptyLogical() {
        assertThrows(IllegalArgumentException.class, () -> MethodNeo4jIds.storageId(1L, ""));
    }
}
