package com.codeaudit.code_audit_backend.scan;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StageOrdinalsTest {

    @Test
    void scanStageNamesResolveToEnumOrdinals() {
        assertEquals(ScanStage.QUEUED.ordinal(), StageOrdinals.ordinalOf("QUEUED"));
        assertEquals(ScanStage.PREPARE.ordinal(), StageOrdinals.ordinalOf("PREPARE"));
        assertEquals(ScanStage.COMPONENT_SCAN.ordinal(), StageOrdinals.ordinalOf("COMPONENT_SCAN"));
        assertEquals(ScanStage.SAST_SCAN.ordinal(), StageOrdinals.ordinalOf("SAST_SCAN"));
    }

    @Test
    void legacyStagesMapToPrepareLevelOrdinal() {
        assertEquals(ScanStage.PREPARE.ordinal(), StageOrdinals.ordinalOf("INITIALIZING"));
        assertEquals(ScanStage.PREPARE.ordinal(), StageOrdinals.ordinalOf("RETRY_SCHEDULED"));
    }

    @Test
    void unknownOrNullStagesDoNotParticipateInMonotonicCheck() {
        assertEquals(-1, StageOrdinals.ordinalOf(null));
        assertEquals(-1, StageOrdinals.ordinalOf(""));
        assertEquals(-1, StageOrdinals.ordinalOf("SOME_FUTURE_STAGE"));
    }

    @Test
    void terminalStagesAreRecognized() {
        assertTrue(StageOrdinals.isTerminal("COMPLETED"));
        assertTrue(StageOrdinals.isTerminal("FAILED"));
        assertTrue(StageOrdinals.isTerminal("TIMEOUT"));
        assertTrue(StageOrdinals.isTerminal("CANCELLED"));
        assertFalse(StageOrdinals.isTerminal("SAST_SCAN"));
        assertFalse(StageOrdinals.isTerminal(null));
        assertFalse(StageOrdinals.isTerminal(""));
    }
}
