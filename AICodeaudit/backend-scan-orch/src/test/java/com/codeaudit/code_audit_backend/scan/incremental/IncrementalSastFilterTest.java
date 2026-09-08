package com.codeaudit.code_audit_backend.scan.incremental;

import org.junit.jupiter.api.Test;

import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IncrementalSastFilterTest {

    private final IncrementalSastFilter filter = new IncrementalSastFilter();

    @Test
    void deletedFilesArePartOfImpactZoneForBaselineCarryForward() {
        IncrementalScanPlan plan = IncrementalScanPlan.builder()
                .mode(IncrementalScanMode.INCREMENTAL)
                .changedFiles(Collections.<String>emptyList())
                .deletedFiles(Collections.singletonList("BOOT-INF/classes/com/foo/Deleted.class"))
                .impactClassNames(Collections.<String>emptySet())
                .build();

        assertTrue(filter.vulnerabilityInImpactZone("com/foo/Deleted.class", plan));
        assertFalse(filter.vulnerabilityInImpactZone("com/foo/Keep.class", plan));
    }
}
