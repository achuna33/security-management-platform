package com.codeaudit.code_audit_backend.vulnintel;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class VulnIntelSyncValidatorTest {

    @Mock
    private VulnIntelEntryRepository entryRepository;

    @Mock
    private VulnIntelSyncProgressHelper progressHelper;

    @InjectMocks
    private VulnIntelSyncValidator validator;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(validator, "minFilesRatio", 0.90);
        ReflectionTestUtils.setField(validator, "minEntriesRatio", 0.90);
        ReflectionTestUtils.setField(validator, "minEntriesBefore", 100L);
    }

    @Test
    void validate_skipsWhenUnchanged() {
        VulnIntelSyncWorker.SyncCounts counts = new VulnIntelSyncWorker.SyncCounts();
        counts.skippedUnchanged = true;
        List<String> issues = validator.validateAfterImport("Maven", counts, 1000);
        assertTrue(issues.isEmpty());
    }

    @Test
    void validate_flagsLowFileCount() {
        when(progressHelper.expectedFilesForEcosystem("Maven")).thenReturn(1000);
        when(entryRepository.countByEcosystem("Maven")).thenReturn(900L);
        when(entryRepository.findByCveIdMatch(anyString())).thenReturn(Collections.<VulnIntelEntry>emptyList());

        VulnIntelSyncWorker.SyncCounts counts = new VulnIntelSyncWorker.SyncCounts();
        counts.filesProcessed = 800;

        List<String> issues = validator.validateAfterImport("Maven", counts, 900);
        assertFalse(issues.isEmpty());
        assertTrue(issues.get(0).contains("advisory 数偏少"));
    }
}
