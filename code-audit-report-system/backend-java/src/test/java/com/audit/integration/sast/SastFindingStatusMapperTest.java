package com.audit.integration.sast;

import com.audit.util.VulnerabilityStatus;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class SastFindingStatusMapperTest {

    @Test
    void mapsOpenAndConfirmed() {
        assertEquals(VulnerabilityStatus.OPEN, SastFindingStatusMapper.toVulnOpsStatus("open", null));
        assertEquals(VulnerabilityStatus.IN_PROGRESS, SastFindingStatusMapper.toVulnOpsStatus("confirmed", null));
    }

    @Test
    void mapsFixedWithResolution() {
        assertEquals(VulnerabilityStatus.CLOSED, SastFindingStatusMapper.toVulnOpsStatus("fixed", "code_fixed"));
        assertEquals(VulnerabilityStatus.PENDING_VERIFY, SastFindingStatusMapper.toVulnOpsStatus("fixed", "manual_closed"));
    }

    @Test
    void mapsIgnoredStates() {
        assertEquals(VulnerabilityStatus.IGNORED, SastFindingStatusMapper.toVulnOpsStatus("false_positive", null));
        assertEquals(VulnerabilityStatus.IGNORED, SastFindingStatusMapper.toVulnOpsStatus("ignored", null));
    }
}
