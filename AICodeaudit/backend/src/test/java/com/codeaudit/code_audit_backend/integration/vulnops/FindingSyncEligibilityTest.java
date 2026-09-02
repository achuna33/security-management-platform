package com.codeaudit.code_audit_backend.integration.vulnops;

import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class FindingSyncEligibilityTest {

    @Test
    void onlyConfirmedIsEligibleByDefault() {
        Set<String> allowed = FindingSyncEligibility.DEFAULT_SYNC_STATUSES;
        assertTrue(FindingSyncEligibility.isEligible(finding("sast", FindingStatus.CONFIRMED.getValue()), allowed));
        assertFalse(FindingSyncEligibility.isEligible(finding("sast", FindingStatus.OPEN.getValue()), allowed));
        assertFalse(FindingSyncEligibility.isEligible(finding("sast", FindingStatus.FALSE_POSITIVE.getValue()), allowed));
        assertFalse(FindingSyncEligibility.isEligible(finding("sast", FindingStatus.IGNORED.getValue()), allowed));
    }

    @Test
    void scaConfirmedIsEligible() {
        assertTrue(FindingSyncEligibility.isEligible(
                finding("sca", FindingStatus.CONFIRMED.getValue()),
                FindingSyncEligibility.DEFAULT_SYNC_STATUSES));
        assertFalse(FindingSyncEligibility.isEligible(
                finding("sca", FindingStatus.OPEN.getValue()),
                FindingSyncEligibility.DEFAULT_SYNC_STATUSES));
    }

    @Test
    void securityAgentConfirmedIsEligible() {
        assertTrue(FindingSyncEligibility.isEligible(
                finding("agent", FindingStatus.CONFIRMED.getValue()),
                FindingSyncEligibility.DEFAULT_SYNC_STATUSES));
    }

    @Test
    void unknownKindIsExcluded() {
        assertFalse(FindingSyncEligibility.isEligible(
                finding("manual", FindingStatus.CONFIRMED.getValue()),
                FindingSyncEligibility.DEFAULT_SYNC_STATUSES));
    }

    @Test
    void parseStatusesFromConfig() {
        Set<String> parsed = FindingSyncEligibility.parseStatuses("confirmed,open");
        Set<String> expected = new HashSet<>(Arrays.asList("confirmed", "open"));
        assertEquals(expected, parsed);
        assertTrue(FindingSyncEligibility.isEligible(finding("sast", "open"), parsed));
    }

    private ProjectFinding finding(String kind, String status) {
        ProjectFinding finding = new ProjectFinding();
        finding.setKind(kind);
        finding.setStatus(status);
        return finding;
    }
}
