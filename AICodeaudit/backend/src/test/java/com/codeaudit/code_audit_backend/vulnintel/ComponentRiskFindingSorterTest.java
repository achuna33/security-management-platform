package com.codeaudit.code_audit_backend.vulnintel;

import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

class ComponentRiskFindingSorterTest {

    @Test
    void sortByPublishedDesc_ordersNewestFirst() {
        ComponentRiskFindingDTO older = finding("CVE-2020-0001", "2020-01-15T10:00:00Z");
        ComponentRiskFindingDTO newer = finding("CVE-2024-0001", "2024-06-01T08:30:00Z");
        ComponentRiskFindingDTO noDate = finding("CVE-2019-0001", null);

        List<ComponentRiskFindingDTO> list = new ArrayList<ComponentRiskFindingDTO>(
                Arrays.asList(older, noDate, newer));
        ComponentRiskFindingSorter.sortByPublishedDesc(list);

        assertEquals("CVE-2024-0001", list.get(0).getVulnId());
        assertEquals("CVE-2020-0001", list.get(1).getVulnId());
        assertEquals("CVE-2019-0001", list.get(2).getVulnId());
    }

    private static ComponentRiskFindingDTO finding(String vulnId, String published) {
        ComponentRiskFindingDTO dto = new ComponentRiskFindingDTO();
        dto.setVulnId(vulnId);
        dto.setPublished(published);
        return dto;
    }
}
