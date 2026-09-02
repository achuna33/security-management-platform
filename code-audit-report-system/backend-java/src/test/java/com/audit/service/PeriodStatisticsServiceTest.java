package com.audit.service;

import com.audit.dto.PeriodStatisticsDto;
import com.audit.model.User;
import com.audit.model.Vulnerability;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class PeriodStatisticsServiceTest {

    @Mock
    private VulnerabilityService vulnerabilityService;

    @Mock
    private RequirementService requirementService;

    @InjectMocks
    private PeriodStatisticsService periodStatisticsService;

    @Test
    void periodStatisticsOnlyIncludesEffectiveVulnerabilitiesAndKeepsStoredFixStatus() {
        User user = new User();

        Vulnerability fixed = vulnerability("真实漏洞", "2026年08月10日", "closed", "已修复");

        Vulnerability confirmedFalsePositive =
                vulnerability("确认误报", "2026年08月11日", "closed", "非漏洞");
        confirmedFalsePositive.setCloseReasonType("non_vulnerability");

        Vulnerability legacyFalsePositive =
                vulnerability("历史误报", "2026年08月12日", "closed", "非漏洞");

        Vulnerability noFinding =
                vulnerability("无漏洞记录", "2026年08月13日", "open", "未发现漏洞");
        noFinding.setType("无漏洞");

        when(vulnerabilityService.getAllVulnerabilities(user)).thenReturn(Arrays.asList(
                fixed, confirmedFalsePositive, legacyFalsePositive, noFinding));
        when(requirementService.getAllRequirementsForUser(user)).thenReturn(Collections.emptyList());

        PeriodStatisticsDto result = periodStatisticsService.getPeriodStatistics(
                user, "2026-08-01", "2026-08-31");

        assertEquals(1, result.getVulnerabilityCount());
        assertEquals(1, result.getVulnerabilities().size());
        assertEquals("真实漏洞", result.getVulnerabilities().get(0).getName());
        assertEquals("已修复", result.getVulnerabilities().get(0).getFixStatus());
    }

    private Vulnerability vulnerability(
            String name, String discoveryDate, String status, String fixStatus) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setName(name);
        vulnerability.setType("测试类型");
        vulnerability.setDiscoveryDate(discoveryDate);
        vulnerability.setStatus(status);
        vulnerability.setFixStatus(fixStatus);
        return vulnerability;
    }
}
