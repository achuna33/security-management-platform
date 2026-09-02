package com.audit.service;

import com.audit.dto.DashboardDTO;
import com.audit.dto.SystemVulnerabilityDistributionDTO;
import com.audit.dto.VulnerabilityComplianceDto;
import com.audit.model.User;
import com.audit.repository.DashboardQuerySupport;
import com.audit.repository.VulnerabilityDashboardRepository;
import com.audit.repository.VulnerabilityRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class DashboardServiceTest {

    @Mock
    private VulnerabilityRepository vulnerabilityRepository;

    @Mock
    private VulnerabilityDashboardRepository vulnerabilityDashboardRepository;

    @Mock
    private BusinessLineAccessService businessLineAccessService;

    @InjectMocks
    private DashboardService dashboardService;

    @Test
    void getComplianceMetrics_aggregatesSqlResultsWithoutLoadingAllRows() {
        User admin = new User();
        admin.setRole("super_admin");

        when(businessLineAccessService.getVulnerabilityAccessScope(admin))
                .thenReturn(BusinessLineAccessService.VulnerabilityAccessScope.all());
        when(vulnerabilityDashboardRepository.fetchClosedComplianceSummary(isNull()))
                .thenReturn(new Object[]{BigInteger.valueOf(10), BigInteger.valueOf(8), new BigDecimal("5.5")});
        when(vulnerabilityDashboardRepository.fetchActiveSummary(isNull()))
                .thenReturn(new Object[]{BigInteger.valueOf(4), BigInteger.valueOf(1)});
        when(vulnerabilityDashboardRepository.fetchClosedComplianceBySeverity(isNull()))
                .thenReturn(Collections.singletonList(
                        new Object[]{"高危", BigInteger.valueOf(6), BigInteger.valueOf(5), new BigDecimal("4.0")}));

        VulnerabilityComplianceDto metrics = dashboardService.getComplianceMetrics(admin);

        assertEquals(10, metrics.getTotalClosed());
        assertEquals(8, metrics.getSlaCompliant());
        assertEquals(2, metrics.getSlaViolated());
        assertEquals(80.0, metrics.getSlaComplianceRate());
        assertEquals(5.5, metrics.getAvgMttrDays());
        assertEquals(4, metrics.getActiveTotal());
        assertEquals(1, metrics.getActiveOverdue());
        assertEquals(1, metrics.getBySeverity().size());
        assertEquals("高危", metrics.getBySeverity().get(0).getSeverity());
        assertEquals(6, metrics.getBySeverity().get(0).getClosedCount());
    }

    @Test
    void getComplianceMetrics_returnsEmptyWhenUserHasNoSystemAccess() {
        User user = new User();
        user.setRole("developer");

        when(businessLineAccessService.getVulnerabilityAccessScope(user))
                .thenReturn(BusinessLineAccessService.VulnerabilityAccessScope.restricted(Collections.emptySet()));

        VulnerabilityComplianceDto metrics = dashboardService.getComplianceMetrics(user);

        assertEquals(0, metrics.getTotalClosed());
        assertEquals(0, metrics.getActiveTotal());
        assertEquals(0, metrics.getBySeverity().size());
    }

    @Test
    void getDashboardData_excludesUnclaimedFromSystemDistributionButKeepsUnclaimedCount() {
        User admin = new User();
        admin.setRole("super_admin");

        when(businessLineAccessService.getVulnerabilityAccessScope(admin))
                .thenReturn(BusinessLineAccessService.VulnerabilityAccessScope.all());
        when(vulnerabilityRepository.countBySystemNameAndYear(anyString()))
                .thenReturn(Arrays.asList(
                        new Object[]{DashboardQuerySupport.UNCLAIMED_SYSTEM_LABEL, 80L},
                        new Object[]{"核心交易系统", 20L},
                        new Object[]{"10.1.1.1", 5L}));
        when(vulnerabilityRepository.countByYearAndMonth(anyString()))
                .thenReturn(Collections.emptyList());
        when(vulnerabilityRepository.countByYearAndSystemAndMonth(anyString()))
                .thenReturn(Collections.emptyList());
        when(vulnerabilityRepository.findAvailableYears())
                .thenReturn(Collections.singletonList("2026"));

        DashboardDTO dashboard = dashboardService.getDashboardData(2026, admin);

        assertEquals(85, dashboard.getUnclaimedCount());
        assertTrue(dashboard.getSystemDistribution().stream()
                .noneMatch(item -> DashboardQuerySupport.UNCLAIMED_SYSTEM_LABEL.equals(item.getName())));
        assertEquals("核心交易系统", dashboard.getSystemDistribution().get(0).getName());
        assertEquals(20L, dashboard.getSystemDistribution().get(0).getValue());
    }

    @Test
    void getSystemVulnerabilityDistribution_excludesUnclaimedFromDistributionAndPercentages() {
        User admin = new User();
        admin.setRole("super_admin");

        when(businessLineAccessService.getVulnerabilityAccessScope(admin))
                .thenReturn(BusinessLineAccessService.VulnerabilityAccessScope.all());
        when(vulnerabilityRepository.countBySystemNameAndYear(anyString()))
                .thenReturn(Arrays.asList(
                        new Object[]{DashboardQuerySupport.UNCLAIMED_SYSTEM_LABEL, 80L},
                        new Object[]{"核心交易系统", 20L}));

        List<SystemVulnerabilityDistributionDTO> distribution =
                dashboardService.getSystemVulnerabilityDistribution(2026, admin);

        assertEquals(1, distribution.size());
        assertEquals("核心交易系统", distribution.get(0).getSystem());
        assertEquals(20L, distribution.get(0).getCount());
        assertEquals(100.0, distribution.get(0).getPercentage());
        assertFalse(distribution.stream()
                .anyMatch(item -> DashboardQuerySupport.UNCLAIMED_SYSTEM_LABEL.equals(item.getSystem())));
    }
}
