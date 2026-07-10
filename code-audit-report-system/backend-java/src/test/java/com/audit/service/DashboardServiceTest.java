package com.audit.service;

import com.audit.dto.VulnerabilityComplianceDto;
import com.audit.model.User;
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

import static org.junit.jupiter.api.Assertions.assertEquals;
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
}
