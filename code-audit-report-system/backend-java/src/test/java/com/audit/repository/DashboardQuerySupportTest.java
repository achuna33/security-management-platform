package com.audit.repository;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DashboardQuerySupportTest {

    @Test
    void riskMetricFiltersExcludeCurrentAndLegacyFalsePositiveMarkers() {
        assertTrue(DashboardQuerySupport.REAL_VULN_FILTER.contains("close_reason_type"));
        assertTrue(DashboardQuerySupport.REAL_VULN_FILTER.contains("non_vulnerability"));
        assertTrue(DashboardQuerySupport.REAL_VULN_FILTER.contains("fix_status"));
        assertTrue(DashboardQuerySupport.REAL_VULN_FILTER.contains("非漏洞"));

        assertTrue(DashboardQuerySupport.JPQL_REAL_VULN_FILTER.contains("closeReasonType"));
        assertTrue(DashboardQuerySupport.JPQL_REAL_VULN_FILTER.contains("fixStatus"));
    }

    @Test
    void dashboardIncludesAllDiscoveryTypesAndMapsBlankSystemToUnclaimed() {
        // Monitoring analysis is no longer excluded from dashboard aggregates.
        assertFalse(DashboardQuerySupport.DASHBOARD_REAL_VULN_FILTER.contains("监控分析"));
        assertFalse(DashboardQuerySupport.JPQL_DASHBOARD_REAL_VULN_FILTER.contains("监控分析"));

        assertTrue(DashboardQuerySupport.JPQL_SYSTEM_NAME_OR_UNCLAIMED.contains(
                DashboardQuerySupport.UNCLAIMED_SYSTEM_LABEL));
        assertTrue(DashboardQuerySupport.JPQL_SYSTEM_NAME_OR_UNCLAIMED.contains("COALESCE"));

        // The regular effective-vulnerability filter remains shared by non-dashboard views.
        assertFalse(DashboardQuerySupport.REAL_VULN_FILTER.contains("监控分析"));
        assertFalse(DashboardQuerySupport.JPQL_REAL_VULN_FILTER.contains("监控分析"));
    }
}
