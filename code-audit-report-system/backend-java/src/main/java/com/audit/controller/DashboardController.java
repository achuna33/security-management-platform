package com.audit.controller;

import com.audit.dto.DashboardDTO;
import com.audit.dto.DashboardDimensionStatsDto;
import com.audit.dto.MonthlyTrendDTO;
import com.audit.dto.SystemTrendDTO;
import com.audit.dto.SystemVulnerabilityDistributionDTO;
import com.audit.dto.VulnerabilityTypeDistributionDTO;
import com.audit.dto.WeeklySecuritySituationDTO;
import com.audit.model.User;
import com.audit.service.DashboardService;
import com.audit.util.SecurityUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/dashboard")
@CrossOrigin(origins = "*")
public class DashboardController {
    
    @Autowired
    private DashboardService dashboardService;
    
    @GetMapping("/statistics")
    public ResponseEntity<DashboardDTO> getDashboardStatistics(
            @RequestParam(required = false) Integer year) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getDashboardData(year, user));
    }
    
    @GetMapping("/year/{year}")
    public ResponseEntity<DashboardDTO> getDashboardByYear(@PathVariable Integer year) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getDashboardData(year, user));
    }
    
    @GetMapping("/current")
    public ResponseEntity<DashboardDTO> getCurrentDashboard() {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getDashboardData(null, user));
    }
    
    @GetMapping("/vulnerability-distribution")
    public ResponseEntity<List<SystemVulnerabilityDistributionDTO>> getVulnerabilityDistribution(
            @RequestParam(required = false) Integer year) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getSystemVulnerabilityDistribution(year, user));
    }
    
    @GetMapping("/vulnerability-type-distribution")
    public ResponseEntity<List<VulnerabilityTypeDistributionDTO>> getVulnerabilityTypeDistribution(
            @RequestParam(required = false) Integer year) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getVulnerabilityTypeDistribution(year, user));
    }

    @GetMapping("/dimension-stats")
    public ResponseEntity<DashboardDimensionStatsDto> getDimensionStats(
            @RequestParam(defaultValue = "system") String dimension,
            @RequestParam(required = false) Integer year) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getDimensionStats(dimension, year, user));
    }
    
    @GetMapping("/system-trend")
    public ResponseEntity<List<SystemTrendDTO>> getSystemTrendByName(
            @RequestParam String systemName,
            @RequestParam(required = false) Integer year) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getSystemTrendBySystemName(systemName, year, user));
    }
    
    @GetMapping("/system-monthly-count")
    public ResponseEntity<List<MonthlyTrendDTO>> getSystemMonthlyVulnerabilityCount(
            @RequestParam String systemName,
            @RequestParam Integer year) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getSystemMonthlyVulnerabilityCount(systemName, year, user));
    }
    
    @GetMapping("/weekly-security-situation")
    public ResponseEntity<WeeklySecuritySituationDTO> getWeeklySecuritySituation(
            @RequestParam String startDate,
            @RequestParam String endDate,
            @RequestParam String auditType) {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getWeeklySecuritySituation(startDate, endDate, auditType, user));
    }

    @GetMapping("/my-summary")
    public ResponseEntity<com.audit.dto.DashboardMySummaryDto> getMySummary() {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getMySummary(user));
    }

    @GetMapping("/compliance")
    public ResponseEntity<com.audit.dto.VulnerabilityComplianceDto> getComplianceMetrics() {
        User user = SecurityUtils.getCurrentUser();
        return ResponseEntity.ok(dashboardService.getComplianceMetrics(user));
    }
}
