package com.audit.service;

import com.audit.dto.*;
import com.audit.model.User;
import com.audit.dto.VulnerabilityComplianceDto;
import com.audit.model.Vulnerability;
import com.audit.repository.SystemRepository;
import com.audit.repository.VulnerabilityDashboardRepository;
import com.audit.repository.VulnerabilityRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.LocalDate;
import java.util.*;
import java.util.stream.Collectors;

/**
 * 仪表盘数据统计服务
 */
@Service
public class DashboardService {
    
    @Autowired
    private VulnerabilityRepository vulnerabilityRepository;

    @Autowired
    private VulnerabilityDashboardRepository vulnerabilityDashboardRepository;
    
    @Autowired
    private SystemRepository systemRepository;

    @Autowired
    private BusinessLineAccessService businessLineAccessService;

    @Autowired
    private VulnerabilityTrackingService vulnerabilityTrackingService;

    @Autowired
    private NotificationService notificationService;

    @Autowired
    private VulnerabilityApprovalService vulnerabilityApprovalService;
    
    private static final String[] MONTH_NAMES_CN = {
        "一月", "二月", "三月", "四月", "五月", "六月",
        "七月", "八月", "九月", "十月", "十一月", "十二月"
    };
    
    /**
     * 获取仪表盘综合数据
     * @param year 选中的年份，如果为null则使用当前年份
     * @return 仪表盘DTO
     */
    public DashboardDTO getDashboardData(Integer year, User user) {
        int selectedYear = year != null ? year : LocalDate.now().getYear();
        String yearStr = String.valueOf(selectedYear);
        
        List<SystemDistributionDTO> systemDistribution = getSystemDistribution(yearStr, user);
        List<MonthlyTrendDTO> monthlyTrend = getMonthlyTrend(yearStr, user);
        List<SystemTrendDTO> systemTrend = getSystemTrend(yearStr, user);
        
        // 4. 获取系统列表
        List<String> systems = systemDistribution.stream()
                .map(SystemDistributionDTO::getName)
                .collect(Collectors.toList());
        
        // 5. 获取可用年份列表
        List<Integer> availableYears = getAvailableYears(selectedYear);
        
        // 6. 构建并返回DashboardDTO
        DashboardDTO dashboardDTO = new DashboardDTO();
        dashboardDTO.setSystemDistribution(systemDistribution);
        dashboardDTO.setMonthlyTrend(monthlyTrend);
        dashboardDTO.setSystemTrend(systemTrend);
        dashboardDTO.setSystems(systems);
        dashboardDTO.setAvailableYears(availableYears);
        dashboardDTO.setSelectedYear(selectedYear);
        
        return dashboardDTO;
    }
    
    /**
     * 获取系统漏洞分布数据（仅返回漏洞数量前十的系统）
     * @param year 选中的年份，如果为null则使用当前年份
     * @return 系统漏洞分布列表
     */
    public List<SystemVulnerabilityDistributionDTO> getSystemVulnerabilityDistribution(Integer year, User user) {
        int selectedYear = year != null ? year : LocalDate.now().getYear();
        String yearStr = String.valueOf(selectedYear);
        
        List<Object[]> results = systemCountsForUser(yearStr, user);
        long totalCount = results.stream().mapToLong(row -> (Long) row[1]).sum();
        if (totalCount == 0) {
            return new ArrayList<>();
        }

        List<SystemVulnerabilityDistributionDTO> distribution = results.stream()
                .map(row -> {
                    String system = (String) row[0];
                    Long count = (Long) row[1];
                    double percentage = Math.round((count * 100.0 / totalCount) * 100.0) / 100.0;
                    return new SystemVulnerabilityDistributionDTO(system, count, percentage);
                })
                .sorted((a, b) -> b.getCount().compareTo(a.getCount()))
                .limit(10)
                .collect(Collectors.toList());

        return distribution;
    }
    
    private List<SystemDistributionDTO> getSystemDistribution(String year, User user) {
        return systemCountsForUser(year, user).stream()
                .map(row -> new SystemDistributionDTO((String) row[0], toLong(row[1])))
                .sorted((a, b) -> b.getValue().compareTo(a.getValue()))
                .limit(10)
                .collect(Collectors.toList());
    }
    
    /**
     * 获取月度趋势数据
     */
    private List<MonthlyTrendDTO> getMonthlyTrend(String year, User user) {
        Map<String, Long> monthCountMap = initMonthCountMap();
        for (Object[] row : monthlyCountsForUser(year, user)) {
            String monthNum = toMonthKey(row[0]);
            Long count = toLong(row[1]);
            if (monthCountMap.containsKey(monthNum)) {
                monthCountMap.put(monthNum, count);
            }
        }

        List<MonthlyTrendDTO> trend = new ArrayList<>();
        for (int i = 1; i <= 12; i++) {
            String monthKey = String.format("%02d", i);
            trend.add(new MonthlyTrendDTO(MONTH_NAMES_CN[i - 1], monthCountMap.get(monthKey)));
        }
        return trend;
    }
    
    /**
     * 获取系统趋势数据（各系统每月的漏洞数量，仅包含漏洞数量前十的系统）
     */
    private List<SystemTrendDTO> getSystemTrend(String year, User user) {
        List<String> topSystems = systemCountsForUser(year, user).stream()
                .sorted((a, b) -> Long.compare(toLong(b[1]), toLong(a[1])))
                .limit(10)
                .map(row -> (String) row[0])
                .collect(Collectors.toList());

        if (topSystems.isEmpty()) {
            return Collections.emptyList();
        }

        Set<String> topSystemSet = new HashSet<>(topSystems);
        List<Object[]> results = systemMonthCountsForUser(year, user);

        Map<String, Map<String, Long>> systemMonthCountMap = new HashMap<>();
        for (String system : topSystems) {
            Map<String, Long> monthCount = new HashMap<>();
            for (int i = 1; i <= 12; i++) {
                monthCount.put(String.format("%02d", i), 0L);
            }
            systemMonthCountMap.put(system, monthCount);
        }

        for (Object[] row : results) {
            String system = (String) row[0];
            if (topSystemSet.contains(system)) {
                String monthNum = toMonthKey(row[1]);
                Long count = toLong(row[2]);
                if (systemMonthCountMap.containsKey(system) && monthNum != null) {
                    systemMonthCountMap.get(system).put(monthNum, count);
                }
            }
        }
        
        // 构建每个月的系统趋势数据
        List<SystemTrendDTO> trends = new ArrayList<>();
        for (int i = 1; i <= 12; i++) {
            String monthKey = String.format("%02d", i);
            Map<String, Long> systemCounts = new HashMap<>();
            for (String system : topSystems) {
                systemCounts.put(system, systemMonthCountMap.get(system).get(monthKey));
            }
            trends.add(new SystemTrendDTO(MONTH_NAMES_CN[i - 1], systemCounts));
        }
        
        return trends;
    }
    
    /**
     * 获取可用年份列表
     * 如果数据库中有数据则使用数据库中的年份，否则生成当前年份前后5年的范围
     */
    private List<Integer> getAvailableYears(int currentYear) {
        List<String> dbYears = vulnerabilityRepository.findAvailableYears();
        
        if (dbYears != null && !dbYears.isEmpty()) {
            // 使用数据库中的年份，按降序排序
            return dbYears.stream()
                    .map(Integer::parseInt)
                    .sorted(Collections.reverseOrder())
                    .collect(Collectors.toList());
        } else {
            // 数据库中没有数据，生成当前年份前后5年的范围
            List<Integer> years = new ArrayList<>();
            for (int i = currentYear - 5; i <= currentYear + 5; i++) {
                years.add(i);
            }
            Collections.sort(years, Collections.reverseOrder());
            return years;
        }
    }
    
    /**
     * 获取漏洞类型分布数据（仅返回漏洞数量前十的漏洞类型）
     * @param year 选中的年份，如果为null则使用当前年份
     * @return 漏洞类型分布列表
     */
    public List<VulnerabilityTypeDistributionDTO> getVulnerabilityTypeDistribution(Integer year, User user) {
        int selectedYear = year != null ? year : LocalDate.now().getYear();
        String yearStr = String.valueOf(selectedYear);

        BusinessLineAccessService.VulnerabilityAccessScope scope =
                businessLineAccessService.getVulnerabilityAccessScope(user);
        if (scope.isEmpty()) {
            return new ArrayList<>();
        }

        List<Object[]> typeCounts;
        long totalCount;
        if (scope.isAllAccess()) {
            typeCounts = vulnerabilityRepository.countByTypeAndYear(yearStr);
            totalCount = vulnerabilityRepository.countTotalByYear(yearStr);
        } else {
            typeCounts = vulnerabilityRepository.countByTypeAndYearAndSystemNameIn(yearStr, scope.getSystemNames());
            totalCount = vulnerabilityRepository.countTotalByYearAndSystemNameIn(yearStr, scope.getSystemNames());
        }
        if (totalCount == 0) {
            return new ArrayList<>();
        }

        return typeCounts.stream()
                .limit(10)
                .map(row -> {
                    String type = (String) row[0];
                    Long count = (Long) row[1];
                    double percentage = Math.round((count * 100.0 / totalCount) * 100.0) / 100.0;
                    return new VulnerabilityTypeDistributionDTO(type, count, percentage);
                })
                .collect(Collectors.toList());
    }
    
    /**
     * 根据系统名称获取该系统的月度漏洞趋势数据
     * @param systemName 系统名称
     * @param year 选中的年份，如果为null则使用当前年份
     * @return 系统月度漏洞趋势列表（每个月份包含该系统的漏洞数量）
     */
    public List<SystemTrendDTO> getSystemTrendBySystemName(String systemName, Integer year, User user) {
        businessLineAccessService.assertSystemNameAccessible(user, systemName);
        int selectedYear = year != null ? year : LocalDate.now().getYear();
        String yearStr = String.valueOf(selectedYear);
        
        Map<String, Long> monthCountMap = initMonthCountMap();
        for (Object[] row : vulnerabilityRepository.countByYearAndSystemNameGroupByMonth(yearStr, systemName)) {
            String monthNum = toMonthKey(row[0]);
            Long count = toLong(row[1]);
            if (monthCountMap.containsKey(monthNum)) {
                monthCountMap.put(monthNum, count);
            }
        }

        List<SystemTrendDTO> trends = new ArrayList<>();
        for (int i = 1; i <= 12; i++) {
            String monthKey = String.format("%02d", i);
            Map<String, Long> systemCounts = new HashMap<>();
            systemCounts.put(systemName, monthCountMap.get(monthKey));
            trends.add(new SystemTrendDTO(MONTH_NAMES_CN[i - 1], systemCounts));
        }
        return trends;
    }
    
    /**
     * 根据系统名称和年份获取该系统1至12月的漏洞数量
     * @param systemName 系统名称
     * @param year 选中的年份
     * @return 1至12月的漏洞数量列表（MonthlyTrendDTO）
     */
    public List<MonthlyTrendDTO> getSystemMonthlyVulnerabilityCount(String systemName, Integer year, User user) {
        businessLineAccessService.assertSystemNameAccessible(user, systemName);
        int selectedYear = year != null ? year : LocalDate.now().getYear();
        String yearStr = String.valueOf(selectedYear);
        
        Map<String, Long> monthCountMap = initMonthCountMap();
        for (Object[] row : vulnerabilityRepository.countByYearAndSystemNameGroupByMonth(yearStr, systemName)) {
            String monthNum = toMonthKey(row[0]);
            Long count = toLong(row[1]);
            if (monthCountMap.containsKey(monthNum)) {
                monthCountMap.put(monthNum, count);
            }
        }

        List<MonthlyTrendDTO> monthlyTrends = new ArrayList<>();
        for (int i = 1; i <= 12; i++) {
            String monthKey = String.format("%02d", i);
            monthlyTrends.add(new MonthlyTrendDTO(MONTH_NAMES_CN[i - 1], monthCountMap.get(monthKey)));
        }
        return monthlyTrends;
    }
    
    /**
     * 获取上周安全态势数据
     * @param startDate 开始日期
     * @param endDate 结束日期
     * @param auditType 审计类型
     * @return 上周安全态势数据
     */
    public WeeklySecuritySituationDTO getWeeklySecuritySituation(String startDate, String endDate, String auditType, User user) {
        Collection<String> systemScope = resolveSystemScope(user);
        if (systemScope != null && systemScope.isEmpty()) {
            DateRangeDTO emptyRange = new DateRangeDTO(startDate, endDate);
            return new WeeklySecuritySituationDTO(
                    auditType, emptyRange, Collections.emptyList(), Collections.emptyList(), 0, 0, 0);
        }

        List<Object[]> weeklyRows = vulnerabilityDashboardRepository.fetchWeeklyVulnerabilities(
                auditType, startDate, endDate, systemScope);
        List<VulnerabilityDTO> vulnerabilityDTOs = weeklyRows.stream()
                .map(row -> new VulnerabilityDTO(
                        row[0] != null ? row[0].toString() : null,
                        (String) row[1],
                        (String) row[2],
                        (String) row[3],
                        (String) row[4],
                        (String) row[5],
                        (String) row[6]))
                .collect(Collectors.toList());

        long affectedSystems = vulnerabilityDTOs.stream()
                .map(VulnerabilityDTO::getSystem)
                .filter(Objects::nonNull)
                .distinct()
                .count();

        List<SystemNoVulnerabilityDTO> systemsWithNoVulnerabilities =
                vulnerabilityDashboardRepository.fetchWeeklyNoVulnSystems(
                                auditType, startDate, endDate, systemScope)
                        .stream()
                        .map(row -> {
                            SystemNoVulnerabilityDTO dto = new SystemNoVulnerabilityDTO();
                            dto.setSystemName((String) row[0]);
                            dto.setSystemVersion((String) row[1]);
                            dto.setDate((String) row[2]);
                            return dto;
                        })
                        .collect(Collectors.toList());

        return new WeeklySecuritySituationDTO(
                auditType,
                new DateRangeDTO(startDate, endDate),
                vulnerabilityDTOs,
                systemsWithNoVulnerabilities,
                vulnerabilityDTOs.size(),
                (int) affectedSystems,
                systemsWithNoVulnerabilities.size());
    }
    
    private Map<String, Long> initMonthCountMap() {
        Map<String, Long> monthCountMap = new HashMap<>();
        for (int i = 1; i <= 12; i++) {
            monthCountMap.put(String.format("%02d", i), 0L);
        }
        return monthCountMap;
    }

    private String toMonthKey(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Number) {
            return String.format("%02d", ((Number) value).intValue());
        }
        String text = value.toString().trim();
        if (text.isEmpty()) {
            return null;
        }
        try {
            return String.format("%02d", Integer.parseInt(text));
        } catch (NumberFormatException ex) {
            return text;
        }
    }

    private List<Object[]> monthlyCountsForUser(String year, User user) {
        BusinessLineAccessService.VulnerabilityAccessScope scope =
                businessLineAccessService.getVulnerabilityAccessScope(user);
        if (scope.isEmpty()) {
            return Collections.emptyList();
        }
        if (scope.isAllAccess()) {
            return vulnerabilityRepository.countByYearAndMonth(year);
        }
        return vulnerabilityRepository.countByYearAndMonthAndSystemNameIn(year, scope.getSystemNames());
    }

    private List<Object[]> systemCountsForUser(String year, User user) {
        BusinessLineAccessService.VulnerabilityAccessScope scope =
                businessLineAccessService.getVulnerabilityAccessScope(user);
        if (scope.isEmpty()) {
            return Collections.emptyList();
        }
        if (scope.isAllAccess()) {
            return vulnerabilityRepository.countBySystemNameAndYear(year);
        }
        return vulnerabilityRepository.countBySystemNameAndYearAndSystemNameIn(year, scope.getSystemNames());
    }

    private List<Object[]> systemMonthCountsForUser(String year, User user) {
        BusinessLineAccessService.VulnerabilityAccessScope scope =
                businessLineAccessService.getVulnerabilityAccessScope(user);
        if (scope.isEmpty()) {
            return Collections.emptyList();
        }
        if (scope.isAllAccess()) {
            return vulnerabilityRepository.countByYearAndSystemAndMonth(year);
        }
        return vulnerabilityRepository.countByYearAndSystemAndMonthAndSystemNameIn(year, scope.getSystemNames());
    }

    /** null = all systems; empty collection = no access */
    private Collection<String> resolveSystemScope(User user) {
        BusinessLineAccessService.VulnerabilityAccessScope scope =
                businessLineAccessService.getVulnerabilityAccessScope(user);
        if (scope.isAllAccess()) {
            return null;
        }
        return scope.getSystemNames();
    }

    public DashboardMySummaryDto getMySummary(User user) {
        com.audit.dto.MyVulnerabilityCountDto counts = vulnerabilityTrackingService.getMyCount(user);
        long unread = notificationService.getUnreadCount(user);
        long pendingApprovals = 0;
        if (canReviewApprovals(user)) {
            pendingApprovals = vulnerabilityApprovalService.countPending();
        }

        List<Vulnerability> myVulns = vulnerabilityTrackingService.getMyVulnerabilities(
                        user, "assigned", null, null, false, 0, 50)
                .getContent();

        LocalDate today = LocalDate.now();
        long closedThisMonth = vulnerabilityTrackingService.countClosedThisMonth(user);

        List<DashboardMySummaryItemDto> recentItems = myVulns.stream()
                .limit(5)
                .map(v -> toSummaryItem(v, today))
                .collect(Collectors.toList());

        List<DashboardMySummaryItemDto> overdueItems = myVulns.stream()
                .filter(v -> isOverdue(v, today))
                .limit(5)
                .map(v -> toSummaryItem(v, today))
                .collect(Collectors.toList());

        return new DashboardMySummaryDto(
                counts.getAssigned(),
                counts.getInProgress(),
                counts.getPendingVerify(),
                counts.getOverdue(),
                closedThisMonth,
                unread,
                pendingApprovals,
                recentItems,
                overdueItems);
    }

    private DashboardMySummaryItemDto toSummaryItem(Vulnerability v, LocalDate today) {
        return new DashboardMySummaryItemDto(
                v.getId() != null ? v.getId().toString() : null,
                v.getName(),
                v.getSystemName(),
                v.getSeverity(),
                v.getStatus(),
                com.audit.util.VulnerabilityStatus.toDisplayLabel(v.getStatus()),
                v.getDueDate(),
                isOverdue(v, today));
    }

    private boolean isOverdue(Vulnerability v, LocalDate today) {
        if (v.getDueDate() == null) {
            return false;
        }
        java.time.LocalDate due = v.getDueDateValue() != null
                ? v.getDueDateValue()
                : com.audit.util.DateUtil.parseFlexibleDate(v.getDueDate()).orElse(null);
        return due != null && due.isBefore(today);
    }

    private boolean canReviewApprovals(User user) {
        if (user == null || user.getRole() == null) {
            return false;
        }
        String role = user.getRole();
        return com.audit.util.RoleConstants.SUPER_ADMIN.equalsIgnoreCase(role)
                || com.audit.util.RoleConstants.CODE_AUDITOR.equalsIgnoreCase(role)
                || com.audit.util.RoleConstants.PENETRATION_TESTER.equalsIgnoreCase(role);
    }

    public VulnerabilityComplianceDto getComplianceMetrics(User user) {
        Collection<String> systemScope = resolveSystemScope(user);
        if (systemScope != null && systemScope.isEmpty()) {
            return new VulnerabilityComplianceDto(0, 0, 0, 0.0, 0.0, 0, 0, Collections.emptyList());
        }

        Object[] closedSummary = vulnerabilityDashboardRepository.fetchClosedComplianceSummary(systemScope);
        Object[] activeSummary = vulnerabilityDashboardRepository.fetchActiveSummary(systemScope);

        long totalClosed = toLong(closedSummary[0]);
        long compliant = toLong(closedSummary[1]);
        long violated = totalClosed - compliant;
        double complianceRate = totalClosed == 0 ? 0.0 : (compliant * 100.0 / totalClosed);
        double avgMttr = toDouble(closedSummary[2]);

        long activeTotal = toLong(activeSummary[0]);
        long activeOverdue = toLong(activeSummary[1]);

        List<VulnerabilityComplianceDto.SeverityComplianceItem> severityItems =
                vulnerabilityDashboardRepository.fetchClosedComplianceBySeverity(systemScope).stream()
                        .map(row -> {
                            String severity = (String) row[0];
                            long closedCount = toLong(row[1]);
                            long sevCompliant = toLong(row[2]);
                            double sevRate = closedCount == 0 ? 0.0 : (sevCompliant * 100.0 / closedCount);
                            double sevMttr = toDouble(row[3]);
                            return new VulnerabilityComplianceDto.SeverityComplianceItem(
                                    severity, closedCount, sevCompliant, sevRate, sevMttr);
                        })
                        .sorted(Comparator.comparing(VulnerabilityComplianceDto.SeverityComplianceItem::getSeverity))
                        .collect(Collectors.toList());

        return new VulnerabilityComplianceDto(
                totalClosed, compliant, violated, complianceRate, avgMttr,
                activeOverdue, activeTotal, severityItems);
    }

    private static long toLong(Object value) {
        if (value == null) {
            return 0L;
        }
        if (value instanceof Number) {
            return ((Number) value).longValue();
        }
        return Long.parseLong(value.toString());
    }

    private static double toDouble(Object value) {
        if (value == null) {
            return 0.0;
        }
        if (value instanceof Number) {
            return ((Number) value).doubleValue();
        }
        return Double.parseDouble(value.toString());
    }
}
