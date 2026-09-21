package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.SystemScanHealthDto;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.finding.FindingStatus;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskMetaProjection;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectFindingRepository;
import com.codeaudit.code_audit_backend.repository.ProjectRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

@Service
public class SystemScanHealthService {

    private static final DateTimeFormatter DT_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm");
    private static final int DEFAULT_SCAN_CYCLE_DAYS = 30;
    private static final int MAX_PAGE_SIZE = 200;

    private final SystemRepository systemRepository;
    private final ProjectRepository projectRepository;
    private final AuditTaskRepository auditTaskRepository;
    private final ProjectFindingRepository projectFindingRepository;

    public SystemScanHealthService(SystemRepository systemRepository,
                                   ProjectRepository projectRepository,
                                   AuditTaskRepository auditTaskRepository,
                                   ProjectFindingRepository projectFindingRepository) {
        this.systemRepository = systemRepository;
        this.projectRepository = projectRepository;
        this.auditTaskRepository = auditTaskRepository;
        this.projectFindingRepository = projectFindingRepository;
    }

    public SystemScanHealthDto query(String keyword,
                                     Long businessLineId,
                                     String owner,
                                     String healthStatus,
                                     Boolean onlyOpenFindings,
                                     Boolean onlyHighRisk,
                                     Boolean onlyRecentFailed,
                                     Boolean onlyNeverScanned,
                                     Integer minDaysSinceLastScan,
                                     Integer scanCycleDays,
                                     String sort,
                                     Integer page,
                                     Integer size) {
        int cycleDays = scanCycleDays != null && scanCycleDays > 0 ? scanCycleDays : DEFAULT_SCAN_CYCLE_DAYS;
        int pageIndex = page != null && page > 0 ? page - 1 : 0;
        int pageSize = Math.min(size != null && size > 0 ? size : 20, MAX_PAGE_SIZE);

        List<System> systems = systemRepository.findAll();
        systems = systems.stream()
                .filter(s -> matchesSystemFilter(s, keyword, businessLineId, owner))
                .collect(Collectors.toList());
        if (systems.isEmpty()) {
            return emptyResponse(pageIndex, pageSize);
        }

        List<Long> systemIds = systems.stream().map(System::getId).collect(Collectors.toList());
        List<Project> projects = projectRepository.findBySystemIdIn(systemIds);
        Map<Long, List<Project>> projectsBySystem = projects.stream()
                .collect(Collectors.groupingBy(Project::getSystemId));
        Map<Long, Project> projectById = projects.stream()
                .filter(p -> p.getId() != null)
                .collect(Collectors.toMap(Project::getId, p -> p, (a, b) -> a));
        List<Long> projectIds = projects.stream()
                .map(Project::getId)
                .filter(id -> id != null)
                .collect(Collectors.toList());

        List<AuditTaskMetaProjection> tasks = projectIds.isEmpty()
                ? Collections.emptyList()
                : auditTaskRepository.findMetaByProjectIdIn(projectIds);
        List<ProjectFinding> findings = projectIds.isEmpty()
                ? Collections.emptyList()
                : projectFindingRepository.findByProject_IdIn(projectIds);

        Map<Long, List<AuditTaskMetaProjection>> tasksBySystem = groupTasksBySystem(tasks, projectById);
        Map<Long, AuditTaskMetaProjection> lastSuccessByProject = buildLastSuccessByProject(tasks);
        Map<Long, List<ProjectFinding>> findingsBySystem = groupFindingsBySystem(findings);

        List<SystemScanHealthDto.Item> rows = new ArrayList<>();
        for (System system : systems) {
            List<Project> systemProjects = projectsBySystem.getOrDefault(system.getId(), Collections.emptyList());
            List<AuditTaskMetaProjection> systemTasks = tasksBySystem.getOrDefault(system.getId(), Collections.emptyList());
            List<ProjectFinding> systemFindings = findingsBySystem.getOrDefault(system.getId(), Collections.emptyList());
            rows.add(buildItem(system, systemProjects, systemTasks, systemFindings, lastSuccessByProject, cycleDays));
        }

        List<SystemScanHealthDto.Item> filtered = rows.stream()
                .filter(item -> matchesItemFilter(item, healthStatus, onlyOpenFindings, onlyHighRisk,
                        onlyRecentFailed, onlyNeverScanned, minDaysSinceLastScan))
                .collect(Collectors.toList());
        sortItems(filtered, sort);

        SystemScanHealthDto.Summary summary = buildSummary(filtered);
        int from = Math.min(pageIndex * pageSize, filtered.size());
        int to = Math.min(from + pageSize, filtered.size());
        List<SystemScanHealthDto.Item> pageItems = filtered.subList(from, to);
        int totalPages = filtered.isEmpty() ? 0 : (int) Math.ceil(filtered.size() / (double) pageSize);

        return SystemScanHealthDto.builder()
                .summary(summary)
                .page(SystemScanHealthDto.PageInfo.builder()
                        .page(pageIndex + 1)
                        .size(pageSize)
                        .total(filtered.size())
                        .totalPages(totalPages)
                        .build())
                .items(new ArrayList<>(pageItems))
                .build();
    }

    private SystemScanHealthDto.Item buildItem(System system,
                                               List<Project> projects,
                                               List<AuditTaskMetaProjection> tasks,
                                               List<ProjectFinding> findings,
                                               Map<Long, AuditTaskMetaProjection> lastSuccessByProject,
                                               int cycleDays) {
        List<AuditTaskMetaProjection> sortedTasks = new ArrayList<>(tasks);
        sortedTasks.sort(scanTimeComparator());
        AuditTaskMetaProjection lastTask = sortedTasks.isEmpty() ? null : sortedTasks.get(0);
        AuditTaskMetaProjection lastSuccessfulTask = sortedTasks.stream()
                .filter(t -> AuditTask.TaskStatus.success.equals(t.getStatus()))
                .findFirst()
                .orElse(null);
        boolean running = tasks.stream().anyMatch(t -> AuditTask.TaskStatus.running.equals(t.getStatus())
                || AuditTask.TaskStatus.pending.equals(t.getStatus()));
        LocalDateTime lastSuccessAt = taskTime(lastSuccessfulTask);
        LocalDateTime lastScanAt = taskTime(lastTask);
        Integer daysSinceLastScan = lastSuccessAt == null
                ? null
                : (int) ChronoUnit.DAYS.between(lastSuccessAt.toLocalDate(), LocalDate.now());
        boolean neverScanned = lastSuccessfulTask == null;
        boolean overdue = neverScanned || (daysSinceLastScan != null && daysSinceLastScan > cycleDays);
        boolean failed = isFailed(lastTask);
        boolean dueSoon = !overdue && daysSinceLastScan != null && daysSinceLastScan >= Math.max(1, cycleDays * 8 / 10);

        List<ProjectFinding> activeFindings = deduplicateActiveFindings(findings);
        SystemScanHealthDto.SeverityCounts severityCounts = countSeverities(activeFindings);
        int openFindings = activeFindings.size();
        int highAndAbove = severityCounts.getCritical() + severityCounts.getHigh();
        int oldestAge = oldestFindingAge(activeFindings);
        int newInLastScan = countNewFindingsInLastScan(activeFindings, lastSuccessByProject);
        String status = resolveHealthStatus(running, neverScanned, failed, overdue, dueSoon);

        Project latestProject = projects.stream()
                .max(Comparator
                        .comparing(Project::getCreateTime, Comparator.nullsFirst(Comparator.naturalOrder()))
                        .thenComparing(Project::getId, Comparator.nullsFirst(Comparator.naturalOrder())))
                .orElse(null);
        int riskScore = calculateRiskScore(neverScanned, overdue, failed, highAndAbove, severityCounts.getCritical(),
                oldestAge);

        return SystemScanHealthDto.Item.builder()
                .systemId(system.getId())
                .systemName(system.getSystemName())
                .systemShortName(system.getSystemShortName())
                .businessLine(system.getBusinessLine())
                .businessLineId(system.getBusinessLineId())
                .systemOwner(system.getSystemOwner())
                .repositoryUrl(system.getRepositoryUrl())
                .projectCount(projects.size())
                .mainLanguage(latestProject == null ? null : latestProject.getLanguage())
                .latestProjectId(latestProject == null ? null : latestProject.getId())
                .latestProjectVersion(latestProject == null ? null : latestProject.getVersion())
                .lastSuccessfulTaskId(lastSuccessfulTask == null ? null : lastSuccessfulTask.getId())
                .lastSuccessfulScanAt(formatDateTime(lastSuccessAt))
                .lastScanAt(formatDateTime(lastScanAt))
                .lastScanTaskId(lastTask == null ? null : lastTask.getId())
                .lastScanStatus(lastTask == null || lastTask.getStatus() == null ? null : lastTask.getStatus().name())
                .lastScanResult(labelTaskStatus(lastTask))
                .lastScanError(lastTask == null ? null : lastTask.getErrorMessage())
                .lastScanProgressPercent(lastTask == null ? null : lastTask.getProgressPercent())
                .daysSinceLastScan(daysSinceLastScan)
                .neverScanned(neverScanned)
                .scanOverdue(overdue)
                .healthStatus(status)
                .healthStatusLabel(labelHealthStatus(status))
                .openFindings(openFindings)
                .highAndAboveOpenFindings(highAndAbove)
                .oldestOpenFindingAgeDays(oldestAge)
                .newOpenFindingsInLastScan(newInLastScan)
                .riskScore(riskScore)
                .severityCounts(severityCounts)
                .build();
    }

    private boolean matchesSystemFilter(System system, String keyword, Long businessLineId, String owner) {
        if (businessLineId != null && !businessLineId.equals(system.getBusinessLineId())) {
            return false;
        }
        if (StringUtils.hasText(owner) && !contains(system.getSystemOwner(), owner)) {
            return false;
        }
        if (!StringUtils.hasText(keyword)) {
            return true;
        }
        return contains(system.getSystemName(), keyword)
                || contains(system.getSystemShortName(), keyword)
                || contains(system.getSystemOwner(), keyword)
                || contains(system.getBusinessLine(), keyword)
                || contains(system.getRepositoryUrl(), keyword);
    }

    private boolean matchesItemFilter(SystemScanHealthDto.Item item,
                                      String healthStatus,
                                      Boolean onlyOpenFindings,
                                      Boolean onlyHighRisk,
                                      Boolean onlyRecentFailed,
                                      Boolean onlyNeverScanned,
                                      Integer minDaysSinceLastScan) {
        if (StringUtils.hasText(healthStatus)
                && !healthStatus.trim().equalsIgnoreCase(item.getHealthStatus())) {
            return false;
        }
        if (Boolean.TRUE.equals(onlyOpenFindings) && item.getOpenFindings() <= 0) {
            return false;
        }
        if (Boolean.TRUE.equals(onlyHighRisk) && item.getHighAndAboveOpenFindings() <= 0) {
            return false;
        }
        if (Boolean.TRUE.equals(onlyRecentFailed) && !"recent_failed".equals(item.getHealthStatus())) {
            return false;
        }
        if (Boolean.TRUE.equals(onlyNeverScanned) && !item.isNeverScanned()) {
            return false;
        }
        if (minDaysSinceLastScan != null && minDaysSinceLastScan > 0) {
            if (item.getDaysSinceLastScan() == null || item.getDaysSinceLastScan() < minDaysSinceLastScan) {
                return false;
            }
        }
        return true;
    }

    private Map<Long, List<AuditTaskMetaProjection>> groupTasksBySystem(
            List<AuditTaskMetaProjection> tasks, Map<Long, Project> projectById) {
        Map<Long, List<AuditTaskMetaProjection>> result = new HashMap<>();
        for (AuditTaskMetaProjection task : tasks) {
            Project project = task.getProjectId() == null ? null : projectById.get(task.getProjectId());
            if (project == null || project.getSystemId() == null) {
                continue;
            }
            result.computeIfAbsent(project.getSystemId(), k -> new ArrayList<>()).add(task);
        }
        return result;
    }

    private Map<Long, List<ProjectFinding>> groupFindingsBySystem(List<ProjectFinding> findings) {
        Map<Long, List<ProjectFinding>> result = new HashMap<>();
        for (ProjectFinding finding : findings) {
            if (finding.getProject() == null || finding.getProject().getSystemId() == null) {
                continue;
            }
            result.computeIfAbsent(finding.getProject().getSystemId(), k -> new ArrayList<>()).add(finding);
        }
        return result;
    }

    private Map<Long, AuditTaskMetaProjection> buildLastSuccessByProject(List<AuditTaskMetaProjection> tasks) {
        Map<Long, AuditTaskMetaProjection> result = new HashMap<>();
        List<AuditTaskMetaProjection> sorted = new ArrayList<>(tasks);
        sorted.sort(scanTimeComparator());
        for (AuditTaskMetaProjection task : sorted) {
            if (task.getProjectId() == null || !AuditTask.TaskStatus.success.equals(task.getStatus())) {
                continue;
            }
            result.putIfAbsent(task.getProjectId(), task);
        }
        return result;
    }

    private List<ProjectFinding> deduplicateActiveFindings(Collection<ProjectFinding> findings) {
        Map<String, ProjectFinding> byFingerprint = new LinkedHashMap<>();
        for (ProjectFinding finding : findings) {
            if (!isActiveFinding(finding.getStatus())) {
                continue;
            }
            String key = finding.getKind() + ":" + (StringUtils.hasText(finding.getFingerprint())
                    ? finding.getFingerprint()
                    : String.valueOf(finding.getId()));
            ProjectFinding existing = byFingerprint.get(key);
            if (existing == null || isNewer(finding, existing)) {
                byFingerprint.put(key, finding);
            }
        }
        return new ArrayList<>(byFingerprint.values());
    }

    private SystemScanHealthDto.SeverityCounts countSeverities(List<ProjectFinding> findings) {
        int critical = 0;
        int high = 0;
        int medium = 0;
        int low = 0;
        int info = 0;
        int unknown = 0;
        for (ProjectFinding finding : findings) {
            String severity = normalizeSeverity(finding.getSeverity());
            if ("critical".equals(severity)) {
                critical++;
            } else if ("high".equals(severity)) {
                high++;
            } else if ("medium".equals(severity)) {
                medium++;
            } else if ("low".equals(severity)) {
                low++;
            } else if ("info".equals(severity)) {
                info++;
            } else {
                unknown++;
            }
        }
        return SystemScanHealthDto.SeverityCounts.builder()
                .critical(critical)
                .high(high)
                .medium(medium)
                .low(low)
                .info(info)
                .unknown(unknown)
                .build();
    }

    private int oldestFindingAge(List<ProjectFinding> findings) {
        LocalDate oldest = null;
        for (ProjectFinding finding : findings) {
            LocalDateTime firstSeen = finding.getFirstSeenAt() != null ? finding.getFirstSeenAt() : finding.getCreatedAt();
            if (firstSeen == null) {
                continue;
            }
            LocalDate date = firstSeen.toLocalDate();
            if (oldest == null || date.isBefore(oldest)) {
                oldest = date;
            }
        }
        return oldest == null ? 0 : (int) ChronoUnit.DAYS.between(oldest, LocalDate.now());
    }

    private int countNewFindingsInLastScan(
            List<ProjectFinding> findings, Map<Long, AuditTaskMetaProjection> lastSuccessByProject) {
        int count = 0;
        for (ProjectFinding finding : findings) {
            if (finding.getProject() == null || finding.getProject().getId() == null) {
                continue;
            }
            AuditTaskMetaProjection lastSuccess = lastSuccessByProject.get(finding.getProject().getId());
            if (lastSuccess == null || lastSuccess.getId() == null || finding.getFirstSeenTaskId() == null) {
                continue;
            }
            if (lastSuccess.getId().equals(finding.getFirstSeenTaskId())) {
                count++;
            }
        }
        return count;
    }

    private String resolveHealthStatus(boolean running, boolean neverScanned, boolean failed, boolean overdue, boolean dueSoon) {
        if (running) {
            return "running";
        }
        if (neverScanned) {
            return "never_scanned";
        }
        if (failed) {
            return "recent_failed";
        }
        if (overdue) {
            return "overdue";
        }
        if (dueSoon) {
            return "due_soon";
        }
        return "normal";
    }

    private String labelHealthStatus(String status) {
        if ("running".equals(status)) {
            return "扫描中";
        }
        if ("never_scanned".equals(status)) {
            return "从未扫描";
        }
        if ("recent_failed".equals(status)) {
            return "最近失败";
        }
        if ("overdue".equals(status)) {
            return "已超期";
        }
        if ("due_soon".equals(status)) {
            return "即将超期";
        }
        return "正常";
    }

    private int calculateRiskScore(boolean neverScanned,
                                   boolean overdue,
                                   boolean failed,
                                   int highAndAbove,
                                   int critical,
                                   int oldestAge) {
        int score = 0;
        if (neverScanned) {
            score += 40;
        } else if (overdue) {
            score += 30;
        }
        if (failed) {
            score += 20;
        }
        score += critical * 10;
        score += Math.max(0, highAndAbove - critical) * 6;
        if (oldestAge > 30) {
            score += 10;
        }
        return score;
    }

    private SystemScanHealthDto.Summary buildSummary(List<SystemScanHealthDto.Item> items) {
        int neverScanned = 0;
        int overdue = 0;
        int dueSoon = 0;
        int recentFailed = 0;
        int running = 0;
        int withOpen = 0;
        int withHigh = 0;
        int highFindings = 0;
        int openFindings = 0;
        for (SystemScanHealthDto.Item item : items) {
            if (item.isNeverScanned()) {
                neverScanned++;
            }
            if (item.isScanOverdue()) {
                overdue++;
            }
            if ("due_soon".equals(item.getHealthStatus())) {
                dueSoon++;
            }
            if ("recent_failed".equals(item.getHealthStatus())) {
                recentFailed++;
            }
            if ("running".equals(item.getHealthStatus())) {
                running++;
            }
            if (item.getOpenFindings() > 0) {
                withOpen++;
            }
            if (item.getHighAndAboveOpenFindings() > 0) {
                withHigh++;
            }
            highFindings += item.getHighAndAboveOpenFindings();
            openFindings += item.getOpenFindings();
        }
        return SystemScanHealthDto.Summary.builder()
                .totalSystems(items.size())
                .neverScannedSystems(neverScanned)
                .overdueSystems(overdue)
                .dueSoonSystems(dueSoon)
                .recentFailedSystems(recentFailed)
                .runningSystems(running)
                .systemsWithOpenFindings(withOpen)
                .systemsWithHighOpenFindings(withHigh)
                .highAndAboveOpenFindings(highFindings)
                .openFindings(openFindings)
                .build();
    }

    private void sortItems(List<SystemScanHealthDto.Item> items, String sort) {
        Comparator<SystemScanHealthDto.Item> comparator;
        String normalized = StringUtils.hasText(sort) ? sort.trim().toLowerCase(Locale.ROOT) : "risk_desc";
        if ("days_desc".equals(normalized)) {
            comparator = Comparator.comparing(
                    i -> i.getDaysSinceLastScan() == null ? Integer.MAX_VALUE : i.getDaysSinceLastScan(),
                    Comparator.reverseOrder());
        } else if ("last_scan_asc".equals(normalized)) {
            comparator = Comparator.comparing(
                    SystemScanHealthDto.Item::getLastSuccessfulScanAt,
                    Comparator.nullsFirst(String::compareTo));
        } else if ("open_desc".equals(normalized)) {
            comparator = Comparator.comparing(SystemScanHealthDto.Item::getOpenFindings, Comparator.reverseOrder());
        } else if ("high_desc".equals(normalized)) {
            comparator = Comparator.comparing(SystemScanHealthDto.Item::getHighAndAboveOpenFindings, Comparator.reverseOrder());
        } else if ("system_name_asc".equals(normalized)) {
            comparator = Comparator.comparing(SystemScanHealthDto.Item::getSystemName, Comparator.nullsLast(String::compareTo));
        } else {
            comparator = Comparator.comparing(SystemScanHealthDto.Item::getRiskScore, Comparator.reverseOrder())
                    .thenComparing(i -> i.getDaysSinceLastScan() == null ? Integer.MAX_VALUE : i.getDaysSinceLastScan(),
                            Comparator.reverseOrder());
        }
        items.sort(comparator
                .thenComparing(SystemScanHealthDto.Item::getHighAndAboveOpenFindings, Comparator.reverseOrder())
                .thenComparing(SystemScanHealthDto.Item::getOpenFindings, Comparator.reverseOrder())
                .thenComparing(SystemScanHealthDto.Item::getSystemName, Comparator.nullsLast(String::compareTo)));
    }

    private Comparator<AuditTaskMetaProjection> scanTimeComparator() {
        return Comparator
                .comparing((AuditTaskMetaProjection t) -> {
                    LocalDateTime time = taskTime(t);
                    return time == null ? LocalDateTime.MIN : time;
                }, Comparator.reverseOrder())
                .thenComparing(AuditTaskMetaProjection::getId, Comparator.nullsLast(Comparator.reverseOrder()));
    }

    private LocalDateTime taskTime(AuditTaskMetaProjection task) {
        if (task == null) {
            return null;
        }
        if (task.getEndTime() != null) {
            return task.getEndTime();
        }
        return task.getStartTime();
    }

    private boolean isFailed(AuditTaskMetaProjection task) {
        return task != null && (AuditTask.TaskStatus.failed.equals(task.getStatus())
                || AuditTask.TaskStatus.timeout.equals(task.getStatus())
                || AuditTask.TaskStatus.cancelled.equals(task.getStatus()));
    }

    private String labelTaskStatus(AuditTaskMetaProjection task) {
        if (task == null || task.getStatus() == null) {
            return null;
        }
        if (AuditTask.TaskStatus.success.equals(task.getStatus())) {
            return "完成";
        }
        if (AuditTask.TaskStatus.failed.equals(task.getStatus())) {
            return "失败";
        }
        if (AuditTask.TaskStatus.timeout.equals(task.getStatus())) {
            return "超时";
        }
        if (AuditTask.TaskStatus.cancelled.equals(task.getStatus())) {
            return "已取消";
        }
        if (AuditTask.TaskStatus.running.equals(task.getStatus())) {
            return "扫描中";
        }
        return "待执行";
    }

    private boolean isActiveFinding(String status) {
        String normalized = normalizeStatus(status);
        if (FindingStatus.isClosedStatus(normalized)) {
            return false;
        }
        Set<String> active = new HashSet<>();
        active.add(FindingStatus.OPEN.getValue());
        active.add(FindingStatus.CONFIRMED.getValue());
        active.add(FindingStatus.FIXED_CANDIDATE.getValue());
        active.add("reopened");
        active.add("in_progress");
        return active.contains(normalized);
    }

    private String normalizeStatus(String status) {
        if (!StringUtils.hasText(status)) {
            return FindingStatus.OPEN.getValue();
        }
        return status.trim().toLowerCase(Locale.ROOT);
    }

    private String normalizeSeverity(String severity) {
        if (!StringUtils.hasText(severity)) {
            return "unknown";
        }
        String raw = severity.trim();
        String v = raw.toLowerCase(Locale.ROOT);
        if ("严重".equals(raw) || "critical".equals(v) || "致命".equals(raw)) {
            return "critical";
        }
        if ("高危".equals(raw) || "高".equals(raw) || "high".equals(v)) {
            return "high";
        }
        if ("中危".equals(raw) || "中".equals(raw) || "medium".equals(v)) {
            return "medium";
        }
        if ("低危".equals(raw) || "低".equals(raw) || "low".equals(v)) {
            return "low";
        }
        if ("提示".equals(raw) || "info".equals(v) || "informational".equals(v)) {
            return "info";
        }
        return "unknown";
    }

    private boolean isNewer(ProjectFinding a, ProjectFinding b) {
        LocalDateTime at = a.getUpdatedAt() != null ? a.getUpdatedAt() : a.getCreatedAt();
        LocalDateTime bt = b.getUpdatedAt() != null ? b.getUpdatedAt() : b.getCreatedAt();
        if (at == null) {
            return false;
        }
        if (bt == null) {
            return true;
        }
        return at.isAfter(bt);
    }

    private boolean contains(String source, String keyword) {
        if (!StringUtils.hasText(source) || !StringUtils.hasText(keyword)) {
            return false;
        }
        return source.toLowerCase(Locale.ROOT).contains(keyword.trim().toLowerCase(Locale.ROOT));
    }

    private String formatDateTime(LocalDateTime time) {
        return time == null ? null : time.format(DT_FMT);
    }

    private SystemScanHealthDto emptyResponse(int pageIndex, int pageSize) {
        return SystemScanHealthDto.builder()
                .summary(buildSummary(Collections.emptyList()))
                .page(SystemScanHealthDto.PageInfo.builder()
                        .page(pageIndex + 1)
                        .size(pageSize)
                        .total(0)
                        .totalPages(0)
                        .build())
                .items(Collections.emptyList())
                .build();
    }
}
