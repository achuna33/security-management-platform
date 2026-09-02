package com.codeaudit.code_audit_backend.component;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONWriter;
import com.codeaudit.code_audit_backend.dto.ComponentSystemUsageRowDTO;
import com.codeaudit.code_audit_backend.dto.ComponentSystemUsageSearchResultDTO;
import com.codeaudit.code_audit_backend.dto.ComponentSystemUsageSystemDTO;
import com.codeaudit.code_audit_backend.entity.System;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.SbomComponent;
import com.codeaudit.code_audit_backend.model.SbomComponentVulnerabilitySummary;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.SbomComponentRepository;
import com.codeaudit.code_audit_backend.repository.SbomComponentVulnerabilitySummaryRepository;
import com.codeaudit.code_audit_backend.repository.SystemRepository;
import com.codeaudit.code_audit_backend.vulnintel.ComponentVersionAdvisor;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.PageRequest;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
public class ComponentSystemUsageService {

    private static final int MAX_KEYWORD_LENGTH = 200;
    private static final int MAX_PACKAGE_CANDIDATES = 30;

    private final ProjectComponentRepository projectComponentRepository;
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository;
    private final SystemRepository systemRepository;
    private final SbomComponentRepository sbomComponentRepository;
    private final SbomComponentVulnerabilitySummaryRepository sbomSummaryRepository;
    private final SbomBuildService sbomBuildService;
    private final SbomProperties sbomProperties;

    public ComponentSystemUsageSearchResultDTO search(String keyword, String ecosystem, Long systemId) {
        return search(keyword, ecosystem, systemId, Collections.<String>emptyList());
    }

    public ComponentSystemUsageSearchResultDTO search(
            String keyword, String ecosystem, Long systemId, List<String> packageNames) {
        return search(keyword, ecosystem, systemId, packageNames, resolveSearchResultLimit());
    }

    private ComponentSystemUsageSearchResultDTO search(
            String keyword, String ecosystem, Long systemId, List<String> packageNames, int resultLimit) {
        String normalizedKeyword = normalizeKeyword(keyword);
        String compactKeyword = compactSearchText(normalizedKeyword);
        boolean compactKeywordEmpty = !StringUtils.hasText(compactKeyword);
        String normalizedEcosystem = normalizeEcosystem(ecosystem);
        List<String> normalizedPackageNames = normalizePackageNames(packageNames);
        boolean packageNamesEmpty = normalizedPackageNames.isEmpty();
        List<String> queryPackageNames = packageNamesEmpty
                ? Collections.singletonList("__NO_PACKAGE_CANDIDATE__")
                : normalizedPackageNames;
        PageRequest pageRequest = PageRequest.of(0, resultLimit + 1);

        sbomBuildService.ensureCurrentSboms(systemId, normalizedKeyword);
        List<SbomComponent> sbomComponents = sbomComponentRepository.searchCurrentComponents(
                normalizedKeyword,
                compactKeyword,
                compactKeywordEmpty,
                queryPackageNames,
                packageNamesEmpty,
                normalizedEcosystem,
                systemId,
                pageRequest);
        ComponentSystemUsageSearchResultDTO sbomResult = buildSbomResult(
                normalizedKeyword, normalizedEcosystem, systemId, sbomComponents, resultLimit);
        ComponentSystemUsageSearchResultDTO legacyResult = searchLegacy(
                normalizedKeyword,
                normalizedEcosystem,
                systemId,
                compactKeyword,
                compactKeywordEmpty,
                queryPackageNames,
                packageNamesEmpty,
                pageRequest,
                resultLimit);
        return applyResultLimit(preferLatestProjectVersion(
                mergeResults(normalizedKeyword, normalizedEcosystem, systemId,
                        sbomResult, legacyResult, resultLimit)), resultLimit);
    }

    private ComponentSystemUsageSearchResultDTO preferLatestProjectVersion(
            ComponentSystemUsageSearchResultDTO result) {
        if (result == null || result.getRows() == null || result.getRows().isEmpty()) {
            return result;
        }
        Map<Long, String> latestVersionBySystem = new HashMap<Long, String>();
        Map<Long, Long> latestProjectIdBySystem = new HashMap<Long, Long>();
        for (ComponentSystemUsageRowDTO row : result.getRows()) {
            if (row.getSystemId() == null) {
                continue;
            }
            String currentLatest = latestVersionBySystem.get(row.getSystemId());
            Long currentProjectId = latestProjectIdBySystem.get(row.getSystemId());
            if (currentLatest == null
                    || ComponentVersionAdvisor.compareVersions(row.getProjectVersion(), currentLatest) > 0
                    || (ComponentVersionAdvisor.compareVersions(row.getProjectVersion(), currentLatest) == 0
                    && row.getProjectId() != null
                    && (currentProjectId == null || row.getProjectId() > currentProjectId))) {
                latestVersionBySystem.put(row.getSystemId(), row.getProjectVersion());
                latestProjectIdBySystem.put(row.getSystemId(), row.getProjectId());
            }
        }

        List<ComponentSystemUsageRowDTO> filtered = new ArrayList<ComponentSystemUsageRowDTO>();
        Map<Long, ComponentSystemUsageSystemDTO> systemSummaries =
                new LinkedHashMap<Long, ComponentSystemUsageSystemDTO>();
        for (ComponentSystemUsageRowDTO row : result.getRows()) {
            if (row.getSystemId() == null) {
                filtered.add(row);
                continue;
            }
            Long preferredProjectId = latestProjectIdBySystem.get(row.getSystemId());
            if (preferredProjectId != null && !preferredProjectId.equals(row.getProjectId())) {
                continue;
            }
            filtered.add(row);
            addSystemSummary(systemSummaries, row);
        }
        result.setRows(filtered);
        result.setSystems(new ArrayList<ComponentSystemUsageSystemDTO>(systemSummaries.values()));
        result.setTotal(filtered.size());
        return result;
    }

    private ComponentSystemUsageSearchResultDTO buildSbomResult(
            String keyword,
            String ecosystem,
            Long systemId,
            List<SbomComponent> components,
            int resultLimit) {
        Map<Long, SbomComponentVulnerabilitySummary> summaries = loadSbomSummaries(components);
        Map<Long, System> systemsById = loadSystemsBySbomComponents(components);

        ComponentSystemUsageSearchResultDTO result = newResult(keyword, ecosystem, systemId, resultLimit);
        List<ComponentSystemUsageRowDTO> rows = new ArrayList<ComponentSystemUsageRowDTO>();
        Map<Long, ComponentSystemUsageSystemDTO> systemSummaries =
                new LinkedHashMap<Long, ComponentSystemUsageSystemDTO>();
        for (SbomComponent component : components) {
            ComponentSystemUsageRowDTO row = toRow(
                    component,
                    systemsById.get(component.getSystemId()),
                    summaries.get(component.getId()));
            rows.add(row);
            addSystemSummary(systemSummaries, row);
        }
        result.setRows(rows);
        result.setSystems(new ArrayList<ComponentSystemUsageSystemDTO>(systemSummaries.values()));
        result.setTotal(rows.size());
        return result;
    }

    private ComponentSystemUsageSearchResultDTO searchLegacy(
            String keyword,
            String ecosystem,
            Long systemId,
            String compactKeyword,
            boolean compactKeywordEmpty,
            List<String> packageNames,
            boolean packageNamesEmpty,
            PageRequest pageRequest,
            int resultLimit) {
        List<ProjectComponent> components = projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                keyword,
                compactKeyword,
                compactKeywordEmpty,
                packageNames,
                packageNamesEmpty,
                ecosystem,
                systemId,
                AuditTask.TaskStatus.success,
                pageRequest);
        if (components == null) {
            components = Collections.emptyList();
        }
        Map<Long, Long> vulnCountByComponentId = loadVulnCounts(components);
        Map<Long, System> systemsById = loadSystemsById(components);

        ComponentSystemUsageSearchResultDTO result = newResult(keyword, ecosystem, systemId, resultLimit);
        List<ComponentSystemUsageRowDTO> rows = new ArrayList<ComponentSystemUsageRowDTO>();
        Map<Long, ComponentSystemUsageSystemDTO> systemSummaries =
                new LinkedHashMap<Long, ComponentSystemUsageSystemDTO>();
        for (ProjectComponent component : components) {
            ComponentSystemUsageRowDTO row = toRow(component, systemsById.get(resolveSystemId(component)),
                    vulnCountByComponentId.get(component.getId()));
            rows.add(row);
            addSystemSummary(systemSummaries, row);
        }
        result.setRows(rows);
        result.setSystems(new ArrayList<ComponentSystemUsageSystemDTO>(systemSummaries.values()));
        result.setTotal(rows.size());
        return result;
    }

    private int resolveSearchResultLimit() {
        int configured = sbomProperties != null ? sbomProperties.getSearchResultMaxRows() : 1000;
        return Math.max(1, configured);
    }

    private int resolveSearchExportLimit() {
        int configured = sbomProperties != null ? sbomProperties.getSearchExportMaxRows() : 10000;
        return Math.max(1, configured);
    }

    private ComponentSystemUsageSearchResultDTO applyResultLimit(
            ComponentSystemUsageSearchResultDTO result, int resultLimit) {
        if (result == null) {
            return null;
        }
        result.setResultLimit(resultLimit);
        List<ComponentSystemUsageRowDTO> rows = result.getRows();
        if (rows == null || rows.size() <= resultLimit) {
            result.setTruncated(Boolean.FALSE);
            return result;
        }
        List<ComponentSystemUsageRowDTO> limitedRows =
                new ArrayList<ComponentSystemUsageRowDTO>(rows.subList(0, resultLimit));
        Map<Long, ComponentSystemUsageSystemDTO> systemSummaries =
                new LinkedHashMap<Long, ComponentSystemUsageSystemDTO>();
        for (ComponentSystemUsageRowDTO row : limitedRows) {
            addSystemSummary(systemSummaries, row);
        }
        result.setRows(limitedRows);
        result.setSystems(new ArrayList<ComponentSystemUsageSystemDTO>(systemSummaries.values()));
        result.setTotal(limitedRows.size());
        result.setTruncated(Boolean.TRUE);
        return result;
    }

    private ComponentSystemUsageSearchResultDTO mergeResults(
            String keyword,
            String ecosystem,
            Long systemId,
            ComponentSystemUsageSearchResultDTO sbomResult,
            ComponentSystemUsageSearchResultDTO legacyResult,
            int resultLimit) {
        ComponentSystemUsageSearchResultDTO result = newResult(keyword, ecosystem, systemId, resultLimit);
        Map<String, ComponentSystemUsageRowDTO> rowsByKey =
                new LinkedHashMap<String, ComponentSystemUsageRowDTO>();
        addRows(rowsByKey, sbomResult);
        addRows(rowsByKey, legacyResult);

        List<ComponentSystemUsageRowDTO> rows =
                new ArrayList<ComponentSystemUsageRowDTO>(rowsByKey.values());
        Map<Long, ComponentSystemUsageSystemDTO> systemSummaries =
                new LinkedHashMap<Long, ComponentSystemUsageSystemDTO>();
        for (ComponentSystemUsageRowDTO row : rows) {
            addSystemSummary(systemSummaries, row);
        }
        result.setRows(rows);
        result.setSystems(new ArrayList<ComponentSystemUsageSystemDTO>(systemSummaries.values()));
        result.setTotal(rows.size());
        return result;
    }

    private void addRows(
            Map<String, ComponentSystemUsageRowDTO> rowsByKey,
            ComponentSystemUsageSearchResultDTO source) {
        if (source == null || source.getRows() == null) {
            return;
        }
        for (ComponentSystemUsageRowDTO row : source.getRows()) {
            rowsByKey.put(rowKey(row), row);
        }
    }

    private String rowKey(ComponentSystemUsageRowDTO row) {
        return safeKey(row.getSystemId())
                + "|" + safeKey(row.getProjectId())
                + "|" + safeKey(row.getTaskId())
                + "|" + safeKey(row.getEcosystem())
                + "|" + safeKey(row.getPackageName())
                + "|" + safeKey(row.getComponentVersion())
                + "|" + safeKey(row.getSourcePath());
    }

    private String safeKey(Object value) {
        return value != null ? String.valueOf(value) : "";
    }

    private ComponentSystemUsageSearchResultDTO newResult(
            String keyword, String ecosystem, Long systemId) {
        return newResult(keyword, ecosystem, systemId, resolveSearchResultLimit());
    }

    private ComponentSystemUsageSearchResultDTO newResult(
            String keyword, String ecosystem, Long systemId, int resultLimit) {
        ComponentSystemUsageSearchResultDTO result = new ComponentSystemUsageSearchResultDTO();
        result.setKeyword(keyword);
        result.setEcosystem(ecosystem != null ? ecosystem : "all");
        result.setSystemId(systemId);
        result.setResultLimit(resultLimit);
        return result;
    }

    public ExportPayload export(String keyword, String ecosystem, Long systemId, String format) {
        return export(keyword, ecosystem, systemId, format, Collections.<String>emptyList());
    }

    public ExportPayload export(
            String keyword, String ecosystem, Long systemId, String format, List<String> packageNames) {
        ComponentSystemUsageSearchResultDTO result =
                search(keyword, ecosystem, systemId, packageNames, resolveSearchExportLimit());
        String normalizedFormat = format == null ? "csv" : format.trim().toLowerCase();
        String fileName = "component-systems-" + java.lang.System.currentTimeMillis();

        if ("json".equals(normalizedFormat)) {
            byte[] body = JSON.toJSONBytes(result, JSONWriter.Feature.PrettyFormat);
            return new ExportPayload(body, MediaType.APPLICATION_JSON, fileName + ".json",
                    Boolean.TRUE.equals(result.getTruncated()), result.getResultLimit());
        }

        StringBuilder csv = new StringBuilder();
        csv.append("系统ID,系统名称,系统简称,业务线,系统负责人,项目ID,项目名称,项目版本,扫描任务ID,组件生态,组件名称,组件版本,依赖范围,是否直接依赖,版本是否已解析,解析置信度,解析来源,来源路径,漏洞数量,检测时间\n");
        for (ComponentSystemUsageRowDTO row : result.getRows()) {
            appendCsvRow(csv, row);
        }
        return new ExportPayload(
                csv.toString().getBytes(StandardCharsets.UTF_8),
                new MediaType("text", "csv", StandardCharsets.UTF_8),
                fileName + ".csv",
                Boolean.TRUE.equals(result.getTruncated()),
                result.getResultLimit());
    }

    private String normalizeKeyword(String keyword) {
        String normalized = keyword != null ? keyword.trim() : "";
        if (!StringUtils.hasText(normalized)) {
            throw new IllegalArgumentException("请输入组件名称");
        }
        if (normalized.length() > MAX_KEYWORD_LENGTH) {
            throw new IllegalArgumentException("组件名称过长（最多 200 字符）");
        }
        return normalized;
    }

    private String normalizeEcosystem(String ecosystem) {
        if (!StringUtils.hasText(ecosystem) || "all".equalsIgnoreCase(ecosystem.trim())) {
            return null;
        }
        return EcosystemNormalizer.toOsv(ecosystem);
    }

    private String compactSearchText(String text) {
        if (!StringUtils.hasText(text)) {
            return "";
        }
        return text.trim().replaceAll("[:\\-_. /]+", "");
    }

    private List<String> normalizePackageNames(List<String> packageNames) {
        if (packageNames == null || packageNames.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> normalized = new ArrayList<String>();
        for (String packageName : packageNames) {
            if (!StringUtils.hasText(packageName)) {
                continue;
            }
            String value = packageName.trim();
            if (value.length() > 255 || normalized.contains(value)) {
                continue;
            }
            normalized.add(value);
            if (normalized.size() >= MAX_PACKAGE_CANDIDATES) {
                break;
            }
        }
        return normalized;
    }

    private Map<Long, Long> loadVulnCounts(List<ProjectComponent> components) {
        if (components == null || components.isEmpty()) {
            return Collections.emptyMap();
        }
        List<Long> ids = new ArrayList<Long>();
        for (ProjectComponent component : components) {
            if (component.getId() != null) {
                ids.add(component.getId());
            }
        }
        if (ids.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<Long, Long> counts = new HashMap<Long, Long>();
        List<Object[]> rows = componentVulnerabilityRepository.countByComponentIds(ids);
        for (Object[] row : rows) {
            if (row != null && row.length >= 2 && row[0] != null && row[1] != null) {
                counts.put((Long) row[0], ((Number) row[1]).longValue());
            }
        }
        return counts;
    }

    private Map<Long, SbomComponentVulnerabilitySummary> loadSbomSummaries(
            List<SbomComponent> components) {
        if (components == null || components.isEmpty()) {
            return Collections.emptyMap();
        }
        List<Long> ids = new ArrayList<Long>();
        for (SbomComponent component : components) {
            if (component.getId() != null) {
                ids.add(component.getId());
            }
        }
        if (ids.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<Long, SbomComponentVulnerabilitySummary> summaries =
                new HashMap<Long, SbomComponentVulnerabilitySummary>();
        for (SbomComponentVulnerabilitySummary summary :
                sbomSummaryRepository.findBySbomComponentIdIn(ids)) {
            summaries.put(summary.getSbomComponentId(), summary);
        }
        return summaries;
    }

    private Map<Long, System> loadSystemsById(List<ProjectComponent> components) {
        if (components == null || components.isEmpty()) {
            return Collections.emptyMap();
        }
        List<Long> ids = new ArrayList<Long>();
        for (ProjectComponent component : components) {
            Long systemId = resolveSystemId(component);
            if (systemId != null && !ids.contains(systemId)) {
                ids.add(systemId);
            }
        }
        if (ids.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<Long, System> map = new HashMap<Long, System>();
        for (System system : systemRepository.findAllById(ids)) {
            map.put(system.getId(), system);
        }
        return map;
    }

    private Map<Long, System> loadSystemsBySbomComponents(List<SbomComponent> components) {
        if (components == null || components.isEmpty()) {
            return Collections.emptyMap();
        }
        List<Long> ids = new ArrayList<Long>();
        for (SbomComponent component : components) {
            Long systemId = component.getSystemId();
            if (systemId != null && !ids.contains(systemId)) {
                ids.add(systemId);
            }
        }
        if (ids.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<Long, System> map = new HashMap<Long, System>();
        for (System system : systemRepository.findAllById(ids)) {
            map.put(system.getId(), system);
        }
        return map;
    }

    private Long resolveSystemId(ProjectComponent component) {
        Project project = component != null ? component.getProject() : null;
        return project != null ? project.getSystemId() : null;
    }

    private ComponentSystemUsageRowDTO toRow(ProjectComponent component, System system, Long vulnCount) {
        Project project = component.getProject();
        AuditTask task = component.getAuditTask();
        ComponentSystemUsageRowDTO row = new ComponentSystemUsageRowDTO();
        row.setSystemId(project != null ? project.getSystemId() : null);
        row.setSystemName(system != null ? system.getSystemName() : null);
        row.setSystemShortName(system != null ? system.getSystemShortName() : null);
        row.setBusinessLine(system != null ? system.getBusinessLine() : null);
        row.setSystemOwner(system != null ? system.getSystemOwner() : null);
        row.setProjectId(project != null ? project.getId() : null);
        row.setProjectName(project != null ? project.getName() : null);
        row.setProjectVersion(project != null ? project.getVersion() : null);
        row.setTaskId(task != null ? task.getId() : null);
        row.setEcosystem(component.getEcosystem());
        row.setPackageName(component.getPackageName());
        row.setComponentVersion(component.getVersion());
        row.setScope(component.getScope());
        row.setDirect(component.getDirect());
        row.setVersionResolved(component.getVersionResolved());
        row.setResolutionConfidence(component.getResolutionConfidence());
        row.setResolutionSource(component.getResolutionSource());
        row.setSourcePath(component.getSourcePath());
        row.setVulnCount(vulnCount != null ? vulnCount.intValue() : 0);
        row.setDetectedTime(component.getDetectedTime());
        return row;
    }

    private ComponentSystemUsageRowDTO toRow(
            SbomComponent component,
            System system,
            SbomComponentVulnerabilitySummary summary) {
        ComponentSystemUsageRowDTO row = new ComponentSystemUsageRowDTO();
        row.setSystemId(component.getSystemId());
        row.setSystemName(system != null ? system.getSystemName() : null);
        row.setSystemShortName(system != null ? system.getSystemShortName() : null);
        row.setBusinessLine(system != null ? system.getBusinessLine() : null);
        row.setSystemOwner(system != null ? system.getSystemOwner() : null);
        row.setProjectId(component.getProjectId());
        row.setProjectName(component.getProjectName());
        row.setProjectVersion(component.getProjectVersion());
        row.setTaskId(component.getAuditTaskId());
        row.setEcosystem(component.getEcosystem());
        row.setPackageName(component.getPackageName());
        row.setComponentVersion(component.getVersion());
        row.setScope(component.getScope());
        row.setDirect(component.getDirect());
        row.setVersionResolved(component.getVersionResolved());
        row.setResolutionConfidence(component.getResolutionConfidence());
        row.setResolutionSource(component.getResolutionSource());
        row.setSourcePath(component.getSourcePath());
        row.setVulnCount(summary != null ? summary.getVulnCount() : 0);
        row.setDetectedTime(component.getDetectedTime());
        return row;
    }

    private void addSystemSummary(
            Map<Long, ComponentSystemUsageSystemDTO> systemSummaries,
            ComponentSystemUsageRowDTO row) {
        ComponentSystemUsageSystemDTO summary = systemSummaries.get(row.getSystemId());
        if (summary == null) {
            summary = toSystemSummary(row);
            systemSummaries.put(row.getSystemId(), summary);
        }
        summary.setComponentCount(summary.getComponentCount() + 1);
    }

    private ComponentSystemUsageSystemDTO toSystemSummary(ComponentSystemUsageRowDTO row) {
        ComponentSystemUsageSystemDTO summary = new ComponentSystemUsageSystemDTO();
        summary.setSystemId(row.getSystemId());
        summary.setSystemName(row.getSystemName());
        summary.setSystemShortName(row.getSystemShortName());
        summary.setBusinessLine(row.getBusinessLine());
        summary.setSystemOwner(row.getSystemOwner());
        return summary;
    }

    private void appendCsvRow(StringBuilder csv, ComponentSystemUsageRowDTO row) {
        csv.append(safeCsv(row.getSystemId()))
                .append(",").append(safeCsv(row.getSystemName()))
                .append(",").append(safeCsv(row.getSystemShortName()))
                .append(",").append(safeCsv(row.getBusinessLine()))
                .append(",").append(safeCsv(row.getSystemOwner()))
                .append(",").append(safeCsv(row.getProjectId()))
                .append(",").append(safeCsv(row.getProjectName()))
                .append(",").append(safeCsv(row.getProjectVersion()))
                .append(",").append(safeCsv(row.getTaskId()))
                .append(",").append(safeCsv(row.getEcosystem()))
                .append(",").append(safeCsv(row.getPackageName()))
                .append(",").append(safeCsv(row.getComponentVersion()))
                .append(",").append(safeCsv(row.getScope()))
                .append(",").append(safeCsv(row.getDirect()))
                .append(",").append(safeCsv(row.getVersionResolved()))
                .append(",").append(safeCsv(row.getResolutionConfidence()))
                .append(",").append(safeCsv(row.getResolutionSource()))
                .append(",").append(safeCsv(row.getSourcePath()))
                .append(",").append(safeCsv(row.getVulnCount()))
                .append(",").append(safeCsv(row.getDetectedTime()))
                .append("\n");
    }

    private String safeCsv(Object value) {
        if (value == null) {
            return "";
        }
        String text = String.valueOf(value);
        if (!StringUtils.hasText(text)) {
            return "";
        }
        if (text.contains(",") || text.contains("\"") || text.contains("\n")) {
            return "\"" + text.replace("\"", "\"\"") + "\"";
        }
        return text;
    }

    @Data
    public static class ExportPayload {
        private final byte[] body;
        private final MediaType mediaType;
        private final String fileName;
        private final boolean truncated;
        private final Integer resultLimit;
    }
}
