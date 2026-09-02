package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.dto.ComponentSystemUsageSearchResultDTO;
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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.data.domain.PageRequest;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ComponentSystemUsageServiceTest {

    @Mock
    private ProjectComponentRepository projectComponentRepository;

    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;

    @Mock
    private SystemRepository systemRepository;

    @Mock
    private SbomComponentRepository sbomComponentRepository;

    @Mock
    private SbomComponentVulnerabilitySummaryRepository sbomSummaryRepository;

    @Mock
    private SbomBuildService sbomBuildService;

    private SbomProperties sbomProperties;

    private ComponentSystemUsageService service;

    @BeforeEach
    void setUp() {
        sbomProperties = new SbomProperties();
        service = new ComponentSystemUsageService(
                projectComponentRepository,
                componentVulnerabilityRepository,
                systemRepository,
                sbomComponentRepository,
                sbomSummaryRepository,
                sbomBuildService,
                sbomProperties);
    }

    @Test
    void searchUsesCurrentSbomSnapshotBeforeLegacyTables() {
        SbomComponent component = new SbomComponent();
        component.setId(501L);
        component.setSystemId(9L);
        component.setProjectId(11L);
        component.setProjectName("支付服务");
        component.setProjectVersion("v2.1.0");
        component.setAuditTaskId(31L);
        component.setEcosystem("Maven");
        component.setPackageName("com.alibaba:fastjson");
        component.setNormalizedName("com.alibaba:fastjson");
        component.setVersion("1.2.83");
        component.setDirect(Boolean.TRUE);
        component.setVersionResolved(Boolean.TRUE);

        SbomComponentVulnerabilitySummary summary = new SbomComponentVulnerabilitySummary();
        summary.setSbomComponentId(501L);
        summary.setVulnCount(3);

        System system = new System();
        system.setId(9L);
        system.setSystemName("支付系统");

        when(sbomComponentRepository.searchCurrentComponents(
                "fastjson",
                "fastjson",
                false,
                Collections.singletonList("com.alibaba:fastjson"),
                false,
                null,
                null,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.singletonList(component));
        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                eq("fastjson"),
                eq("fastjson"),
                eq(false),
                any(),
                eq(false),
                eq(null),
                eq(null),
                eq(AuditTask.TaskStatus.success),
                eq(PageRequest.of(0, 1001))))
                .thenReturn(Collections.<ProjectComponent>emptyList());
        when(sbomSummaryRepository.findBySbomComponentIdIn(Collections.singletonList(501L)))
                .thenReturn(Collections.singletonList(summary));
        when(systemRepository.findAllById(Collections.singletonList(9L)))
                .thenReturn(Collections.singletonList(system));

        ComponentSystemUsageSearchResultDTO result = service.search(
                "fastjson",
                "all",
                null,
                Collections.singletonList("com.alibaba:fastjson"));

        assertEquals(1, result.getTotal().intValue());
        assertEquals("1.2.83", result.getRows().get(0).getComponentVersion());
        assertEquals(3, result.getRows().get(0).getVulnCount().intValue());
        verify(sbomBuildService).ensureCurrentSboms(null, "fastjson");
    }

    @Test
    void searchMergesSbomAndLatestComponentsAcrossSystems() {
        SbomComponent sbomComponent = new SbomComponent();
        sbomComponent.setId(501L);
        sbomComponent.setSystemId(9L);
        sbomComponent.setProjectId(11L);
        sbomComponent.setProjectName("支付服务");
        sbomComponent.setProjectVersion("v2.1.0");
        sbomComponent.setAuditTaskId(31L);
        sbomComponent.setEcosystem("Maven");
        sbomComponent.setPackageName("com.alibaba:fastjson");
        sbomComponent.setNormalizedName("com.alibaba:fastjson");
        sbomComponent.setVersion("1.2.83");
        sbomComponent.setDirect(Boolean.TRUE);
        sbomComponent.setVersionResolved(Boolean.TRUE);

        Project project = new Project();
        project.setId(12L);
        project.setSystemId(10L);
        project.setName("门户服务");
        project.setVersion("v1.0.0");

        AuditTask task = new AuditTask();
        task.setId(41L);
        task.setProject(project);

        ProjectComponent legacyComponent = new ProjectComponent();
        legacyComponent.setId(601L);
        legacyComponent.setProject(project);
        legacyComponent.setAuditTask(task);
        legacyComponent.setEcosystem("Maven");
        legacyComponent.setPackageName("com.alibaba:fastjson");
        legacyComponent.setVersion("1.2.79");
        legacyComponent.setDirect(Boolean.TRUE);
        legacyComponent.setVersionResolved(Boolean.TRUE);

        when(sbomComponentRepository.searchCurrentComponents(
                "fastjson",
                "fastjson",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                null,
                null,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.singletonList(sbomComponent));
        when(sbomSummaryRepository.findBySbomComponentIdIn(Collections.singletonList(501L)))
                .thenReturn(Collections.<SbomComponentVulnerabilitySummary>emptyList());
        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                "fastjson",
                "fastjson",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                null,
                null,
                AuditTask.TaskStatus.success,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.singletonList(legacyComponent));
        when(componentVulnerabilityRepository.countByComponentIds(Collections.singletonList(601L)))
                .thenReturn(Collections.<Object[]>emptyList());
        when(systemRepository.findAllById(Collections.singletonList(9L)))
                .thenReturn(Collections.<System>emptyList());
        when(systemRepository.findAllById(Collections.singletonList(10L)))
                .thenReturn(Collections.<System>emptyList());

        ComponentSystemUsageSearchResultDTO result = service.search("fastjson", "all", null);

        assertEquals(2, result.getTotal().intValue());
        assertEquals(2, result.getSystems().size());
    }

    @Test
    void searchMapsLatestComponentsToSystems() {
        Project project = new Project();
        project.setId(11L);
        project.setSystemId(9L);
        project.setName("支付服务");
        project.setVersion("v2.1.0");

        AuditTask task = new AuditTask();
        task.setId(31L);
        task.setProject(project);

        ProjectComponent component = new ProjectComponent();
        component.setId(101L);
        component.setProject(project);
        component.setAuditTask(task);
        component.setEcosystem("Maven");
        component.setPackageName("org.apache.logging.log4j:log4j-core");
        component.setVersion("2.14.1");
        component.setDirect(Boolean.TRUE);
        component.setVersionResolved(Boolean.TRUE);

        System system = new System();
        system.setId(9L);
        system.setSystemName("支付系统");
        system.setSystemShortName("支付");
        system.setSystemOwner("张三");

        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                "log4j",
                "log4j",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                "Maven",
                null,
                AuditTask.TaskStatus.success,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.singletonList(component));
        when(sbomComponentRepository.searchCurrentComponents(
                "log4j",
                "log4j",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                "Maven",
                null,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.<SbomComponent>emptyList());
        when(componentVulnerabilityRepository.countByComponentIds(Collections.singletonList(101L)))
                .thenReturn(Collections.<Object[]>singletonList(new Object[]{101L, 2L}));
        when(systemRepository.findAllById(Collections.singletonList(9L)))
                .thenReturn(Collections.singletonList(system));

        ComponentSystemUsageSearchResultDTO result = service.search(" log4j ", "Maven", null);

        assertEquals("log4j", result.getKeyword());
        assertEquals("Maven", result.getEcosystem());
        assertEquals(1, result.getTotal().intValue());
        assertEquals(1, result.getSystems().size());
        assertEquals("支付系统", result.getSystems().get(0).getSystemName());
        assertEquals(1, result.getSystems().get(0).getComponentCount().intValue());
        assertEquals("2.14.1", result.getRows().get(0).getComponentVersion());
        assertEquals(2, result.getRows().get(0).getVulnCount().intValue());
        assertEquals(31L, result.getRows().get(0).getTaskId());
        verify(sbomBuildService).ensureCurrentSboms(null, "log4j");
    }

    @Test
    void searchFallsBackToLatestComponentsWhenCurrentSbomMissesKeyword() {
        Project project = new Project();
        project.setId(15L);
        project.setSystemId(9L);
        project.setName("支付服务");
        project.setVersion("v3");

        AuditTask task = new AuditTask();
        task.setId(51L);
        task.setProject(project);

        ProjectComponent component = new ProjectComponent();
        component.setId(301L);
        component.setProject(project);
        component.setAuditTask(task);
        component.setEcosystem("Maven");
        component.setPackageName("org.apache.commons:commons-lang3");
        component.setVersion("3.12.0");
        component.setDirect(Boolean.TRUE);
        component.setVersionResolved(Boolean.TRUE);

        when(sbomComponentRepository.searchCurrentComponents(
                "commons",
                "commons",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                "Maven",
                null,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.<SbomComponent>emptyList());
        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                "commons",
                "commons",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                "Maven",
                null,
                AuditTask.TaskStatus.success,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.singletonList(component));
        when(componentVulnerabilityRepository.countByComponentIds(Collections.singletonList(301L)))
                .thenReturn(Collections.<Object[]>emptyList());
        when(systemRepository.findAllById(Collections.singletonList(9L)))
                .thenReturn(Collections.<System>emptyList());

        ComponentSystemUsageSearchResultDTO result = service.search("commons", "Maven", null);

        assertEquals(1, result.getTotal().intValue());
        assertEquals("org.apache.commons:commons-lang3", result.getRows().get(0).getPackageName());
    }

    @Test
    void searchUsesCompactKeywordForCoordinateVariants() {
        Project project = new Project();
        project.setId(11L);
        project.setSystemId(9L);
        project.setName("支付服务");
        project.setVersion("v2.1.0");

        AuditTask task = new AuditTask();
        task.setId(31L);
        task.setProject(project);

        ProjectComponent component = new ProjectComponent();
        component.setId(101L);
        component.setProject(project);
        component.setAuditTask(task);
        component.setEcosystem("Maven");
        component.setPackageName("org.apache.logging.log4j:log4j-core");
        component.setVersion("2.14.1");
        component.setDirect(Boolean.TRUE);
        component.setVersionResolved(Boolean.TRUE);

        when(sbomComponentRepository.searchCurrentComponents(
                eq("log4j core"),
                eq("log4jcore"),
                eq(false),
                any(),
                eq(true),
                eq("Maven"),
                eq(null),
                eq(PageRequest.of(0, 1001))))
                .thenReturn(Collections.<SbomComponent>emptyList());
        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                eq("log4j core"),
                eq("log4jcore"),
                eq(false),
                any(),
                eq(true),
                eq("Maven"),
                eq(null),
                eq(AuditTask.TaskStatus.success),
                eq(PageRequest.of(0, 1001))))
                .thenReturn(Collections.singletonList(component));
        when(componentVulnerabilityRepository.countByComponentIds(Collections.singletonList(101L)))
                .thenReturn(Collections.<Object[]>emptyList());
        when(systemRepository.findAllById(Collections.singletonList(9L)))
                .thenReturn(Collections.<System>emptyList());

        ComponentSystemUsageSearchResultDTO result = service.search("log4j core", "maven", null);

        assertEquals(1, result.getTotal().intValue());
        assertEquals("org.apache.logging.log4j:log4j-core", result.getRows().get(0).getPackageName());
    }

    @Test
    void searchPassesMatchedPackageCandidatesToRepository() {
        when(sbomComponentRepository.searchCurrentComponents(
                "fast",
                "fast",
                false,
                Collections.singletonList("com.alibaba:fastjson"),
                false,
                null,
                null,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.<SbomComponent>emptyList());
        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                "fast",
                "fast",
                false,
                Collections.singletonList("com.alibaba:fastjson"),
                false,
                null,
                null,
                AuditTask.TaskStatus.success,
                PageRequest.of(0, 1001)))
                .thenReturn(Collections.<ProjectComponent>emptyList());

        ComponentSystemUsageSearchResultDTO result = service.search(
                "fast",
                "all",
                null,
                Collections.singletonList("com.alibaba:fastjson"));

        assertEquals(0, result.getTotal().intValue());
    }

    @Test
    void searchTruncatesRowsAtConfiguredLimit() {
        sbomProperties.setSearchResultMaxRows(2);

        SbomComponent first = sbomComponent(501L, 1L, "支付服务", "1.0.0");
        SbomComponent second = sbomComponent(502L, 2L, "门户服务", "1.0.0");
        SbomComponent third = sbomComponent(503L, 3L, "订单服务", "1.0.0");

        when(sbomComponentRepository.searchCurrentComponents(
                "fastjson",
                "fastjson",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                null,
                null,
                PageRequest.of(0, 3)))
                .thenReturn(Arrays.asList(first, second, third));
        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                "fastjson",
                "fastjson",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                null,
                null,
                AuditTask.TaskStatus.success,
                PageRequest.of(0, 3)))
                .thenReturn(Collections.<ProjectComponent>emptyList());
        when(sbomSummaryRepository.findBySbomComponentIdIn(Arrays.asList(501L, 502L, 503L)))
                .thenReturn(Collections.<SbomComponentVulnerabilitySummary>emptyList());
        when(systemRepository.findAllById(Arrays.asList(1L, 2L, 3L)))
                .thenReturn(Collections.<System>emptyList());

        ComponentSystemUsageSearchResultDTO result = service.search("fastjson", "all", null);

        assertEquals(2, result.getTotal().intValue());
        assertEquals(2, result.getRows().size());
        assertEquals(Boolean.TRUE, result.getTruncated());
        assertEquals(2, result.getResultLimit().intValue());
    }

    @Test
    void searchRejectsBlankKeyword() {
        assertThrows(IllegalArgumentException.class, () -> service.search(" ", "all", null));
    }

    @Test
    void exportUsesCurrentFilteredRows() {
        ProjectComponent component = new ProjectComponent();
        Project project = new Project();
        project.setId(12L);
        project.setSystemId(8L);
        project.setName("门户");
        project.setVersion("v1");
        AuditTask task = new AuditTask();
        task.setId(44L);
        component.setId(202L);
        component.setProject(project);
        component.setAuditTask(task);
        component.setEcosystem("npm");
        component.setPackageName("lodash");
        component.setVersion("4.17.21");

        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                "lodash",
                "lodash",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                null,
                8L,
                AuditTask.TaskStatus.success,
                PageRequest.of(0, 10001)))
                .thenReturn(Collections.singletonList(component));
        when(sbomComponentRepository.searchCurrentComponents(
                "lodash",
                "lodash",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                null,
                8L,
                PageRequest.of(0, 10001)))
                .thenReturn(Collections.<SbomComponent>emptyList());
        when(componentVulnerabilityRepository.countByComponentIds(Collections.singletonList(202L)))
                .thenReturn(Arrays.<Object[]>asList(new Object[]{202L, 0L}));
        when(systemRepository.findAllById(Collections.singletonList(8L)))
                .thenReturn(Collections.<System>emptyList());

        ComponentSystemUsageService.ExportPayload payload = service.export("lodash", "all", 8L, "csv");
        String csv = new String(payload.getBody(), java.nio.charset.StandardCharsets.UTF_8);

        assertEquals("component-systems-", payload.getFileName().substring(0, 18));
        org.junit.jupiter.api.Assertions.assertTrue(csv.startsWith("系统ID,系统名称,系统简称,业务线,系统负责人"));
        org.junit.jupiter.api.Assertions.assertTrue(csv.contains("lodash"));
        org.junit.jupiter.api.Assertions.assertTrue(csv.contains("4.17.21"));
        verify(sbomBuildService).ensureCurrentSboms(8L, "lodash");
    }

    @Test
    void exportUsesSeparateExportLimitAndMarksTruncatedPayload() {
        sbomProperties.setSearchExportMaxRows(2);

        SbomComponent first = sbomComponent(501L, 1L, "支付服务", "1.0.0");
        SbomComponent second = sbomComponent(502L, 2L, "门户服务", "1.0.0");
        SbomComponent third = sbomComponent(503L, 3L, "订单服务", "1.0.0");

        when(sbomComponentRepository.searchCurrentComponents(
                "fastjson",
                "fastjson",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                null,
                null,
                PageRequest.of(0, 3)))
                .thenReturn(Arrays.asList(first, second, third));
        when(projectComponentRepository.findLatestSuccessComponentsByPackageKeyword(
                "fastjson",
                "fastjson",
                false,
                Collections.singletonList("__NO_PACKAGE_CANDIDATE__"),
                true,
                null,
                null,
                AuditTask.TaskStatus.success,
                PageRequest.of(0, 3)))
                .thenReturn(Collections.<ProjectComponent>emptyList());
        when(sbomSummaryRepository.findBySbomComponentIdIn(Arrays.asList(501L, 502L, 503L)))
                .thenReturn(Collections.<SbomComponentVulnerabilitySummary>emptyList());
        when(systemRepository.findAllById(Arrays.asList(1L, 2L, 3L)))
                .thenReturn(Collections.<System>emptyList());

        ComponentSystemUsageService.ExportPayload payload =
                service.export("fastjson", "all", null, "csv");
        String csv = new String(payload.getBody(), java.nio.charset.StandardCharsets.UTF_8);

        assertEquals(2, payload.getResultLimit().intValue());
        org.junit.jupiter.api.Assertions.assertTrue(payload.isTruncated());
        org.junit.jupiter.api.Assertions.assertTrue(csv.contains("支付服务"));
        org.junit.jupiter.api.Assertions.assertTrue(csv.contains("门户服务"));
        org.junit.jupiter.api.Assertions.assertFalse(csv.contains("订单服务"));
    }

    private static SbomComponent sbomComponent(Long id, Long systemId, String projectName, String version) {
        SbomComponent component = new SbomComponent();
        component.setId(id);
        component.setSystemId(systemId);
        component.setProjectId(systemId + 100);
        component.setProjectName(projectName);
        component.setProjectVersion("v" + systemId);
        component.setAuditTaskId(systemId + 200);
        component.setEcosystem("Maven");
        component.setPackageName("com.alibaba:fastjson");
        component.setNormalizedName("com.alibaba:fastjson");
        component.setVersion(version);
        component.setDirect(Boolean.TRUE);
        component.setVersionResolved(Boolean.TRUE);
        return component;
    }
}
