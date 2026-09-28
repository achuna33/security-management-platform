package com.codeaudit.code_audit_backend.scan.incremental;

import com.codeaudit.code_audit_backend.finding.FindingFingerprintService;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectConfig;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectConfigRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class IncrementalScanResultMergerTest {

    @Mock
    private VulnerabilityRepository vulnerabilityRepository;
    @Mock
    private ComponentVulnerabilityRepository componentVulnerabilityRepository;
    @Mock
    private ProjectComponentRepository projectComponentRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private ProjectConfigRepository projectConfigRepository;
    @Mock
    private FindingFingerprintService fingerprintService;
    @Mock
    private IncrementalSastFilter incrementalSastFilter;
    @Mock
    private IncrementalScanRuntimeMetrics runtimeMetrics;
    @Mock
    private IncrementalResultBatchWriter batchWriter;
    @Mock
    private ScanOptionsCodec scanOptionsCodec;

    private IncrementalScanResultMerger merger;

    @BeforeEach
    void setUp() {
        merger = new IncrementalScanResultMerger(
                vulnerabilityRepository,
                componentVulnerabilityRepository,
                projectComponentRepository,
                auditTaskRepository,
                projectConfigRepository,
                fingerprintService,
                incrementalSastFilter,
                runtimeMetrics,
                batchWriter,
                scanOptionsCodec);
    }

    @Test
    void identicalReplayLoadsTargetOnceAndCopiesCompleteRowsThroughBatchWriter() {
        AuditTask target = new AuditTask();
        target.setId(20L);
        Vulnerability sast = new Vulnerability();
        sast.setMethodName("query");
        sast.setColumnNumber(9);
        sast.setAiAuditModelAudit("audit-model");
        sast.setAiAuditModelRagProvider("rag-provider");
        ProjectComponent vulnerableComponent = component(30L, "org.demo:vulnerable", "1.0.0");
        ProjectComponent cleanComponent = component(31L, "org.demo:clean", "2.0.0");
        ComponentVulnerability sca = new ComponentVulnerability();
        sca.setComponent(vulnerableComponent);
        sca.setVulnerabilityId(88L);
        sca.setAiAuditResult("confirmed");
        sca.setAiAuditConclusion("fixed");
        ProjectConfig config = new ProjectConfig();
        config.setScanComponentVulnerabilities(true);

        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L))
                .thenReturn(Collections.singletonList(sast));
        when(componentVulnerabilityRepository.findByAuditTaskId(10L))
                .thenReturn(Collections.singletonList(sca));
        when(projectComponentRepository.findByAuditTaskId(10L))
                .thenReturn(Arrays.asList(vulnerableComponent, cleanComponent));
        ProjectComponent targetVulnerableComponent = component(40L, "org.demo:vulnerable", "1.0.0");
        ProjectComponent targetCleanComponent = component(41L, "org.demo:clean", "2.0.0");
        when(projectComponentRepository.saveAll(any()))
                .thenReturn(Arrays.asList(targetVulnerableComponent, targetCleanComponent));
        when(projectConfigRepository.findByProjectId(7L)).thenReturn(config);
        when(batchWriter.insertSast(any())).thenReturn(1);
        when(batchWriter.insertSca(any())).thenReturn(1);

        int copied = merger.mergeBaselineResults(
                7L,
                20L,
                IncrementalScanPlan.builder()
                        .mode(IncrementalScanMode.IDENTICAL)
                        .baselineTaskId(10L)
                        .build());

        assertEquals(4, copied);
        verify(auditTaskRepository, times(1)).findById(20L);
        verify(vulnerabilityRepository, never()).save(any(Vulnerability.class));
        verify(componentVulnerabilityRepository, never()).save(any(ComponentVulnerability.class));

        ArgumentCaptor<List<Vulnerability>> sastCaptor = listCaptor();
        verify(batchWriter).insertSast(sastCaptor.capture());
        Vulnerability copiedSast = sastCaptor.getValue().get(0);
        assertEquals(target, copiedSast.getAuditTask());
        assertEquals("query", copiedSast.getMethodName());
        assertEquals(9, copiedSast.getColumnNumber());
        assertEquals("audit-model", copiedSast.getAiAuditModelAudit());
        assertEquals("rag-provider", copiedSast.getAiAuditModelRagProvider());

        ArgumentCaptor<List<ProjectComponent>> componentCaptor = componentListCaptor();
        verify(projectComponentRepository).saveAll(componentCaptor.capture());
        assertEquals(2, componentCaptor.getValue().size());
        assertEquals(target, componentCaptor.getValue().get(0).getAuditTask());
        assertEquals("org.demo:vulnerable", componentCaptor.getValue().get(0).getPackageName());
        assertEquals("org.demo:clean", componentCaptor.getValue().get(1).getPackageName());

        ArgumentCaptor<List<ComponentVulnerability>> scaCaptor = scaListCaptor();
        verify(batchWriter).insertSca(scaCaptor.capture());
        ComponentVulnerability copiedSca = scaCaptor.getValue().get(0);
        assertEquals(target, copiedSca.getAuditTask());
        assertEquals(targetVulnerableComponent, copiedSca.getComponent());
        assertEquals(null, copiedSca.getVulnerabilityId());
        assertEquals("confirmed", copiedSca.getAiAuditResult());
        assertEquals("fixed", copiedSca.getAiAuditConclusion());
    }

    @Test
    void identicalReplayDoesNotCopyComponentBaselineWhenTargetTaskDisablesComponentScan() {
        AuditTask target = new AuditTask();
        target.setId(20L);
        target.setScanOptionsJson("{\"scanComponentVulnerabilities\":false}");
        ProjectConfig config = new ProjectConfig();
        config.setScanComponentVulnerabilities(true);
        ScanOptions scanOptions = new ScanOptions();
        scanOptions.setScanComponentVulnerabilities(false);

        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(10L))
                .thenReturn(Collections.<Vulnerability>emptyList());
        when(scanOptionsCodec.decode(target.getScanOptionsJson())).thenReturn(scanOptions);
        when(batchWriter.insertSast(any())).thenReturn(0);

        int copied = merger.mergeBaselineResults(
                7L,
                20L,
                IncrementalScanPlan.builder()
                        .mode(IncrementalScanMode.IDENTICAL)
                        .baselineTaskId(10L)
                        .build());

        assertEquals(0, copied);
        verify(projectConfigRepository, never()).findByProjectId(7L);
        verify(projectComponentRepository, never()).findByAuditTaskId(10L);
        verify(componentVulnerabilityRepository, never()).findByAuditTaskId(10L);
        verify(projectComponentRepository).deleteByAuditTaskId(20L);
        verify(componentVulnerabilityRepository).deleteByAuditTaskId(20L);
    }

    @Test
    void incrementalMergeDoesNotCopyDeletedFileVulnerabilities() {
        AuditTask target = new AuditTask();
        target.setId(20L);
        Vulnerability deleted = new Vulnerability();
        deleted.setFile("src/main/java/com/foo/Deleted.java");
        Vulnerability kept = new Vulnerability();
        kept.setFile("src/main/java/com/foo/Keep.java");
        IncrementalScanPlan plan = IncrementalScanPlan.builder()
                .mode(IncrementalScanMode.INCREMENTAL)
                .baselineTaskId(10L)
                .changedFiles(Collections.<String>emptyList())
                .deletedFiles(Collections.singletonList("src/main/java/com/foo/Deleted.java"))
                .build();

        when(auditTaskRepository.findById(20L)).thenReturn(Optional.of(target));
        when(vulnerabilityRepository.findByAuditTaskId(20L))
                .thenReturn(Collections.<Vulnerability>emptyList());
        when(vulnerabilityRepository.findByAuditTaskId(10L))
                .thenReturn(Arrays.asList(deleted, kept));
        when(incrementalSastFilter.vulnerabilityInImpactZone(deleted.getFile(), plan))
                .thenReturn(true);
        when(incrementalSastFilter.vulnerabilityInImpactZone(kept.getFile(), plan))
                .thenReturn(false);
        when(fingerprintService.sastFingerprintV3(7L, kept)).thenReturn("keep");
        when(batchWriter.insertSast(any())).thenReturn(1);

        IncrementalScanResultMerger.MergeStats stats = merger.mergeBaselineResultsDetailed(7L, 20L, plan);

        assertEquals(1, stats.copied);
        assertEquals(1, stats.removedCount);
        ArgumentCaptor<List<Vulnerability>> sastCaptor = listCaptor();
        verify(batchWriter).insertSast(sastCaptor.capture());
        assertEquals(1, sastCaptor.getValue().size());
        assertEquals("src/main/java/com/foo/Keep.java", sastCaptor.getValue().get(0).getFile());
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private ArgumentCaptor<List<Vulnerability>> listCaptor() {
        return (ArgumentCaptor) ArgumentCaptor.forClass(List.class);
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private ArgumentCaptor<List<ComponentVulnerability>> scaListCaptor() {
        return (ArgumentCaptor) ArgumentCaptor.forClass(List.class);
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private ArgumentCaptor<List<ProjectComponent>> componentListCaptor() {
        return (ArgumentCaptor) ArgumentCaptor.forClass(List.class);
    }

    private ProjectComponent component(Long id, String packageName, String version) {
        Project project = new Project();
        project.setId(7L);
        ProjectComponent component = new ProjectComponent();
        component.setId(id);
        component.setProject(project);
        component.setAuditTask(new AuditTask());
        component.setEcosystem("maven");
        component.setPackageName(packageName);
        component.setVersion(version);
        component.setScope("compile");
        component.setDirect(Boolean.TRUE);
        component.setVersionResolved(Boolean.TRUE);
        component.setResolutionConfidence("high");
        component.setResolutionSource("lockfile");
        return component;
    }
}
