package com.codeaudit.code_audit_backend.finding;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.ProjectFinding;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.FindingTaskPresenceRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.scan.CallGraphParseService;
import com.codeaudit.code_audit_backend.scan.incremental.ArtifactManifestCacheService;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 修复证据分级（TODO-235）：缺席只是线索，两版之间落点文件/依赖包有没有变化才决定证据强弱。
 * 取不到证据一律按未知处理，只进人工复核。
 */
@ExtendWith(MockitoExtension.class)
class FindingAbsenceEvidenceServiceTest {

    @Mock
    private ArtifactManifestCacheService manifestCacheService;
    @Mock
    private CallGraphParseService callGraphParseService;
    @Mock
    private ProjectComponentRepository projectComponentRepository;
    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private CallGraphRuntimeConfig callGraphRuntimeConfig;
    @Mock
    private FindingTaskPresenceRepository presenceRepository;

    private FindingAbsenceEvidenceService service;
    private AuditTask currentTask;
    private AuditTask referenceTask;

    @BeforeEach
    void setUp() {
        ObjectMapper objectMapper = new ObjectMapper();
        service = new FindingAbsenceEvidenceService(
                manifestCacheService,
                callGraphParseService,
                projectComponentRepository,
                new ScanOptionsCodec(objectMapper),
                new FindingTaskPresenceService(presenceRepository, objectMapper),
                auditTaskRepository,
                callGraphRuntimeConfig);
        currentTask = task(300L, "uuid-current");
        referenceTask = task(200L, "uuid-reference");
    }

    // ───────────────────────── SAST：落点文件 ─────────────────────────

    @Test
    void fileUnchangedIsWeakEvidence() {
        current("src/A.java", "h1");
        reference("src/A.java", "h1");

        assertEquals(FindingAbsenceEvidenceService.Evidence.FILE_UNCHANGED,
                service.grade(sastFinding("src/A.java"), service.open(currentTask)));
    }

    @Test
    void fileModifiedIsMediumEvidence() {
        current("src/A.java", "h2");
        reference("src/A.java", "h1");

        assertEquals(FindingAbsenceEvidenceService.Evidence.FILE_MODIFIED,
                service.grade(sastFinding("src/A.java"), service.open(currentTask)));
    }

    @Test
    void fileDeletedIsStrongEvidence() {
        current("src/Other.java", "h9");
        reference("src/A.java", "h1");

        assertEquals(FindingAbsenceEvidenceService.Evidence.FILE_DELETED,
                service.grade(sastFinding("src/A.java"), service.open(currentTask)));
    }

    @Test
    void classNameLocationsResolveThroughSuffixMatch() {
        // CPG 组 file=类名、行级组 file=路径：台账上可能只有类名
        Map<String, String> currentManifest = new LinkedHashMap<String, String>();
        currentManifest.put("src/main/java/com/x/Foo.java", "h2");
        currentManifest.put("src/main/java/com/x/Bar.java", "h1");
        when(manifestCacheService.loadCached(eq(currentTask), anyList()))
                .thenReturn(Optional.of(currentManifest));
        Map<String, String> referenceManifest = new LinkedHashMap<String, String>();
        referenceManifest.put("src/main/java/com/x/Foo.java", "h1");
        referenceManifest.put("src/main/java/com/x/Bar.java", "h1");
        when(manifestCacheService.loadCached(eq(referenceTask), anyList()))
                .thenReturn(Optional.of(referenceManifest));
        when(auditTaskRepository.findById(200L)).thenReturn(Optional.of(referenceTask));
        FindingTaskPresenceService json = new FindingTaskPresenceService(presenceRepository, new ObjectMapper());
        ProjectFinding modified = sastFinding("com.x.Foo");
        modified.setLastSeenLocation(json.toJson(location("sast", "file", "com.x.Foo")));
        ProjectFinding unchanged = sastFinding("com.x.Bar");
        unchanged.setLastSeenLocation(json.toJson(location("sast", "file", "com.x.Bar")));
        FindingAbsenceEvidenceService.Context context = service.open(currentTask);

        assertEquals(FindingAbsenceEvidenceService.Evidence.FILE_MODIFIED, service.grade(modified, context));
        assertEquals(FindingAbsenceEvidenceService.Evidence.FILE_UNCHANGED, service.grade(unchanged, context));
    }

    @Test
    void missingManifestLocationOrCoverageIsUnknown() {
        // 位置快照为空（存量台账）
        assertEquals(FindingAbsenceEvidenceService.Evidence.UNKNOWN,
                service.grade(new ProjectFinding(), service.open(currentTask)));

        // 本次任务取不到清单（制品已清理、无合法哈希）
        ProjectFinding python = sastFinding("app/x.py");
        when(callGraphParseService.resolveUploadedArtifactPath("uuid-current")).thenReturn(null);
        assertEquals(FindingAbsenceEvidenceService.Evidence.UNKNOWN,
                service.grade(python, service.open(currentTask)));

        // 文件不在清单覆盖范围（Python 不在制品清单扩展名白名单里）
        current("app/other.go", "h1");
        reference("app/other.go", "h1");
        assertEquals(FindingAbsenceEvidenceService.Evidence.UNKNOWN,
                service.grade(python, service.open(currentTask)));
    }

    @Test
    void currentManifestIsLoadedOncePerMerge() {
        Map<String, String> currentManifest = new LinkedHashMap<String, String>();
        currentManifest.put("src/A.java", "h2");
        currentManifest.put("src/B.java", "h2");
        when(manifestCacheService.loadCached(eq(currentTask), anyList()))
                .thenReturn(Optional.of(currentManifest));
        Map<String, String> referenceManifest = new LinkedHashMap<String, String>();
        referenceManifest.put("src/A.java", "h1");
        referenceManifest.put("src/B.java", "h1");
        when(manifestCacheService.loadCached(eq(referenceTask), anyList()))
                .thenReturn(Optional.of(referenceManifest));
        when(auditTaskRepository.findById(200L)).thenReturn(Optional.of(referenceTask));
        FindingAbsenceEvidenceService.Context context = service.open(currentTask);

        assertEquals(FindingAbsenceEvidenceService.Evidence.FILE_MODIFIED, service.grade(sastFinding("src/A.java"), context));
        assertEquals(FindingAbsenceEvidenceService.Evidence.FILE_MODIFIED, service.grade(sastFinding("src/B.java"), context));

        verify(manifestCacheService, times(1)).loadCached(eq(currentTask), anyList());
        verify(manifestCacheService, times(1)).loadCached(eq(referenceTask), anyList());
        verify(auditTaskRepository, times(1)).findById(200L);
    }

    @Test
    void referenceManifestIsBuiltFromArtifactWhenNotCached() throws Exception {
        when(manifestCacheService.loadCached(eq(currentTask), anyList()))
                .thenReturn(Optional.of(Collections.singletonMap("src/A.java", "h2")));
        when(manifestCacheService.loadCached(eq(referenceTask), anyList())).thenReturn(Optional.empty());
        when(auditTaskRepository.findById(200L)).thenReturn(Optional.of(referenceTask));
        when(callGraphParseService.resolveUploadedArtifactPath("uuid-reference")).thenReturn(Paths.get("/tmp/ref"));
        when(manifestCacheService.getOrBuild(eq(referenceTask), any(), anyList()))
                .thenReturn(Collections.singletonMap("src/A.java", "h1"));

        assertEquals(FindingAbsenceEvidenceService.Evidence.FILE_MODIFIED,
                service.grade(sastFinding("src/A.java"), service.open(currentTask)));
    }

    // ───────────────────────── SCA：依赖包 ─────────────────────────

    @Test
    void packageRemovedIsStrongEvidence() {
        components(component("maven", "commons-io", "2.11"));

        assertEquals(FindingAbsenceEvidenceService.Evidence.PACKAGE_REMOVED,
                service.grade(scaFinding("maven", "log4j-core", "2.14.1"), service.open(currentTask)));
    }

    @Test
    void packageVersionChangedOrUnchangedIsMediumOrWeakEvidence() {
        components(component("maven", "log4j-core", "2.17.1"));
        FindingAbsenceEvidenceService.Context context = service.open(currentTask);

        assertEquals(FindingAbsenceEvidenceService.Evidence.PACKAGE_CHANGED,
                service.grade(scaFinding("maven", "log4j-core", "2.14.1"), context));

        components(component("maven", "log4j-core", "2.14.1"));
        FindingAbsenceEvidenceService.Context sameVersion = service.open(currentTask);
        assertEquals(FindingAbsenceEvidenceService.Evidence.PACKAGE_UNCHANGED,
                service.grade(scaFinding("maven", "log4j-core", "2.14.1"), sameVersion));
    }

    @Test
    void componentListUnavailableOrEmptyIsNeverStrongEvidence() {
        // 组件扫描没跑或查询失败：不能把「包不在」当成依赖已移除
        when(projectComponentRepository.findByAuditTaskId(300L)).thenThrow(new RuntimeException("down"));
        assertEquals(FindingAbsenceEvidenceService.Evidence.UNKNOWN,
                service.grade(scaFinding("maven", "log4j-core", "2.14.1"), service.open(currentTask)));

        // 覆盖一个「抛异常」的桩必须用 doReturn：when(mock.call()) 会先触发上一次的桩
        doReturn(Collections.<ProjectComponent>emptyList())
                .when(projectComponentRepository).findByAuditTaskId(300L);
        assertEquals(FindingAbsenceEvidenceService.Evidence.UNKNOWN,
                service.grade(scaFinding("maven", "log4j-core", "2.14.1"), service.open(currentTask)));
    }

    @Test
    void evidenceStrengthOrdering() {
        FindingAbsenceEvidenceService.Evidence unknown = FindingAbsenceEvidenceService.Evidence.UNKNOWN;
        FindingAbsenceEvidenceService.Evidence modified = FindingAbsenceEvidenceService.Evidence.FILE_MODIFIED;
        FindingAbsenceEvidenceService.Evidence deleted = FindingAbsenceEvidenceService.Evidence.FILE_DELETED;

        assertEquals(false, modified.isStrong());
        assertEquals(true, deleted.isStrong());
        assertEquals(false, modified.isStrongerThan(modified), "同级不算升级");
        assertEquals(true, deleted.isStrongerThan(modified));
        assertEquals(false, unknown.isStrongerThan(unknown));
        assertEquals(unknown, FindingAbsenceEvidenceService.Evidence.fromCode(null));
        assertEquals(unknown, FindingAbsenceEvidenceService.Evidence.fromCode("no-such-code"));
        verify(presenceRepository, never()).findByTaskId(any());
    }

    // ───────────────────────── helpers ─────────────────────────

    private void current(String path, String sha) {
        when(manifestCacheService.loadCached(eq(currentTask), anyList()))
                .thenReturn(Optional.of(Collections.singletonMap(path, sha)));
    }

    private void reference(String path, String sha) {
        when(manifestCacheService.loadCached(eq(referenceTask), anyList()))
                .thenReturn(Optional.of(Collections.singletonMap(path, sha)));
        when(auditTaskRepository.findById(200L)).thenReturn(Optional.of(referenceTask));
    }

    private void components(ProjectComponent... items) {
        when(projectComponentRepository.findByAuditTaskId(300L)).thenReturn(Arrays.asList(items));
    }

    private ProjectComponent component(String ecosystem, String packageName, String version) {
        ProjectComponent component = new ProjectComponent();
        component.setEcosystem(ecosystem);
        component.setPackageName(packageName);
        component.setVersion(version);
        return component;
    }

    private FindingTaskPresenceService json() {
        return new FindingTaskPresenceService(presenceRepository, new ObjectMapper());
    }

    private Map<String, Object> location(String kind, String key, String value) {
        Map<String, Object> location = new HashMap<String, Object>();
        location.put("kind", kind);
        location.put(key, value);
        return location;
    }

    private ProjectFinding sastFinding(String file) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(501L);
        finding.setKind("sast");
        finding.setLastSeenTaskId(200L);
        Map<String, Object> location = location("sast", "file", file);
        finding.setLastSeenLocation(json().toJson(location));
        return finding;
    }

    private ProjectFinding scaFinding(String ecosystem, String packageName, String version) {
        ProjectFinding finding = new ProjectFinding();
        finding.setId(601L);
        finding.setKind("sca");
        Map<String, Object> location = location("sca", "vulnId", "CVE-X");
        location.put("ecosystem", ecosystem);
        location.put("packageName", packageName);
        location.put("version", version);
        finding.setLastSeenLocation(json().toJson(location));
        return finding;
    }

    private AuditTask task(Long id, String fileUuid) {
        Project project = new Project();
        project.setId(7L);
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setProject(project);
        task.setEngine("INTERNAL");
        task.setFileUuid(fileUuid);
        return task;
    }
}
