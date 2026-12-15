package com.codeaudit.code_audit_backend.audit.knowledge;

import com.codeaudit.code_audit_backend.audit.ScanTaskSucceededEvent;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogRecord;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ProjectKnowledge;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import com.codeaudit.code_audit_backend.repository.ProjectKnowledgeRepository;
import com.codeaudit.code_audit_backend.service.AiAuditLogService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Optional;

import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.entries;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.put;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.sha256Prefix;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.utf8;
import static com.codeaudit.code_audit_backend.audit.knowledge.KnowledgeTestArchives.writeArchive;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * 指纹失效（方案 §4.4）：制品 SHA-256 快速通道、变化后逐行重定位、DETERMINISTIC 行随制品变化置 STALE。
 */
class ProjectKnowledgeStaleListenerTest {

    static final String FILE_UUID = "artifact-uuid";
    static final String A_JAVA = "src/a.java";

    @TempDir
    Path dir;

    ProjectKnowledgeRepository repository;
    ProjectKnowledgeService knowledgeService;
    AuditTaskRepository taskRepository;
    AiAuditLogService logService;
    ProjectKnowledgeStaleListener listener;

    @BeforeEach
    void setUp() {
        repository = mock(ProjectKnowledgeRepository.class);
        knowledgeService = mock(ProjectKnowledgeService.class);
        taskRepository = mock(AuditTaskRepository.class);
        logService = mock(AiAuditLogService.class);
        listener = new ProjectKnowledgeStaleListener(knowledgeService, repository, taskRepository, logService);
        ReflectionTestUtils.setField(listener, "uploadFilePath", dir.toString());
        when(taskRepository.findById(2L)).thenReturn(Optional.of(task(2L, "sha-new", FILE_UUID)));
        when(taskRepository.findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                eq(1L), eq(AuditTask.TaskStatus.success), eq(2L)))
                .thenReturn(Optional.of(task(1L, "sha-old", FILE_UUID)));
    }

    @AfterEach
    void tearDown() {
        listener.shutdown();
    }

    @Test
    void sameArtifactShaTakesTheFastPath() {
        when(taskRepository.findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                eq(1L), eq(AuditTask.TaskStatus.success), eq(2L)))
                .thenReturn(Optional.of(task(1L, "sha-new", FILE_UUID)));
        listener.checkStale(1L, 2L);
        // AI 审计发起前的前置扫描也会发这个事件：快速通道保证它不产生实际开销
        verifyNoInteractions(knowledgeService, logService);
        verify(repository, never()).countByProjectIdAndStatus(anyLong(), any());
    }

    @Test
    void firstScanHasNothingToCompare() {
        when(taskRepository.findTopByProjectIdAndStatusAndIdLessThanOrderByIdDesc(
                eq(1L), eq(AuditTask.TaskStatus.success), eq(2L))).thenReturn(Optional.<AuditTask>empty());
        listener.checkStale(1L, 2L);
        verifyNoInteractions(knowledgeService, logService);
    }

    @Test
    void changedArtifactReResolvesEvidenceAndRecordsEvent() throws IOException {
        writeArchive(dir, FILE_UUID, archive("v1", "v0"));
        when(repository.countByProjectIdAndStatus(1L, ProjectKnowledge.Status.ACTIVE)).thenReturn(3L);
        when(knowledgeService.markStaleByEvidence(eq(1L), any(), any(int[].class))).thenAnswer(invocation -> {
            int[] checked = invocation.getArgument(2);
            checked[0] = 3;
            checked[1] = 1;
            return 2;
        });
        listener.checkStale(1L, 2L);
        verify(knowledgeService).markStaleByEvidence(eq(1L), any(), any(int[].class));
        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(logService).record(captor.capture());
        AiAuditLogRecord event = captor.getValue();
        assertEquals(AiAuditLogEventType.KNOWLEDGE_STALE_MARKED, event.getEventType());
        assertEquals(Long.valueOf(1L), event.getProjectId());
        assertEquals(ProjectKnowledgeStaleListener.SCENE_KNOWLEDGE_STALE, event.getScene());
        assertEquals("ARTIFACT_CHANGED", event.getDetails().get("trigger"));
        assertEquals(2L, event.getDetails().get("taskId"));
        assertEquals(1L, event.getDetails().get("previousTaskId"));
        assertEquals(3, event.getDetails().get("checked"));
        assertEquals(2, event.getDetails().get("staleCount"));
    }

    @Test
    void changedArtifactWithoutActiveKnowledgeSkipsResolution() {
        when(repository.countByProjectIdAndStatus(1L, ProjectKnowledge.Status.ACTIVE)).thenReturn(0L);
        listener.checkStale(1L, 2L);
        verify(knowledgeService, never()).markStaleByEvidence(anyLong(), any(), any());
        verifyNoInteractions(logService);
    }

    @Test
    void unopenableArtifactKeepsRowsUntouched() {
        when(taskRepository.findById(2L)).thenReturn(Optional.of(task(2L, "sha-new", "missing-artifact")));
        when(repository.countByProjectIdAndStatus(1L, ProjectKnowledge.Status.ACTIVE)).thenReturn(3L);
        listener.checkStale(1L, 2L);
        // 制品打不开时无法核对：不整批失效，也不调模型
        verify(knowledgeService, never()).markStaleByEvidence(anyLong(), any(), any());
        verifyNoInteractions(logService);
    }

    @Test
    void changedArtifactMarksRowsThroughTheRealResolver() throws IOException {
        // 旧制品里的 a.java 内容是 v1、b.java 内容是 v0
        writeArchive(dir, FILE_UUID, archive("v1", "v0"));
        String hashA_v1 = sha256Prefix(utf8("v1"));
        ProjectKnowledge unchanged = distill(11L, A_JAVA, A_JAVA, hashA_v1);
        ProjectKnowledge changed = distill(12L, "src/b.java", "src/b.java", sha256Prefix(utf8("v0")));
        ProjectKnowledge legacy = distill(13L, "src/b.java", "src/b.java", null);
        ProjectKnowledge deterministic = new ProjectKnowledge();
        deterministic.setId(14L);
        deterministic.setProjectId(1L);
        deterministic.setKind(ProjectKnowledge.Kind.AUTHZ_CONTROL);
        deterministic.setTitle("鉴权控制注册汇总");
        deterministic.setContent("制品内提取到鉴权控制注册 1 条");
        deterministic.setOrigin(ProjectKnowledge.Origin.DETERMINISTIC);
        when(repository.countByProjectIdAndStatus(1L, ProjectKnowledge.Status.ACTIVE)).thenReturn(4L);
        when(repository.findByProjectIdAndStatusOrderByUpdatedAtDesc(1L, ProjectKnowledge.Status.ACTIVE))
                .thenReturn(Arrays.asList(unchanged, changed, legacy, deterministic));
        when(repository.save(any(ProjectKnowledge.class))).thenAnswer(invocation -> invocation.getArgument(0));
        listener = new ProjectKnowledgeStaleListener(
                new ProjectKnowledgeService(repository), repository, taskRepository, logService);
        ReflectionTestUtils.setField(listener, "uploadFilePath", dir.toString());

        // 新制品：b.java 改了（v0 → v2），a.java 没动
        writeArchive(dir, FILE_UUID, archive("v1", "v2"));
        listener.checkStale(1L, 2L);

        assertEquals(ProjectKnowledge.Status.ACTIVE, unchanged.getStatus());
        assertEquals(ProjectKnowledge.Status.STALE, changed.getStatus());
        // 旧行没有指纹锚：证据在当前制品里仍可定位 → 补上锚点，保持 ACTIVE
        assertEquals(ProjectKnowledge.Status.ACTIVE, legacy.getStatus());
        assertEquals(sha256Prefix(utf8("v2")), legacy.getFileHash());
        // DETERMINISTIC 汇总是项目级结论：随制品变化置 STALE
        assertEquals(ProjectKnowledge.Status.STALE, deterministic.getStatus());
        ArgumentCaptor<AiAuditLogRecord> captor = ArgumentCaptor.forClass(AiAuditLogRecord.class);
        verify(logService).record(captor.capture());
        assertEquals(2, captor.getValue().getDetails().get("staleCount"));
        assertEquals(4, captor.getValue().getDetails().get("checked"));
    }

    @Test
    void listenerIgnoresIncompleteEvents() {
        listener.onScanTaskSucceeded(null);
        listener.onScanTaskSucceeded(new ScanTaskSucceededEvent(this, 2L, null));
        new ProjectKnowledgeStaleListener(null, null, null, null)
                .onScanTaskSucceeded(new ScanTaskSucceededEvent(this, 2L, 1L));
        verifyNoInteractions(taskRepository);
    }

    private static java.util.Map<String, byte[]> archive(String aContent, String bContent) {
        java.util.Map<String, byte[]> archive = entries();
        put(archive, A_JAVA, aContent);
        put(archive, "src/b.java", bContent);
        return archive;
    }

    private static AuditTask task(Long id, String sha, String fileUuid) {
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setArtifactSha256(sha);
        task.setFileUuid(fileUuid);
        return task;
    }

    private static ProjectKnowledge distill(Long id, String evidenceFile, String sourceFile, String fileHash) {
        ProjectKnowledge knowledge = new ProjectKnowledge();
        knowledge.setId(id);
        knowledge.setProjectId(1L);
        knowledge.setKind(ProjectKnowledge.Kind.ARCH_FACT);
        knowledge.setTitle("t" + id);
        knowledge.setContent("内容");
        knowledge.setOrigin(ProjectKnowledge.Origin.AGENT_DISTILL);
        knowledge.setEvidenceRefs("[{\"file\":\"" + evidenceFile + "\",\"line\":3}]");
        knowledge.setSourceFile(sourceFile);
        knowledge.setFileHash(fileHash);
        knowledge.setStatus(ProjectKnowledge.Status.ACTIVE);
        return knowledge;
    }
}
