package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.ComponentVulnerability;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.model.ProjectComponent;
import com.codeaudit.code_audit_backend.model.Vulnerability;
import com.codeaudit.code_audit_backend.repository.ComponentVulnerabilityRepository;
import com.codeaudit.code_audit_backend.repository.ProjectComponentRepository;
import com.codeaudit.code_audit_backend.repository.VulnerabilityRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import javax.persistence.EntityManager;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 重扫结果快照回归（2026-10 整改）：全量/覆盖重扫在分析前删除项目结果行，
 * 分析中途失败必须能恢复历史——备份落盘、恢复先清后插、快照未消费前备份幂等。
 */
class ScanResultSnapshotServiceTest {

    @TempDir
    Path tempDir;

    private final VulnerabilityRepository vulnerabilityRepository = mock(VulnerabilityRepository.class);
    private final ProjectComponentRepository projectComponentRepository = mock(ProjectComponentRepository.class);
    private final ComponentVulnerabilityRepository componentVulnerabilityRepository =
            mock(ComponentVulnerabilityRepository.class);
    private final EntityManager entityManager = mock(EntityManager.class);

    private ScanResultSnapshotService service;
    private Vulnerability historyVuln;
    private ProjectComponent historyComponent;
    private ComponentVulnerability historyComponentVuln;

    @BeforeEach
    void setUp() {
        service = new ScanResultSnapshotService(
                vulnerabilityRepository, projectComponentRepository,
                componentVulnerabilityRepository, entityManager);
        ReflectionTestUtils.setField(service, "uploadFilePath", tempDir.toString());
        service.initMapper();

        Project project = new Project();
        project.setId(7L);
        AuditTask task = new AuditTask();
        task.setId(3L);

        historyVuln = new Vulnerability();
        historyVuln.setId(100L);
        historyVuln.setProject(project);
        historyVuln.setAuditTask(task);
        historyVuln.setFile("src/main/java/Foo.java");
        historyVuln.setLine("42");
        historyVuln.setMethodName("query");
        historyVuln.setType("SQL_INJECTION");
        historyVuln.setSeverity("HIGH");
        historyVuln.setName("SQL 注入");
        historyVuln.setStatus("open");
        historyVuln.setDetectedTime(LocalDateTime.of(2026, 10, 1, 12, 0));
        historyVuln.setCallGraph("{\"chains\":[{\"from\":\"a\",\"to\":\"b\"}]}");
        historyVuln.setAiAuditConclusion("确认存在注入");

        historyComponent = new ProjectComponent();
        historyComponent.setId(200L);
        historyComponent.setProject(project);
        historyComponent.setAuditTask(task);
        historyComponent.setEcosystem("maven");
        historyComponent.setPackageName("com.alibaba:fastjson");
        historyComponent.setVersion("1.2.68");

        historyComponentVuln = new ComponentVulnerability();
        historyComponentVuln.setId(300L);
        historyComponentVuln.setProject(project);
        historyComponentVuln.setAuditTask(task);
        historyComponentVuln.setComponent(historyComponent);
        historyComponentVuln.setVulnId("CVE-2020-8840");
    }

    @Test
    void backupThenFailureRestoreRecoversHistory() {
        when(vulnerabilityRepository.findByProjectId(7L))
                .thenReturn(Collections.singletonList(historyVuln));
        when(projectComponentRepository.findByProject_Id(7L))
                .thenReturn(Collections.singletonList(historyComponent));
        when(componentVulnerabilityRepository.findByProject_Id(7L))
                .thenReturn(Collections.singletonList(historyComponentVuln));
        when(entityManager.getReference(eq(Project.class), anyLong())).thenReturn(mock(Project.class));
        when(entityManager.getReference(eq(AuditTask.class), anyLong())).thenReturn(mock(AuditTask.class));

        // 重扫前备份（删除前调用）
        assertEquals(3, service.backupProject(7L));
        assertTrue(service.snapshotFile(7L).toFile().exists(), "快照必须落盘（崩溃安全）");

        // 分析中途失败 → 恢复：先清本轮新行（对齐删除面），再重插历史行
        assertEquals(3, service.restoreProject(7L));

        verify(vulnerabilityRepository).deleteByProjectId(7L);
        verify(componentVulnerabilityRepository).deleteByProject_Id(7L);
        verify(projectComponentRepository).deleteByProject_Id(7L);

        ArgumentCaptor<Vulnerability> vulnCaptor = ArgumentCaptor.forClass(Vulnerability.class);
        verify(vulnerabilityRepository).save(vulnCaptor.capture());
        Vulnerability restored = vulnCaptor.getValue();
        assertEquals(Long.valueOf(100L), restored.getId());
        assertEquals("src/main/java/Foo.java", restored.getFile());
        assertEquals("SQL 注入", restored.getName());
        assertEquals("open", restored.getStatus());
        assertEquals("确认存在注入", restored.getAiAuditConclusion(), "AI 结论不丢");
        assertEquals(LocalDateTime.of(2026, 10, 1, 12, 0), restored.getDetectedTime());
        assertEquals("{\"chains\":[{\"from\":\"a\",\"to\":\"b\"}]}", restored.getCallGraph());
        verify(projectComponentRepository).save(any(ProjectComponent.class));
        verify(componentVulnerabilityRepository).save(any(ComponentVulnerability.class));
    }

    @Test
    void backupIsIdempotentWhileSnapshotUncosumed() {
        when(vulnerabilityRepository.findByProjectId(7L))
                .thenReturn(Collections.singletonList(historyVuln));
        when(projectComponentRepository.findByProject_Id(7L))
                .thenReturn(Collections.<ProjectComponent>emptyList());
        when(componentVulnerabilityRepository.findByProject_Id(7L))
                .thenReturn(Collections.<ComponentVulnerability>emptyList());

        assertEquals(1, service.backupProject(7L));
        // 第二轮重试/重扫：快照未消费（未成功），复用权威历史，不得覆盖为"空集"
        assertEquals(0, service.backupProject(7L));
        assertEquals(1, service.restoreProject(7L), "恢复的仍是第一轮备份的历史");
    }

    @Test
    void restoreWithoutSnapshotIsNoOp() {
        assertEquals(0, service.restoreProject(7L));
        verify(vulnerabilityRepository, never()).deleteByProjectId(anyLong());
        verify(vulnerabilityRepository, never()).save(any(Vulnerability.class));
    }

    @Test
    void cleanupConsumesSnapshot() {
        when(vulnerabilityRepository.findByProjectId(7L))
                .thenReturn(Collections.singletonList(historyVuln));
        when(projectComponentRepository.findByProject_Id(7L))
                .thenReturn(Collections.<ProjectComponent>emptyList());
        when(componentVulnerabilityRepository.findByProject_Id(7L))
                .thenReturn(Collections.<ComponentVulnerability>emptyList());

        service.backupProject(7L);
        service.cleanupProject(7L);
        assertFalse(service.snapshotFile(7L).toFile().exists(), "成功收尾后快照必须清理");

        // 快照已消费：下一轮重扫重新备份当前 DB 状态
        assertEquals(1, service.backupProject(7L));
    }
}
