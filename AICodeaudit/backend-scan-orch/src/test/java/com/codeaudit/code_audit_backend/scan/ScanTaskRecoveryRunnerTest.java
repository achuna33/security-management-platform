package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.repository.AuditTaskRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 多实例互杀整治回归（2026-10）：
 * 1. 恢复锁被其他实例持有 → 本实例不得 fail 任何任务（滚动发布互杀根因）；
 * 2. 持锁 + 无其他存活实例（单机）→ 全部 pending/running 判孤儿（保留单机原语义）；
 * 3. 持锁 + 其他实例存活 → 只 fail 心跳过期任务，心跳新鲜（存活实例在推进）的不杀。
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ScanTaskRecoveryRunnerTest {

    @Mock
    private AuditTaskRepository auditTaskRepository;
    @Mock
    private InstanceRegistryService instanceRegistryService;

    @InjectMocks
    private ScanTaskRecoveryRunner runner;

    @BeforeEach
    void setUp() {
        ReflectionTestUtils.setField(runner, "heartbeatGraceSeconds", 600L);
        when(instanceRegistryService.instanceId()).thenReturn("test-instance");
    }

    private static AuditTask task(long id, AuditTask.TaskStatus status, LocalDateTime heartbeat) {
        AuditTask task = new AuditTask();
        task.setId(id);
        task.setStatus(status);
        task.setLastHeartbeatAt(heartbeat);
        return task;
    }

    @Test
    void skipsRecoveryWhenRecoveryLockHeldByOtherInstance() {
        when(instanceRegistryService.tryAcquireScanRecoveryLock()).thenReturn(false);

        runner.run(null);

        verify(auditTaskRepository, never()).findByStatusIn(anyList());
        verify(auditTaskRepository, never()).saveAll(anyList());
    }

    @Test
    void singleInstanceFailsAllActiveTasksImmediately() {
        when(instanceRegistryService.tryAcquireScanRecoveryLock()).thenReturn(true);
        when(instanceRegistryService.hasAliveOthers()).thenReturn(false);
        // 单机重启：心跳可能刚停（重启耗时短）——无其他存活实例时仍须立即判孤儿
        AuditTask fresh = task(1L, AuditTask.TaskStatus.running, LocalDateTime.now().minusSeconds(30));
        AuditTask pending = task(2L, AuditTask.TaskStatus.pending, null);
        when(auditTaskRepository.findByStatusIn(anyList()))
                .thenReturn(new java.util.ArrayList<>(Arrays.asList(fresh, pending)));

        runner.run(null);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<AuditTask>> captor = ArgumentCaptor.forClass((Class) List.class);
        verify(auditTaskRepository).saveAll(captor.capture());
        assertEquals(2, captor.getValue().size(), "单机：全部 active 均为本实例孤儿");
        assertTrue(captor.getValue().stream().allMatch(t -> t.getStatus() == AuditTask.TaskStatus.failed));
    }

    @Test
    void multiInstanceSparesFreshHeartbeatAndFailsStaleOnly() {
        when(instanceRegistryService.tryAcquireScanRecoveryLock()).thenReturn(true);
        when(instanceRegistryService.hasAliveOthers()).thenReturn(true);
        // 实例 A 存活并在推进（心跳 1 分钟前）；实例 B 已死（心跳 30 分钟前）；pending 未跑
        AuditTask aliveOther = task(1L, AuditTask.TaskStatus.running, LocalDateTime.now().minusMinutes(1));
        AuditTask orphan = task(2L, AuditTask.TaskStatus.running, LocalDateTime.now().minusMinutes(30));
        AuditTask neverRan = task(3L, AuditTask.TaskStatus.pending, null);
        when(auditTaskRepository.findByStatusIn(anyList()))
                .thenReturn(new java.util.ArrayList<>(Arrays.asList(aliveOther, orphan, neverRan)));

        runner.run(null);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<AuditTask>> captor = ArgumentCaptor.forClass((Class) List.class);
        verify(auditTaskRepository).saveAll(captor.capture());
        List<AuditTask> failed = captor.getValue();
        assertEquals(2, failed.size(), "只 fail 孤儿（心跳过期/从未执行）");
        assertTrue(failed.stream().noneMatch(t -> t.getId() == 1L),
                "存活实例正在推进的任务不得被杀（多实例互杀回归点）");
        assertTrue(failed.stream().anyMatch(t -> t.getId() == 2L));
        assertTrue(failed.stream().anyMatch(t -> t.getId() == 3L));
    }

    @Test
    void multiInstanceAllFreshSparesEverything() {
        when(instanceRegistryService.tryAcquireScanRecoveryLock()).thenReturn(true);
        when(instanceRegistryService.hasAliveOthers()).thenReturn(true);
        AuditTask alive = task(1L, AuditTask.TaskStatus.running, LocalDateTime.now().minusSeconds(60));
        when(auditTaskRepository.findByStatusIn(anyList()))
                .thenReturn(new java.util.ArrayList<>(Collections.singletonList(alive)));

        runner.run(null);

        verify(auditTaskRepository, never()).saveAll(anyList());
    }
}
