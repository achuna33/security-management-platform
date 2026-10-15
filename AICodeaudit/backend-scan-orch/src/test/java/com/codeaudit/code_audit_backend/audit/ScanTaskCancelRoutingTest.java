package com.codeaudit.code_audit_backend.audit;

import com.codeaudit.code_audit_backend.config.CallGraphRuntimeConfig;
import com.codeaudit.code_audit_backend.model.AuditTask;
import com.codeaudit.code_audit_backend.model.Project;
import com.codeaudit.code_audit_backend.scan.ScanCancelledException;
import com.codeaudit.code_audit_backend.scan.ScanExecutionContext;
import com.codeaudit.code_audit_backend.scan.ScanPipelineWorker;
import com.codeaudit.code_audit_backend.scan.incremental.ScanOptionsCodec;
import com.codeaudit.code_audit_backend.service.AuditTaskService;
import com.codeaudit.code_audit_backend.service.impl.AuditTaskServiceImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * 终止扫描中任务——取消路由与中断注册表：
 * 1) requestInterrupt 命中注册表中的 Future 并 interrupt；
 * 2) future 被 cancel 后驱动线程收到的 CancellationException 路由到 cancelled（不重试/不 failed）；
 * 3) 流水线经 ExecutionException 包装抛出的 ScanCancelledException 不再烧一次重试。
 */
class ScanTaskCancelRoutingTest {

    private static final Long TASK_ID = 88L;

    private AuditTaskProcessor processor;
    private AuditTaskService auditTaskService;
    private AuditTaskServiceImpl auditTaskServiceImpl;
    private ScanPipelineWorker scanPipelineWorker;
    private AuditTask task;

    @BeforeEach
    void setUp() {
        processor = new AuditTaskProcessor();
        auditTaskService = mock(AuditTaskService.class);
        auditTaskServiceImpl = mock(AuditTaskServiceImpl.class);
        scanPipelineWorker = mock(ScanPipelineWorker.class);
        ScanOptionsCodec scanOptionsCodec = mock(ScanOptionsCodec.class);

        ReflectionTestUtils.setField(processor, "auditTaskService", auditTaskService);
        ReflectionTestUtils.setField(processor, "auditTaskServiceImpl", auditTaskServiceImpl);
        ReflectionTestUtils.setField(processor, "scanPipelineWorker", scanPipelineWorker);
        ReflectionTestUtils.setField(processor, "scanOptionsCodec", scanOptionsCodec);
        ReflectionTestUtils.setField(processor, "callGraphRuntimeConfig",
                new CallGraphRuntimeConfig(2, "full"));

        Project project = mock(Project.class);
        when(project.getId()).thenReturn(7L);
        when(project.getName()).thenReturn("proj-7");
        when(project.getLanguage()).thenReturn("java");

        task = new AuditTask();
        task.setId(TASK_ID);
        task.setProject(project);
        task.setScanType(AuditTask.ScanType.STATIC);
        task.setMaxRetries(0);
        task.setTimeoutSeconds(30);
        task.setName("t-88");

        when(auditTaskService.getAuditTaskEntityById(TASK_ID)).thenReturn(task);
        when(scanOptionsCodec.decode(any())).thenReturn(null);
    }

    @Test
    void requestInterruptReturnsFalseWhenTaskNotRunning() {
        assertFalse(processor.requestInterrupt(TASK_ID));
        assertFalse(processor.requestInterrupt(null));

        // 已完成的 Future 仍在注册表：interrupt 返回 true（幂等，无副作用）
        FutureTask<String> completed = new FutureTask<String>(new Callable<String>() {
            @Override
            public String call() {
                return "done";
            }
        });
        completed.run();
        @SuppressWarnings("unchecked")
        java.util.concurrent.ConcurrentHashMap<Long, Future<?>> registry =
                (java.util.concurrent.ConcurrentHashMap<Long, Future<?>>)
                        ReflectionTestUtils.getField(processor, "pipelineFutures");
        registry.put(TASK_ID, completed);
        assertTrue(processor.requestInterrupt(TASK_ID));
    }

    @Test
    void interruptWhileRunningRoutesToCancelledNotFailed() throws Exception {
        final CountDownLatch workerStarted = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        when(scanPipelineWorker.run(any(ScanExecutionContext.class))).thenAnswer(invocation -> {
            workerStarted.countDown();
            try {
                release.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
            return null;
        });

        ExecutorService driver = Executors.newSingleThreadExecutor();
        try {
            Future<?> driverDone = driver.submit(() ->
                    ReflectionTestUtils.invokeMethod(processor, "runTaskWithRetry", TASK_ID));
            assertTrue(workerStarted.await(10, TimeUnit.SECONDS), "流水线应已启动");
            // submit 后注册是驱动线程的下一条语句，短暂等待保证 Future 已入表
            Thread.sleep(300);
            assertTrue(processor.requestInterrupt(TASK_ID), "运行中任务应可中断");

            driverDone.get(15, TimeUnit.SECONDS);
            verify(auditTaskService, timeout(2000)).cancelAuditTask(TASK_ID);
            verify(auditTaskService, never()).failAuditTask(anyLong(), anyString());
            verify(auditTaskService, never()).completeAuditTask(anyLong(), any());
        } finally {
            release.countDown();
            driver.shutdownNow();
        }
    }

    @Test
    void wrappedScanCancelledExceptionSkipsRetryAndFailsAsCancelled() throws Exception {
        task.setMaxRetries(2);
        when(scanPipelineWorker.run(any(ScanExecutionContext.class)))
                .thenThrow(new ScanCancelledException("任务已请求取消"));

        ReflectionTestUtils.invokeMethod(processor, "runTaskWithRetry", TASK_ID);

        ArgumentCaptor<Long> cancelIds = ArgumentCaptor.forClass(Long.class);
        verify(auditTaskService, times(1)).cancelAuditTask(cancelIds.capture());
        assertEquals(TASK_ID, cancelIds.getValue());
        // 不重试：startAuditTask 只在第 1 次尝试调用
        verify(auditTaskService, times(1)).startAuditTask(eq(TASK_ID));
        verify(auditTaskService, never()).failAuditTask(anyLong(), anyString());
    }
}
