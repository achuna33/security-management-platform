package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.model.AiAuditLogEntity;
import com.codeaudit.code_audit_backend.repository.AiAuditLogRepository;
import com.codeaudit.code_audit_backend.service.impl.AiAuditLogServiceImpl;
import com.codeaudit.code_audit_backend.service.impl.AiAuditLogWriter;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * 逐漏洞审计在线程池上执行，池线程里没有登录态：操作人要在提交时带过去，
 * 否则批内逐漏洞事件（DEFECT_AUDIT_START / COMPLETE、链事件、AUDIT_PUBLISHED 等）全记成 anonymous。
 */
class HitDefectAuditOperatorCarryTest {

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void poolThreadsResolveTheOperatorOfTheSubmittingThread() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("alice", "n/a", Collections.emptyList()));
            java.util.concurrent.Executor executor = HitDefectAuditOrchestrator.carryingOperator(pool);

            AtomicReference<String> insideFirst = new AtomicReference<String>();
            AtomicReference<String> insideSecond = new AtomicReference<String>();
            Future<?> first = submit(executor, insideFirst);
            first.get(5, TimeUnit.SECONDS);
            // 第二个任务在同一根池线程上执行，且提交线程已退出登录态：不能沿用上一个任务的操作人
            SecurityContextHolder.clearContext();
            Future<?> second = submit(executor, insideSecond);
            second.get(5, TimeUnit.SECONDS);

            assertEquals("alice", insideFirst.get());
            assertEquals("anonymous", insideSecond.get());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void eventLoggedFromAPoolThreadWithoutExplicitOperatorCarriesTheSubmitter() throws Exception {
        // 批内有一类事件不显式带操作人（SKILL_RESOLVED / MODEL_RESOLVED），靠审计日志在调用线程上解析：
        // 池线程带着提交线程的操作人，记下来的才是发起人
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            AiAuditLogRepository repository = Mockito.mock(AiAuditLogRepository.class);
            AiAuditLogServiceImpl logService =
                    new AiAuditLogServiceImpl(repository, new AiAuditLogWriter(repository));
            SecurityContextHolder.getContext().setAuthentication(
                    new UsernamePasswordAuthenticationToken("alice", "n/a", Collections.emptyList()));
            java.util.concurrent.Executor executor = HitDefectAuditOrchestrator.carryingOperator(pool);

            java.util.concurrent.CompletableFuture<Void> done = new java.util.concurrent.CompletableFuture<Void>();
            executor.execute(() -> {
                logService.record(AiAuditLogRecord.of("SKILL_RESOLVED", "running").projectId(7L));
                done.complete(null);
            });
            done.get(5, TimeUnit.SECONDS);

            ArgumentCaptor<AiAuditLogEntity> saved = ArgumentCaptor.forClass(AiAuditLogEntity.class);
            Mockito.verify(repository).save(saved.capture());
            assertEquals("alice", saved.getValue().getOperatorUsername());
        } finally {
            pool.shutdownNow();
        }
    }

    private Future<?> submit(java.util.concurrent.Executor executor, AtomicReference<String> sink) {
        java.util.concurrent.CompletableFuture<Void> done = new java.util.concurrent.CompletableFuture<Void>();
        executor.execute(() -> {
            sink.set(LogUtils.resolveUsername());
            done.complete(null);
        });
        return done;
    }
}
