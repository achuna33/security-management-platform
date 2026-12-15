package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.Collections;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * 后台线程代行操作人：批量审计这类任务在请求线程上发起、在工作线程上执行，
 * 执行线程上没有登录态，操作人只能由发起处带过去。
 */
class LogUtilsTest {

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void actingOperatorAppliesOnlyWhileTheTaskRuns() {
        login("alice");
        AtomicReference<String> inside = new AtomicReference<String>();

        LogUtils.runAs("bob", () -> inside.set(LogUtils.resolveUsername()));

        assertEquals("bob", inside.get());
        assertEquals("alice", LogUtils.resolveUsername());
    }

    @Test
    void actingOperatorIsDroppedEvenWhenTheTaskThrows() {
        assertThrows(IllegalStateException.class, () -> LogUtils.runAs("bob", () -> {
            throw new IllegalStateException("boom");
        }));

        assertEquals("anonymous", LogUtils.resolveUsername());
    }

    @Test
    void nestedActingOperatorRestoresTheOuterOne() {
        AtomicReference<String> inner = new AtomicReference<String>();
        AtomicReference<String> outer = new AtomicReference<String>();

        LogUtils.runAs("bob", () -> {
            LogUtils.runAs("carol", () -> inner.set(LogUtils.resolveUsername()));
            outer.set(LogUtils.resolveUsername());
        });

        assertEquals("carol", inner.get());
        assertEquals("bob", outer.get());
    }

    @Test
    void carriedOperatorFollowsTheTaskToAnotherThread() throws Exception {
        ExecutorService pool = Executors.newSingleThreadExecutor();
        try {
            login("alice");
            AtomicReference<String> carried = new AtomicReference<String>();
            AtomicReference<String> uncarried = new AtomicReference<String>();

            pool.submit(LogUtils.carryOperator(() -> carried.set(LogUtils.resolveUsername())))
                    .get(5, TimeUnit.SECONDS);
            // 同一根池线程上的下一个任务没有带操作人：不得沿用上一个任务的
            Future<?> second = pool.submit(() -> uncarried.set(LogUtils.resolveUsername()));
            second.get(5, TimeUnit.SECONDS);

            assertEquals("alice", carried.get());
            assertEquals("anonymous", uncarried.get());
        } finally {
            pool.shutdownNow();
        }
    }

    private static void login(String username) {
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(username, "n/a", Collections.emptyList()));
    }
}
