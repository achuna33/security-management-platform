package com.codeaudit.code_audit_backend.analysis.aimem.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.aimem.AiMemEngineProperties;
import com.codeaudit.code_audit_backend.analysis.aimem.AiMemRunAbortedException;
import com.codeaudit.code_audit_backend.analysis.aimem.AiMemRunContext;
import com.codeaudit.common.error.ErrorCode;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.MockRestServiceServer;

import java.io.IOException;
import java.nio.file.Paths;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class AiMemWorkerClientTest {
    private static final String RUN_URL = "http://worker.invalid/worker/v1/ai-audit/runs";

    @Test
    void successfulRunReturnsPayloadWithoutCancellation() throws Exception {
        AiMemWorkerClient client = client(30);
        MockRestServiceServer server = MockRestServiceServer.bindTo(client.restTemplate()).build();
        expectSubmit(server);
        server.expect(requestTo(RUN_URL + "/run-1")).andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"state\":\"COMPLETED\"}", MediaType.APPLICATION_JSON));
        expectLogs(server);
        server.expect(requestTo(RUN_URL + "/run-1/result")).andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("{\"payload\":\"stub-result\"}", MediaType.APPLICATION_JSON));

        assertEquals("stub-result", execute(client, new AiMemRunContext(0, 0)));
        server.verify();
    }

    @Test
    void interruptDuringPollSleepCancelsRemoteRunAndPreservesInterrupt() throws Exception {
        AiMemWorkerClient client = client(30);
        ReflectionTestUtils.setField(client, "pollIntervalMs", 60_000);
        MockRestServiceServer server = MockRestServiceServer.bindTo(client.restTemplate()).build();
        CountDownLatch polled = new CountDownLatch(1);
        expectSubmit(server);
        server.expect(requestTo(RUN_URL + "/run-1")).andRespond(request -> {
            polled.countDown();
            return withSuccess("{\"state\":\"RUNNING\"}", MediaType.APPLICATION_JSON).createResponse(request);
        });
        expectLogs(server);
        server.expect(requestTo(RUN_URL + "/run-1/cancel")).andExpect(method(HttpMethod.POST))
                .andExpect(request -> assertFalse(Thread.currentThread().isInterrupted(),
                        "cleanup request must be allowed to perform HTTP I/O"))
                .andRespond(withSuccess("{}", MediaType.APPLICATION_JSON));
        AtomicReference<Throwable> failure = new AtomicReference<>();
        AtomicBoolean interrupted = new AtomicBoolean();
        Thread worker = new Thread(() -> {
            try {
                execute(client, new AiMemRunContext(0, 0));
            } catch (Throwable error) {
                failure.set(error);
                interrupted.set(Thread.currentThread().isInterrupted());
            }
        });
        try {
            worker.start();
            assertTrue(polled.await(5, TimeUnit.SECONDS));
            awaitTimedWait(worker);
            worker.interrupt();
            worker.join(5000L);
            assertEquals(Thread.State.TERMINATED, worker.getState());
            assertTrue(failure.get() instanceof AiMemRunAbortedException);
            assertEquals(ErrorCode.AI_MEM_CANCELLED, ((AiMemRunAbortedException) failure.get()).getErrorCode());
            assertTrue(interrupted.get());
            server.verify();
        } finally {
            worker.interrupt();
            worker.join(5000L);
        }
    }

    @Test
    void localPollingDeadlineCancelsRemoteRunWithoutLocalFallback() throws Exception {
        AiMemWorkerClient client = client(0);
        MockRestServiceServer server = MockRestServiceServer.bindTo(client.restTemplate()).build();
        expectSubmit(server);
        expectLogs(server);
        expectCancel(server);

        AiMemRunAbortedException error = assertThrows(AiMemRunAbortedException.class,
                () -> execute(client, new AiMemRunContext(0, 0)));
        assertEquals(ErrorCode.AI_MEM_RUN_TIMEOUT, error.getErrorCode());
        server.verify();
    }

    @Test
    void cancellationDuringHttpPollCannotReturnCompletedPayload() throws Exception {
        AiMemWorkerClient client = client(30);
        AiMemRunContext context = new AiMemRunContext(0, 0);
        MockRestServiceServer server = MockRestServiceServer.bindTo(client.restTemplate()).build();
        expectSubmit(server);
        server.expect(requestTo(RUN_URL + "/run-1")).andRespond(request -> {
            context.markCancelled();
            return withSuccess("{\"state\":\"COMPLETED\"}", MediaType.APPLICATION_JSON).createResponse(request);
        });
        expectLogs(server);
        expectCancel(server);

        AiMemRunAbortedException error = assertThrows(AiMemRunAbortedException.class,
                () -> execute(client, context));
        assertEquals(ErrorCode.AI_MEM_CANCELLED, error.getErrorCode());
        server.verify();
    }

    @Test
    void failedPollingCancelsAcceptedRunBeforeCallerCanFallBack() {
        AiMemWorkerClient client = client(30);
        MockRestServiceServer server = MockRestServiceServer.bindTo(client.restTemplate()).build();
        expectSubmit(server);
        server.expect(requestTo(RUN_URL + "/run-1"))
                .andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE));
        expectCancel(server);

        assertThrows(IOException.class, () -> execute(client, new AiMemRunContext(0, 0)));
        server.verify();
    }

    @Test
    void cancellationNotificationFailureDoesNotMaskOriginalAbort() {
        AiMemWorkerClient client = client(0);
        MockRestServiceServer server = MockRestServiceServer.bindTo(client.restTemplate()).build();
        expectSubmit(server);
        expectLogs(server);
        server.expect(requestTo(RUN_URL + "/run-1/cancel"))
                .andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE));

        AiMemRunAbortedException error = assertThrows(AiMemRunAbortedException.class,
                () -> execute(client, new AiMemRunContext(0, 0)));
        assertEquals(ErrorCode.AI_MEM_RUN_TIMEOUT, error.getErrorCode());
        server.verify();
    }

    private static AiMemWorkerClient client(int timeoutSeconds) {
        AiMemEngineProperties properties = mock(AiMemEngineProperties.class);
        when(properties.getRunTimeoutSeconds()).thenReturn(timeoutSeconds);
        AiMemWorkerClient client = new AiMemWorkerClient(properties,
                mock(com.codeaudit.code_audit_backend.analysis.worker.WorkerLogStore.class));
        ReflectionTestUtils.setField(client, "endpoint", "http://worker.invalid");
        ReflectionTestUtils.setField(client, "pollIntervalMs", 200);
        return client;
    }

    private static String execute(AiMemWorkerClient client, AiMemRunContext context) throws IOException {
        AnalysisRequest request = AnalysisRequest.builder()
                .analysisRunId("run-1")
                .projectId(7L)
                .build();
        return client.executeCliRemotely(request, Paths.get("unused-artifact"), "stub", context);
    }

    private static void expectSubmit(MockRestServiceServer server) {
        server.expect(requestTo(RUN_URL)).andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess("{\"analysisRunId\":\"run-1\",\"state\":\"QUEUED\"}",
                        MediaType.APPLICATION_JSON));
    }

    private static void expectLogs(MockRestServiceServer server) {
        // ADR-5：终态/中止前先拉一次 worker 日志尾部（WorkerLogStore mock 落盘）
        server.expect(requestTo(RUN_URL + "/run-1/logs?tail=5000")).andExpect(method(HttpMethod.GET))
                .andRespond(withSuccess("worker-log-tail", MediaType.TEXT_PLAIN));
    }

    private static void expectCancel(MockRestServiceServer server) {
        server.expect(requestTo(RUN_URL + "/run-1/cancel")).andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess("{}", MediaType.APPLICATION_JSON));
    }

    private static void awaitTimedWait(Thread thread) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (thread.getState() != Thread.State.TIMED_WAITING && System.nanoTime() < deadline) {
            Thread.sleep(5L);
        }
        assertEquals(Thread.State.TIMED_WAITING, thread.getState());
    }
}
