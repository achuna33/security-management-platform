package com.codeaudit.javaanalysisworker.service;

import com.codeaudit.javaanalysisworker.analysis.AnalysisCancelledException;
import com.codeaudit.javaanalysisworker.analysis.ArtifactTextExtractor;
import com.codeaudit.javaanalysisworker.analysis.CancellationSignal;
import com.codeaudit.javaanalysisworker.analysis.JavaDeepAnalyzer;
import com.codeaudit.javaanalysisworker.analysis.RulePackParser;
import com.codeaudit.javaanalysisworker.dto.AnalysisHandle;
import com.codeaudit.javaanalysisworker.dto.AnalysisRequest;
import com.codeaudit.javaanalysisworker.dto.AnalysisResult;
import com.codeaudit.javaanalysisworker.dto.AnalysisState;
import com.codeaudit.javaanalysisworker.dto.AnalysisStatus;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AnalysisRunStoreTest {

    @TempDir
    Path tempDir;

    private ThreadPoolTaskExecutor executor;

    @AfterEach
    void tearDown() {
        if (executor != null) {
            executor.shutdown();
        }
    }

    @Test
    void runsAnalysisAsynchronouslyAndExposesResult() throws Exception {
        Path source = tempDir.resolve("Demo.java");
        Files.write(source, Arrays.asList(
                "class Demo {",
                "  void run(javax.servlet.http.HttpServletRequest request) throws Exception {",
                "    String cmd = request.getParameter(\"cmd\");",
                "    Runtime.getRuntime().exec(cmd);",
                "  }",
                "}"), StandardCharsets.UTF_8);

        executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(1);
        executor.initialize();

        AnalysisRunStore store = new AnalysisRunStore(
                new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()),
                executor);

        AnalysisRequest request = new AnalysisRequest();
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        AnalysisHandle handle = store.submit(request);
        assertEquals(AnalysisState.QUEUED, handle.getState());
        assertEquals("JAVA_DEEP", handle.getRequestedEngine());
        assertEquals("JAVA_DEEP", handle.getEffectiveEngine());

        AnalysisStatus status = waitForCompletion(store, handle.getAnalysisRunId());
        assertEquals(AnalysisState.COMPLETED, status.getState());
        assertEquals("JAVA_DEEP", status.getRequestedEngine());
        assertEquals("JAVA_DEEP", status.getEffectiveEngine());
        assertNotNull(store.result(handle.getAnalysisRunId()));
        assertEquals("JAVA_DEEP", store.result(handle.getAnalysisRunId()).getRequestedEngine());
        assertEquals("JAVA_DEEP", store.result(handle.getAnalysisRunId()).getEffectiveEngine());
    }

    @Test
    void cancellationStopsRunningAnalysisAndRemovesResult() throws Exception {
        executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setQueueCapacity(1);
        executor.initialize();

        final CountDownLatch started = new CountDownLatch(1);
        AnalysisRunStore store = new AnalysisRunStore(
                new JavaDeepAnalyzer(new RulePackParser(), new ArtifactTextExtractor()) {
                    @Override
                    public AnalysisResult analyze(AnalysisRequest request, CancellationSignal cancellationSignal)
                            throws IOException {
                        started.countDown();
                        for (int i = 0; i < 50; i++) {
                            if (cancellationSignal != null && cancellationSignal.isCancelled()) {
                                throw new AnalysisCancelledException();
                            }
                            try {
                                Thread.sleep(20L);
                            } catch (InterruptedException e) {
                                Thread.currentThread().interrupt();
                                throw new AnalysisCancelledException();
                            }
                        }
                        return super.analyze(request, cancellationSignal);
                    }
                },
                executor);

        AnalysisRequest request = new AnalysisRequest();
        request.setEngine("JAVA_DEEP");
        request.setProfile("DEEP");
        request.setArtifactPath(tempDir.toString());
        request.setAnalyzerOptions(rulePackOptions());

        AnalysisHandle handle = store.submit(request);
        assertTrue(started.await(2, TimeUnit.SECONDS));

        store.cancel(handle.getAnalysisRunId());

        AnalysisStatus status = waitForCompletion(store, handle.getAnalysisRunId());
        assertEquals(AnalysisState.CANCELLED, status.getState());
        assertNotNull(status.getCompletedAt());
        assertNull(store.result(handle.getAnalysisRunId()));
    }

    private AnalysisStatus waitForCompletion(AnalysisRunStore store, String analysisRunId) throws InterruptedException {
        for (int i = 0; i < 50; i++) {
            AnalysisStatus status = store.status(analysisRunId);
            if (status.getState() == AnalysisState.COMPLETED
                    || status.getState() == AnalysisState.FAILED
                    || status.getState() == AnalysisState.CANCELLED) {
                return status;
            }
            Thread.sleep(100L);
        }
        return store.status(analysisRunId);
    }

    private Map<String, Object> rulePackOptions() {
        Map<String, Object> rule = new HashMap<String, Object>();
        rule.put("ruleCode", "sast:1001");
        rule.put("name", "命令执行");
        rule.put("severity", "HIGH");
        rule.put("type", "command_injection");
        rule.put("kind", "SINK_TAINT");
        rule.put("sinkPatterns", Collections.singletonList("Runtime\\.getRuntime\\(\\)\\.exec"));

        Map<String, Object> rulePack = new HashMap<String, Object>();
        rulePack.put("schemaVersion", "java-deep-rule-pack/v1");
        rulePack.put("version", "test-pack");
        rulePack.put("rules", Collections.singletonList(rule));

        Map<String, Object> options = new HashMap<String, Object>();
        options.put("rulePack", rulePack);
        return options;
    }
}
