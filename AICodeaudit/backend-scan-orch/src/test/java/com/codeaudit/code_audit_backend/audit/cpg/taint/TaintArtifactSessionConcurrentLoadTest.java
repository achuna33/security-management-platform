package com.codeaudit.code_audit_backend.audit.cpg.taint;

import com.codeaudit.code_audit_backend.service.ClassDecompileCacheService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-137 S1：锁拆分后的并发加载等价性——
 * 同 FQN 并发首载、异 FQN 并发首载、missing 负缓存并发、在飞准入（ParseBudget）语义。
 */
class TaintArtifactSessionConcurrentLoadTest {

    @TempDir
    Path tempDir;

    @Test
    void concurrentSameFqnLoadsReturnEquivalentSource() throws Exception {
        Map<String, String> sources = new LinkedHashMap<String, String>();
        sources.put("app/A.java", "class A {\n  void entry() {}\n}\n");
        Path artifact = writeArtifact("same-fqn.zip", sources);

        try (TaintArtifactSession session = openSession(artifact)) {
            List<TaintArtifactSession.ClassSource> results = runConcurrentLoads(
                    session, 8, "app.A.entry");

            for (TaintArtifactSession.ClassSource result : results) {
                assertNotNull(result);
                assertEquals("A", result.parseResult.getClassName());
                assertEquals(1, result.parseResult.getMethods().size());
            }
            // 语义等价：8 次加载全记账，结果等价（可能同实例或重复计算后丢弃者）
            assertEquals(Long.valueOf(8L), session.statsSnapshot().get("loads"));
        }
    }

    @Test
    void concurrentDistinctFqnLoadsAllSucceedThenHitCache() throws Exception {
        Map<String, String> sources = new LinkedHashMap<String, String>();
        for (char c = 'A'; c <= 'E'; c++) {
            sources.put("app/" + c + ".java", "class " + c + " {\n  void entry() {}\n}\n");
        }
        Path artifact = writeArtifact("distinct-fqn.zip", sources);

        try (TaintArtifactSession session = openSession(artifact)) {
            String[] fqns = {"app.A.entry", "app.B.entry", "app.C.entry", "app.D.entry", "app.E.entry"};
            List<TaintArtifactSession.ClassSource> results = runConcurrentLoads(session, 5, fqns);

            for (int i = 0; i < fqns.length; i++) {
                assertNotNull(results.get(i), fqns[i] + " 加载失败");
                assertEquals(String.valueOf((char) ('A' + i)), results.get(i).parseResult.getClassName());
            }
            assertEquals(Long.valueOf(0L), session.statsSnapshot().get("duplicateLoads"));

            // 第二轮全部命中快路径
            for (String fqn : fqns) {
                assertNotNull(session.loadForMethodEntry(fqn));
            }
            assertEquals(Long.valueOf(5L), session.statsSnapshot().get("cacheHits"));
            assertEquals(Long.valueOf(10L), session.statsSnapshot().get("loads"));
        }
    }

    @Test
    void concurrentMissingFqnReturnsNullAndCountsMissing() throws Exception {
        Map<String, String> sources = new LinkedHashMap<String, String>();
        sources.put("app/A.java", "class A {\n  void entry() {}\n}\n");
        Path artifact = writeArtifact("missing-fqn.zip", sources);

        try (TaintArtifactSession session = openSession(artifact)) {
            List<TaintArtifactSession.ClassSource> results = runConcurrentLoads(
                    session, 8, "app.Absent.entry");
            for (TaintArtifactSession.ClassSource result : results) {
                assertNull(result);
            }
            // 负缓存语义：只有第一个进锁的线程记 missing，其余 7 个在 double-check/快路径命中
            assertEquals(Long.valueOf(1L), session.statsSnapshot().get("missing"));
            assertEquals(Long.valueOf(7L), session.statsSnapshot().get("cacheHits"));
            // 负缓存生效：再查走快路径
            assertNull(session.loadForMethodEntry("app.Absent.entry"));
            assertEquals(Long.valueOf(8L), session.statsSnapshot().get("cacheHits"));
        }
    }

    /** 预算收紧时加载仍正确完成（准入只约束并发，不改变结果语义）。 */
    @Test
    void loadsStayCorrectUnderTightInflightBudget() throws Exception {
        String bigBody = padToChars(3 * TaintArtifactSession.ParseBudget.CHUNK_CHARS);
        Map<String, String> sources = new LinkedHashMap<String, String>();
        sources.put("app/Big1.java", "class Big1 {\n  void entry() {}\n" + bigBody + "}\n");
        sources.put("app/Big2.java", "class Big2 {\n  void entry() {}\n" + bigBody + "}\n");
        Path artifact = writeArtifact("tight-budget.zip", sources);

        // 预算 2 chunk：两个 3.5MB 级源文件各需 2 许可，并发被准入压到 1，但都必须完成
        try (TaintArtifactSession session = TaintArtifactSession.open(
                tempDir.toString(), "tight-budget.zip", new ClassDecompileCacheService(256),
                2L * TaintArtifactSession.ParseBudget.CHUNK_CHARS)) {
            List<TaintArtifactSession.ClassSource> results = runConcurrentLoads(
                    session, 2, "app.Big1.entry", "app.Big2.entry");
            assertEquals("Big1", results.get(0).parseResult.getClassName());
            assertEquals("Big2", results.get(1).parseResult.getClassName());
            assertEquals(Long.valueOf(0L), session.statsSnapshot().get("duplicateLoads"));
        }
    }

    @Test
    void parseBudgetPermitMathAndDeadlockGuard() throws Exception {
        TaintArtifactSession.ParseBudget budget = new TaintArtifactSession.ParseBudget(
                2L * TaintArtifactSession.ParseBudget.CHUNK_CHARS);
        assertEquals(1, budget.permitsFor(0));
        assertEquals(1, budget.permitsFor(TaintArtifactSession.ParseBudget.CHUNK_CHARS));
        assertEquals(2, budget.permitsFor(TaintArtifactSession.ParseBudget.CHUNK_CHARS + 1));
        // 单类许可 clamp 到总许可数：超预算大类独跑不自锁
        assertEquals(2, budget.permitsFor(Long.MAX_VALUE / 2));

        // 占满后无许可可拿，释放后恢复
        budget.acquire(2);
        assertTrue(!budget.tryAcquire(1));
        budget.release(2);
        assertTrue(budget.tryAcquire(1));
        budget.release(1);

        // 中断语义：等待预算时被中断 → 恢复中断标记并抛 IOException（链任务按缺类降级）
        budget.acquire(1);
        Thread.currentThread().interrupt();
        try {
            budget.acquire(2);
            throw new AssertionError("中断后 acquire 应抛 IOException");
        } catch (java.io.IOException expected) {
            assertTrue(Thread.currentThread().isInterrupted());
        } finally {
            budget.release(1);
            Thread.currentThread().interrupted(); // 清理中断标记，避免影响后续用例
        }
    }

    @Test
    void fqnOfMethodEntryMatchesLegacyParsing() {
        assertNull(TaintArtifactSession.fqnOfMethodEntry(null));
        assertNull(TaintArtifactSession.fqnOfMethodEntry(""));
        assertNull(TaintArtifactSession.fqnOfMethodEntry("noDot"));
        assertNull(TaintArtifactSession.fqnOfMethodEntry(".leading"));
        assertEquals("app.A", TaintArtifactSession.fqnOfMethodEntry("app.A.entry"));
        assertEquals("com.foo.Bar$Inner", TaintArtifactSession.fqnOfMethodEntry("com.foo.Bar$Inner.baz"));
        assertEquals("app.A", TaintArtifactSession.fqnOfMethodEntry("app.A.baz()V"));
    }

    // ── helpers ──

    private Path writeArtifact(String filename, Map<String, String> sources) throws Exception {
        Path artifact = tempDir.resolve(filename);
        try (ZipOutputStream output = new ZipOutputStream(Files.newOutputStream(artifact))) {
            for (Map.Entry<String, String> entry : sources.entrySet()) {
                output.putNextEntry(new ZipEntry(entry.getKey()));
                output.write(entry.getValue().getBytes(StandardCharsets.UTF_8));
                output.closeEntry();
            }
        }
        return artifact;
    }

    private TaintArtifactSession openSession(Path artifact) throws Exception {
        return TaintArtifactSession.open(
                tempDir.toString(), artifact.getFileName().toString(),
                new ClassDecompileCacheService(256));
    }

    /** N 个线程加载（同一 FQN ×N 或按序对应 fqns），全部完成后按提交序返回结果。 */
    private List<TaintArtifactSession.ClassSource> runConcurrentLoads(
            TaintArtifactSession session, int threads, String... fqns) throws Exception {
        final String shared = fqns.length == 1 ? fqns[0] : null;
        ExecutorService executor = Executors.newFixedThreadPool(threads);
        final CountDownLatch startGate = new CountDownLatch(1);
        try {
            List<Future<TaintArtifactSession.ClassSource>> futures = new ArrayList<Future<TaintArtifactSession.ClassSource>>();
            for (int i = 0; i < threads; i++) {
                final String entry = shared != null ? shared : fqns[i % fqns.length];
                futures.add(executor.submit(new java.util.concurrent.Callable<TaintArtifactSession.ClassSource>() {
                    @Override
                    public TaintArtifactSession.ClassSource call() throws Exception {
                        startGate.await();
                        return session.loadForMethodEntry(entry);
                    }
                }));
            }
            startGate.countDown();
            List<TaintArtifactSession.ClassSource> results = new ArrayList<TaintArtifactSession.ClassSource>();
            for (Future<TaintArtifactSession.ClassSource> future : futures) {
                results.add(future.get(60, TimeUnit.SECONDS));
            }
            return results;
        } finally {
            executor.shutdownNow();
        }
    }

    private static String padToChars(int chars) {
        StringBuilder builder = new StringBuilder(chars + 64);
        builder.append("  String filler = \"");
        while (builder.length() < chars) {
            builder.append('x');
        }
        builder.append("\";\n");
        return builder.toString();
    }
}
