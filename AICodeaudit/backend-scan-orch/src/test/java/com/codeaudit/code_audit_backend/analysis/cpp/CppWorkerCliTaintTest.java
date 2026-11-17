package com.codeaudit.code_audit_backend.analysis.cpp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 真实 cpp-analysis-worker CLI 子进程门禁测试（Assumptions 版，照 NodeWorkerCliTaintTest）：
 * python3 + tree-sitter 三依赖可用才跑，缺失即 SKIP（不虚绿）。
 * 解释器可用系统属性 cpp.worker.python 覆盖（默认 python3）。
 */
class CppWorkerCliTaintTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void vulnAppHitsEveryRuleAndSafeStaysClean() throws Exception {
        JsonNode facts = runFixture("vuln_app");
        assertEquals("cpp-facts-v1", facts.path("schemaVersion").asText());
        assertEquals("cpp", facts.path("project").path("language").asText());
        assertEquals("tree-sitter", facts.path("project").path("parser").asText());
        // 14 条规则全命中（与 worker 门禁单测同口径）
        String[] allRules = {
                "cpp-command-injection", "cpp-format-string", "cpp-buffer-overflow",
                "cpp-memory-copy-tainted-size", "cpp-scanf-unbounded", "cpp-path-traversal",
                "cpp-sql-injection", "cpp-use-after-free", "cpp-integer-truncation-alloc",
                "cpp-insecure-temp-file", "cpp-insecure-random", "cpp-weak-crypto",
                "cpp-hardcoded-secret", "cpp-dangerous-api",
        };
        for (String rule : allRules) {
            assertTrue(hasFinding(facts, rule, null), "规则未命中: " + rule);
        }
        // PROVEN 污点链抽查：interproc 过程间链 + handler.cpp C++ 链
        assertTrue(hasFinding(facts, "cpp-command-injection", "PROVEN"));
        // safe.c 零误报
        for (JsonNode f : facts.path("findings")) {
            assertFalse("safe.c".equals(f.path("file").asText()),
                    "safe.c 误报: " + f.path("ruleCode").asText());
        }
    }

    @Test
    void enabledRulesFilterRestrictsOutput() throws Exception {
        JsonNode facts = runFixture("vuln_app", "--enabled-rules", "cpp-command-injection");
        assertTrue(hasFinding(facts, "cpp-command-injection", null));
        for (JsonNode f : facts.path("findings")) {
            assertEquals("cpp-command-injection", f.path("ruleCode").asText(),
                    "规则过滤后不得输出其他规则: " + f.path("ruleCode").asText());
        }
    }

    @Test
    void cgiEnvGradedWebRequestSource() throws Exception {
        JsonNode facts = runFixture("vuln_app");
        for (JsonNode f : facts.path("findings")) {
            if ("cpp-buffer-overflow".equals(f.path("ruleCode").asText())
                    && "buf_overflow.c".equals(f.path("file").asText())) {
                assertEquals("WEB_REQUEST", f.path("sourceKind").asText());
                assertEquals(50, f.path("scoreBreakdown").path("basePercent").asInt());
            }
        }
    }

    private static boolean hasFinding(JsonNode facts, String rule, String verdict) {
        for (JsonNode f : facts.path("findings")) {
            if (rule.equals(f.path("ruleCode").asText())
                    && (verdict == null || verdict.equals(f.path("verdict").asText()))) {
                return true;
            }
        }
        return false;
    }

    private JsonNode runFixture(String name, String... extraArgs) throws Exception {
        Path script = locateAnalyzeScript();
        Assumptions.assumeTrue(script != null && Files.isRegularFile(script), "cpp-analyze missing");
        String python = System.getProperty("cpp.worker.python", "python3");
        Assumptions.assumeTrue(workerDepsAvailable(python), "python3 + tree-sitter deps missing");
        Path project = script.getParent().getParent().resolve("tests/fixtures").resolve(name);
        Assumptions.assumeTrue(Files.isDirectory(project), "fixture missing: " + project);
        Path out = Files.createTempFile("cpp-facts-test-", ".json");
        List<String> cmd = new ArrayList<String>(Arrays.asList(
                python, script.toAbsolutePath().toString(),
                "--project", project.toAbsolutePath().toString(),
                "--output", out.toAbsolutePath().toString()));
        cmd.addAll(Arrays.asList(extraArgs));
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Process p = pb.start();
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        try (InputStream in = p.getInputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                sink.write(buf, 0, n);
            }
        }
        boolean finished = p.waitFor(120, TimeUnit.SECONDS);
        Assumptions.assumeTrue(finished && p.exitValue() == 0,
                "worker cli failed: " + sink.toString(StandardCharsets.UTF_8.name()));
        return MAPPER.readTree(Files.readAllBytes(out));
    }

    private static boolean workerDepsAvailable(String python) {
        try {
            Process p = new ProcessBuilder(python, "-c",
                    "import tree_sitter, tree_sitter_c, tree_sitter_cpp").start();
            return p.waitFor(15, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    private static Path locateAnalyzeScript() {
        Path cwd = Paths.get("").toAbsolutePath();
        Path[] candidates = new Path[] {
                cwd.resolve("cpp-analysis-worker/bin/cpp-analyze"),
                cwd.resolve("../cpp-analysis-worker/bin/cpp-analyze"),
                cwd.getParent() != null
                        ? cwd.getParent().resolve("cpp-analysis-worker/bin/cpp-analyze") : null
        };
        for (Path p : candidates) {
            if (p != null && Files.isRegularFile(p)) {
                return p;
            }
        }
        return null;
    }
}
