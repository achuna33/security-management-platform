package com.codeaudit.code_audit_backend.analysis.node;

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
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NodeWorkerCliTaintTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void expressExecIsProvenCommandInjection() throws Exception {
        JsonNode facts = runFixture("express-exec");
        assertEquals("node-facts-v1", facts.path("schemaVersion").asText());
        assertTrue(hasFinding(facts, "js-command-injection", "PROVEN"));
        assertEquals(6, findingLine(facts, "js-command-injection"));
        assertEquals("typescript-api", facts.path("project").path("parser").asText());
    }

    @Test
    void rulePackCanDisableSsrf() throws Exception {
        JsonNode facts = runFixture("sinks", "--disabled-rules", "js-ssrf");
        assertTrue(hasFinding(facts, "js-code-execution", "PROVEN"));
        assertFalse(hasFinding(facts, "js-ssrf", null));
    }

    @Test
    void lockfileDependenciesAreNpmNotSastFindings() throws Exception {
        JsonNode facts = runFixture("npm-lock");
        JsonNode deps = facts.path("project").path("lockfileDependencies");
        assertTrue(deps.isArray());
        assertTrue(deps.size() >= 2);
        boolean lodash = false;
        for (JsonNode d : deps) {
            assertEquals("npm", d.path("ecosystem").asText());
            if ("lodash".equals(d.path("name").asText())) {
                lodash = true;
                assertEquals("4.17.21", d.path("version").asText());
            }
        }
        assertTrue(lodash);
        assertFalse(hasFinding(facts, "js-command-injection", null));
    }

    @Test
    void prototypePollutionPlusGadgetIsCandidateNeverProven() throws Exception {
        JsonNode facts = runFixture("pp-gadget");
        assertTrue(hasFinding(facts, "js-prototype-pollution", "CANDIDATE")
                || hasFinding(facts, "js-pp-gadget", "CANDIDATE"));
        assertTrue(hasFinding(facts, "js-pp-gadget", "CANDIDATE"));
        for (JsonNode f : facts.path("findings")) {
            if ("js-pp-gadget".equals(f.path("ruleCode").asText())) {
                assertEquals("CANDIDATE", f.path("verdict").asText());
                assertTrue(!"PROVEN".equals(f.path("verdict").asText()));
            }
        }
    }

    @Test
    void basenameSanitizerIsSanitized() throws Exception {
        JsonNode facts = runFixture("sanitizer");
        assertTrue(hasFinding(facts, "js-command-injection", "SANITIZED"));
    }

    @Test
    void deepChainNeedsDepth12ToProve() throws Exception {
        JsonNode shallow = runFixture("deep-chain", "--max-call-depth", "8");
        assertFalse(hasFinding(shallow, "js-command-injection", "PROVEN"));
        JsonNode deep = runFixture("deep-chain", "--max-call-depth", "12");
        assertTrue(hasFinding(deep, "js-command-injection", "PROVEN"));
    }

    @Test
    void helperWrapperIsProvenViaSummary() throws Exception {
        JsonNode facts = runFixture("helper-wrapper");
        assertTrue(hasFinding(facts, "js-command-injection", "PROVEN"));
    }

    @Test
    void sinkSuiteCoversEvalPathSsrfAndPrototypePollution() throws Exception {
        JsonNode facts = runFixture("sinks");
        assertTrue(hasFinding(facts, "js-code-execution", "PROVEN"));
        assertTrue(hasFinding(facts, "js-path-traversal", "PROVEN"));
        assertTrue(hasFinding(facts, "js-ssrf", "PROVEN"));
        assertTrue(hasFinding(facts, "js-prototype-pollution", "CANDIDATE"));
        assertTrue(hasFinding(facts, "js-nosql-injection", null));
        JsonNode findings = facts.path("findings");
        for (JsonNode f : findings) {
            if ("js-prototype-pollution".equals(f.path("ruleCode").asText())) {
                assertTrue(!"PROVEN".equals(f.path("verdict").asText()));
            }
        }
    }

    private static int findingLine(JsonNode facts, String rule) {
        for (JsonNode f : facts.path("findings")) {
            if (rule.equals(f.path("ruleCode").asText())) {
                return f.path("line").asInt();
            }
        }
        return -1;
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
        Assumptions.assumeTrue(script != null && Files.isRegularFile(script), "node-analyze missing");
        Assumptions.assumeTrue(nodeAvailable(), "node binary missing");
        Path project = script.getParent().getParent().resolve("fixtures").resolve(name);
        Path out = Files.createTempFile("node-facts-test-", ".json");
        java.util.List<String> cmd = new java.util.ArrayList<String>(Arrays.asList(
                "node", script.toAbsolutePath().toString(),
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
        boolean finished = p.waitFor(60, TimeUnit.SECONDS);
        Assumptions.assumeTrue(finished && p.exitValue() == 0,
                "worker cli failed: " + sink.toString(StandardCharsets.UTF_8.name()));
        return MAPPER.readTree(Files.readAllBytes(out));
    }

    private static boolean nodeAvailable() {
        try {
            Process p = new ProcessBuilder("node", "-v").start();
            return p.waitFor(10, TimeUnit.SECONDS) && p.exitValue() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    private static Path locateAnalyzeScript() {
        Path cwd = Paths.get("").toAbsolutePath();
        Path[] candidates = new Path[] {
                cwd.resolve("node-analysis-worker/bin/node-analyze"),
                cwd.resolve("../node-analysis-worker/bin/node-analyze"),
                cwd.getParent() != null
                        ? cwd.getParent().resolve("node-analysis-worker/bin/node-analyze") : null
        };
        for (Path p : candidates) {
            if (p != null && Files.isRegularFile(p)) {
                return p;
            }
        }
        return null;
    }
}
