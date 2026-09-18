package com.codeaudit.code_audit_backend.analysis.csharp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

class CsharpM2TaintWorkerGateTest {

    @Test
    @EnabledIf("dotnetAvailable")
    void concatSqlIsProvenAndParameterizedIsSanitized() throws Exception {
        Path worker = workerRoot();
        Path fixture = worker.resolve("tests/fixtures/m2-taint");
        Path out = Files.createTempFile("csharp-m2-", ".json");
        ProcessBuilder pb = new ProcessBuilder(
                dotnet(), "run", "--project", worker.resolve("CsharpAnalysisWorker.csproj").toString(),
                "--", "analyze", "--project", fixture.toString(), "--output", out.toString());
        pb.directory(worker.toFile());
        pb.redirectErrorStream(true);
        Process process = pb.start();
        java.io.ByteArrayOutputStream sink = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = process.getInputStream().read(buf)) >= 0) {
            sink.write(buf, 0, n);
        }
        assertTrue(process.waitFor(3, TimeUnit.MINUTES), "worker timed out");
        assertTrue(process.exitValue() == 0, new String(sink.toByteArray(), StandardCharsets.UTF_8));
        JsonNode root = new ObjectMapper().readTree(out.toFile());
        JsonNode findings = root.get("findings");
        boolean concatProven = false;
        boolean paramSanitized = false;
        if (findings != null && findings.isArray()) {
            for (JsonNode finding : findings) {
                String file = finding.path("file").asText("");
                String verdict = finding.path("verdict").asText("");
                String rule = finding.path("ruleCode").asText("");
                if (file.contains("ConcatSql") && "csharp-sql-injection".equals(rule)
                        && "PROVEN".equals(verdict)) {
                    concatProven = true;
                }
                if (file.contains("ParameterizedSql") && "csharp-sql-injection".equals(rule)
                        && "SANITIZED".equals(verdict)) {
                    paramSanitized = true;
                }
            }
        }
        assertTrue(concatProven, "ConcatSql.cs must have PROVEN SQL via IOperation, not only CANDIDATE");
        assertTrue(paramSanitized, "ParameterizedSql.cs must stay SANITIZED");
    }

    static boolean dotnetAvailable() {
        return new File(dotnet()).isFile();
    }

    private static String dotnet() {
        String home = System.getProperty("user.home");
        File local = new File(home, ".dotnet/dotnet");
        if (local.isFile()) {
            return local.getAbsolutePath();
        }
        return "dotnet";
    }

    private static Path workerRoot() {
        Path root = Paths.get("..", "csharp-analysis-worker");
        if (!Files.isDirectory(root)) {
            root = Paths.get("csharp-analysis-worker");
        }
        return root;
    }
}
