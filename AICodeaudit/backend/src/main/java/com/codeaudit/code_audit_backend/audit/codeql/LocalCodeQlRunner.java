package com.codeaudit.code_audit_backend.audit.codeql;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Component
@Slf4j
public class LocalCodeQlRunner extends AbstractCodeQlRunner {

    @Value("${codeql.cli.path:/usr/local/bin/codeql}")
    private String codeqlCliPath;

    @Value("${codeql.runner.timeout-seconds:1800}")
    private long timeoutSeconds;

    @Override
    public void runDatabaseCreate(Path srcDir, Path resultsDir) throws IOException {
        runDatabaseCreate(srcDir, resultsDir, codeqlLanguage);
    }

    @Override
    public void runDatabaseCreate(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
        Path dbPath = resultsDir.resolve("source_db");
        List<String> cmd = new ArrayList<>();
        cmd.add(codeqlCliPath);
        cmd.add("database");
        cmd.add("create");
        cmd.add("--language=" + normalizeCodeqlLanguage(codeqlLanguage));
        cmd.add(dbPath.toAbsolutePath().toString());
        cmd.add("-s");
        cmd.add(srcDir.toAbsolutePath().toString());
        execLocalCodeql(cmd, "database create");
    }

    @Override
    public void runDatabaseUpgrade(Path srcDir, Path resultsDir) throws IOException {
        Path dbPath = resultsDir.resolve("source_db");
        List<String> cmd = new ArrayList<>();
        cmd.add(codeqlCliPath);
        cmd.add("database");
        cmd.add("upgrade");
        cmd.add(dbPath.toAbsolutePath().toString());
        execLocalCodeql(cmd, "database upgrade");
    }

    @Override
    public void runDatabaseAnalyze(Path srcDir, Path resultsDir) throws IOException {
        runDatabaseAnalyze(srcDir, resultsDir, codeqlLanguage);
    }

    @Override
    public void runDatabaseAnalyze(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
        Path dbPath = resultsDir.resolve("source_db");
        Path sarifPath = resultsDir.resolve("issues.sarif");
        List<String> cmd = new ArrayList<>();
        cmd.add(codeqlCliPath);
        cmd.add("database");
        cmd.add("analyze");
        cmd.add(dbPath.toAbsolutePath().toString());
        cmd.add("--format=sarifv2");
        cmd.add("--output=" + sarifPath.toAbsolutePath());
        String suites = resolveAnalyzeSuites(codeqlLanguage);
        for (String s : suites.split(" ")) {
            String item = s.trim();
            if (!item.isEmpty()) {
                cmd.add(item);
            }
        }
        execLocalCodeql(cmd, "database analyze");
    }

    @Override
    public void runDatabaseAnalyzeWithRuleQueries(Path srcDir, Path resultsDir, List<String> queryPathsInContainer) throws IOException {
        if (queryPathsInContainer == null || queryPathsInContainer.isEmpty()) {
            throw new IllegalArgumentException("queryPathsInContainer is empty");
        }
        Path dbPath = resultsDir.resolve("source_db");
        Path sarifPath = resultsDir.resolve("issues.sarif");
        List<String> cmd = new ArrayList<>();
        cmd.add(codeqlCliPath);
        cmd.add("database");
        cmd.add("analyze");
        cmd.add(dbPath.toAbsolutePath().toString());
        cmd.add("--format=sarifv2");
        cmd.add("--output=" + sarifPath.toAbsolutePath());

        for (String pathInContainer : queryPathsInContainer) {
            String mapped = mapContainerPathToHost(pathInContainer, resultsDir);
            cmd.add(mapped);
        }
        execLocalCodeql(cmd, "database analyze with rule queries");
    }

    private String mapContainerPathToHost(String pathInContainer, Path resultsDir) {
        if (pathInContainer == null || pathInContainer.trim().isEmpty()) {
            throw new IllegalArgumentException("empty query path");
        }
        String p = pathInContainer.trim();
        String prefix = "/opt/results/";
        if (p.startsWith(prefix)) {
            return resultsDir.resolve(p.substring(prefix.length())).toAbsolutePath().toString();
        }
        return p;
    }

    private void execLocalCodeql(List<String> cmd, String stage) throws IOException {
        if (!Files.isExecutable(Paths.get(codeqlCliPath))) {
            throw new IOException("RUNNER_NOT_FOUND: codeql cli is not executable, path=" + codeqlCliPath);
        }
        log.info("Executing local CodeQL [{}]: {}", stage, String.join(" ", cmd));
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Map<String, String> env = pb.environment();
        env.putIfAbsent("CHECK_LATEST_CODEQL_CLI", "false");
        env.putIfAbsent("CHECK_LATEST_QUERIES", "false");
        env.putIfAbsent("PRECOMPILE_QUERIES", "false");
        Process p = pb.start();
        String output = consumeToString(p);
        try {
            boolean finished = p.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                p.destroyForcibly();
                throw new IOException("RUNNER_EXEC_TIMEOUT: local codeql timeout at stage " + stage
                        + ", timeoutSeconds=" + timeoutSeconds + ", output:\n" + output);
            }
            int exit = p.exitValue();
            if (exit != 0) {
                throw new IOException("RUNNER_EXEC_FAILED: local codeql failed (exit=" + exit + ") at stage "
                        + stage + ". Output:\n" + output);
            }
        } catch (InterruptedException e) {
            p.destroyForcibly();
            Thread.currentThread().interrupt();
            throw new IOException("RUNNER_EXEC_FAILED: local codeql interrupted at stage " + stage, e);
        }
    }

    private String consumeToString(Process p) throws IOException {
        StringBuilder sb = new StringBuilder();
        try (InputStream is = p.getInputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) >= 0) {
                sb.append(new String(buf, 0, n, StandardCharsets.UTF_8));
            }
        }
        return sb.toString();
    }

    @Override
    public String runnerMode() {
        return "local";
    }
}
