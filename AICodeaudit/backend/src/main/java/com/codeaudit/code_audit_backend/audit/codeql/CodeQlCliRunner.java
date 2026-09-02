package com.codeaudit.code_audit_backend.audit.codeql;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * 用 docker 运行 CodeQL CLI：
 * - database create
 * - database upgrade
 * - database analyze -> SARIF
 */
@Component
@Slf4j
public class CodeQlCliRunner extends AbstractCodeQlRunner {

    // 默认使用社区镜像：mcr.microsoft.com/cstsectools/codeql-container
    // 用于确保容器多平台可用（Windows/macOS/Linux）
    @Value("${codeql.docker.image:mcr.microsoft.com/cstsectools/codeql-container:latest}")
    private String codeqlDockerImage;

    @Value("${codeql.runner.timeout-seconds:1800}")
    private long timeoutSeconds;

    @Value("${codeql.docker.srcMount:/opt/src}")
    private String srcMount;

    @Value("${codeql.docker.resultsMount:/opt/results}")
    private String resultsMount;

    @Value("${codeql.docker.dbDir:/opt/results/source_db}")
    private String dbDir;

    /**
     * @return sarifPath（主机侧路径）
     */
    public Path runAnalyze(Path srcDir, Path resultsDir) throws IOException {
        Files.createDirectories(resultsDir);

        Path sarifPath = resultsDir.resolve("issues.sarif");
        runDatabaseCreate(srcDir, resultsDir);
        runDatabaseUpgrade(srcDir, resultsDir);
        runDatabaseAnalyze(srcDir, resultsDir);

        if (!Files.exists(sarifPath)) {
            // 容器可能输出到别的文件名，这里直接报错便于排查
            throw new IllegalStateException("CodeQL SARIF not found: " + sarifPath);
        }
        return sarifPath;
    }

    public void runDatabaseCreate(Path srcDir, Path resultsDir) throws IOException {
        runDatabaseCreate(srcDir, resultsDir, codeqlLanguage);
    }

    @Override
    public void runDatabaseCreate(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
        String createArgs = "database create --language=" + normalizeCodeqlLanguage(codeqlLanguage)
                + " " + dbDir + " -s " + srcMount;
        execDockerWithCodeql(createArgs, srcDir, resultsDir);
    }

    public void runDatabaseUpgrade(Path srcDir, Path resultsDir) throws IOException {
        String upgradeArgs = "database upgrade " + dbDir;
        execDockerWithCodeql(upgradeArgs, srcDir, resultsDir);
    }

    public void runDatabaseAnalyze(Path srcDir, Path resultsDir) throws IOException {
        runDatabaseAnalyze(srcDir, resultsDir, codeqlLanguage);
    }

    @Override
    public void runDatabaseAnalyze(Path srcDir, Path resultsDir, String codeqlLanguage) throws IOException {
        String analyzeSuite = resolveAnalyzeSuites(codeqlLanguage);
        String analyzeArgs = "database analyze " + dbDir
                + " --format=sarifv2 --output=" + resultsMount + "/issues.sarif "
                + analyzeSuite;
        execDockerWithCodeql(analyzeArgs, srcDir, resultsDir);
    }

    /**
     * 严格按传入的查询文件执行 analyze（用于“仅启用规则”模式）。
     *
     * @param queryPathsInContainer 查询文件在容器中的绝对路径
     */
    public void runDatabaseAnalyzeWithRuleQueries(Path srcDir, Path resultsDir, List<String> queryPathsInContainer) throws IOException {
        if (queryPathsInContainer == null || queryPathsInContainer.isEmpty()) {
            throw new IllegalArgumentException("queryPathsInContainer is empty");
        }
        StringBuilder queryArgs = new StringBuilder();
        for (String q : queryPathsInContainer) {
            if (q == null || q.trim().isEmpty()) {
                continue;
            }
            queryArgs.append(" ").append(q.trim());
        }
        if (queryArgs.length() == 0) {
            throw new IllegalArgumentException("No valid query path for analyze");
        }

        String analyzeArgs = "database analyze " + dbDir
                + " --format=sarifv2 --output=" + resultsMount + "/issues.sarif"
                + queryArgs.toString();
        execDockerWithCodeql(analyzeArgs, srcDir, resultsDir);
    }

    private void execDockerWithCodeql(String codeqlCliArgs, Path srcDir, Path resultsDir) throws IOException {
        List<String> cmd = new ArrayList<>();
        cmd.add("docker");
        cmd.add("run");
        cmd.add("--rm");
        cmd.add("-v");
        cmd.add(srcDir.toAbsolutePath() + ":" + srcMount);
        cmd.add("-v");
        cmd.add(resultsDir.toAbsolutePath() + ":" + resultsMount);
        cmd.add("-e");
        cmd.add("CODEQL_CLI_ARGS=" + codeqlCliArgs);
        cmd.add(codeqlDockerImage);

        log.info("Executing CodeQL container: {}", String.join(" ", cmd));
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
                throw new IOException("RUNNER_EXEC_TIMEOUT: docker codeql timeout after " + timeoutSeconds
                        + "s. Output:\n" + output);
            }
            int exit = p.exitValue();
            if (exit != 0) {
                throw new IOException("CodeQL docker failed (exit=" + exit + "). Output:\n" + output);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("CodeQL docker interrupted", e);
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
        return "docker";
    }
}
