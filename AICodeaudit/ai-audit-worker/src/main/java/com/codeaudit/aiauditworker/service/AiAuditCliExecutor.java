package com.codeaudit.aiauditworker.service;

import com.codeaudit.aiauditworker.model.AiAuditRunRequest;
import com.codeaudit.aiauditworker.model.AiAuditRunResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * CLI 执行器（backend AiMemCliAuditor 的 ProcessBuilder 逻辑平移，方案 S4-4a）。
 * 约束原样保留：cliCommand 只能是单个可执行文件（禁 shell 元字符）；
 * {out} 由 worker 落临时文件，CLI 写入 findings JSON；中断即 destroyForcibly。
 */
@Service
public class AiAuditCliExecutor {

    private static final Logger log = LoggerFactory.getLogger(AiAuditCliExecutor.class);
    private static final int STDOUT_READ_CAP_BYTES = 256 * 1024;
    private static final int STDOUT_TRANSPORT_CAP_CHARS = 8 * 1024;

    private final int defaultTimeoutSeconds;
    private final int maxTimeoutSeconds;

    public AiAuditCliExecutor(
            @Value("${ai-audit-worker.default-timeout-seconds:1800}") int defaultTimeoutSeconds,
            @Value("${ai-audit-worker.max-timeout-seconds:7200}") int maxTimeoutSeconds) {
        this.defaultTimeoutSeconds = defaultTimeoutSeconds;
        this.maxTimeoutSeconds = maxTimeoutSeconds;
    }

    public AiAuditRunResult execute(AiAuditRunRequest request) {
        long started = System.currentTimeMillis();
        Path outFile = null;
        Path playbookFile = null;
        Process process = null;
        try {
            outFile = Files.createTempFile("ai-audit-out-", ".json");
            if (StringUtils.hasText(request.playbookContent())) {
                playbookFile = Files.createTempFile("ai-audit-playbook-", ".md");
                Files.write(playbookFile, request.playbookContent().getBytes(StandardCharsets.UTF_8));
            }
            List<String> command = buildCommand(request, outFile, playbookFile);
            int timeout = clampTimeout(request.timeoutSeconds());
            log.info("ai-audit CLI 启动 runId={} timeout={}s command={}",
                    request.analysisRunId(), timeout, command);
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            Path artifact = Paths.get(request.artifactPath());
            if (Files.isDirectory(artifact)) {
                builder.directory(artifact.toFile());
            }
            process = builder.start();
            boolean finished = process.waitFor(timeout, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return result(request, "TIMEOUT", null, "", null, true,
                        System.currentTimeMillis() - started);
            }
            int exit = process.exitValue();
            String stdout = readStream(process);
            if (exit != 0) {
                return result(request, "FAILED", exit, trim(stdout), null, false,
                        System.currentTimeMillis() - started);
            }
            String payload = Files.exists(outFile)
                    ? Files.readString(outFile, StandardCharsets.UTF_8)
                    : stdout;
            return result(request, "COMPLETED", exit, trim(stdout), payload, false,
                    System.currentTimeMillis() - started);
        } catch (InterruptedException interrupted) {
            // 取消/停机传播：中断等待必须强杀子进程
            if (process != null) {
                process.destroyForcibly();
            }
            Thread.currentThread().interrupt();
            return result(request, "CANCELLED", null, "", null, false,
                    System.currentTimeMillis() - started);
        } catch (Exception error) {
            log.warn("ai-audit CLI 执行失败 runId={} reason={}", request.analysisRunId(), error.getMessage());
            return result(request, "FAILED", null, trim(error.getMessage()), null, false,
                    System.currentTimeMillis() - started);
        } finally {
            deleteQuietly(outFile);
            deleteQuietly(playbookFile);
        }
    }

    public List<String> buildCommand(AiAuditRunRequest request, Path outFile, Path playbookFile) {
        String command = request.cliCommand() == null ? "" : request.cliCommand().trim();
        if (command.isEmpty() || command.contains(" ") || command.contains(";")
                || command.contains("|") || command.contains("&")) {
            throw new IllegalArgumentException("cliCommand 只能是单个可执行文件，禁止 shell 拼接");
        }
        List<String> argv = new ArrayList<>();
        argv.add(command);
        for (String template : request.cliArgs()) {
            if (template == null) {
                continue;
            }
            String rendered = template
                    .replace("{project}", safe(request.projectId() == null ? "project" : String.valueOf(request.projectId())))
                    .replace("{target}", Paths.get(request.artifactPath()).toAbsolutePath().toString())
                    .replace("{out}", outFile.toAbsolutePath().toString())
                    .replace("{playbook}", playbookFile == null ? "" : playbookFile.toAbsolutePath().toString());
            if (StringUtils.hasText(rendered)) {
                argv.add(rendered);
            }
        }
        return argv;
    }

    int clampTimeout(Integer configured) {
        int value = configured != null && configured > 0 ? configured : defaultTimeoutSeconds;
        return Math.max(30, Math.min(value, maxTimeoutSeconds));
    }

    private static AiAuditRunResult result(AiAuditRunRequest request, String state, Integer exitCode,
                                           String stdout, String payload, boolean timedOut, long durationMs) {
        return new AiAuditRunResult(request.analysisRunId(), state, exitCode, stdout,
                payload, timedOut, durationMs, AiAuditRunResult.ANALYZER_VERSION);
    }

    private static String readStream(Process process) throws IOException {
        byte[] buffer = new byte[4096];
        StringBuilder text = new StringBuilder();
        int read;
        int total = 0;
        while ((read = process.getInputStream().read(buffer)) >= 0) {
            total += read;
            if (total > STDOUT_READ_CAP_BYTES) {
                break;
            }
            text.append(new String(buffer, 0, read, StandardCharsets.UTF_8));
        }
        return text.toString();
    }

    private static String safe(String value) {
        return value.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private static String trim(String value) {
        if (value == null) {
            return "";
        }
        String compact = value.replace('\n', ' ').trim();
        return compact.length() <= STDOUT_TRANSPORT_CAP_CHARS
                ? compact
                : compact.substring(0, STDOUT_TRANSPORT_CAP_CHARS);
    }

    private static void deleteQuietly(Path path) {
        if (path != null) {
            try {
                Files.deleteIfExists(path);
            } catch (Exception ignored) {
            }
        }
    }
}
