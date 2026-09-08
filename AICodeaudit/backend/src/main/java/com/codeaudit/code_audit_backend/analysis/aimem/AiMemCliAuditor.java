package com.codeaudit.code_audit_backend.analysis.aimem;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.codeaudit.code_audit_backend.analysis.UnifiedFinding;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

@Component
@RequiredArgsConstructor
@Slf4j
public class AiMemCliAuditor {

    private final AiMemEngineProperties properties;

    public boolean enabled() {
        return properties.isCliEnabled();
    }

    public List<UnifiedFinding> run(AnalysisRequest request, Path artifactPath, Path playbookFile) throws IOException {
        Path outFile = Files.createTempFile("ai-mem-engine-", ".json");
        try {
            List<String> command = buildCommand(request, artifactPath, playbookFile, outFile);
            log.info("AI_MEM CLI 启动 command={} timeout={}s", command, properties.getCliTimeoutSeconds());
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            if (artifactPath != null && Files.isDirectory(artifactPath)) {
                builder.directory(artifactPath.toFile());
            }
            Process process = builder.start();
            boolean finished = process.waitFor(properties.getCliTimeoutSeconds(), TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                throw new IOException("AI 技能引擎 CLI 超时");
            }
            int exit = process.exitValue();
            String stdout = readStream(process);
            if (exit != 0) {
                throw new IOException("AI 技能引擎 CLI 退出码 " + exit + ": " + trim(stdout, 800));
            }
            String payload = Files.exists(outFile) ? new String(Files.readAllBytes(outFile), StandardCharsets.UTF_8) : stdout;
            return AiMemFindingParser.parse(payload, properties.getMaxFindings());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("AI 技能引擎 CLI 被中断", e);
        } finally {
            Files.deleteIfExists(outFile);
        }
    }

    private List<String> buildCommand(AnalysisRequest request, Path artifactPath, Path playbookFile, Path outFile) {
        String command = properties.getCliCommand();
        if (command.contains(" ") || command.contains(";") || command.contains("|") || command.contains("&")) {
            throw new IllegalArgumentException("analysis.ai-mem.cli.command 只能是单个可执行文件，禁止 shell 拼接");
        }
        String rendered = properties.getCliArgTemplate()
                .replace("{project}", safe(request.getProjectId() == null ? "project" : String.valueOf(request.getProjectId())))
                .replace("{target}", artifactPath.toAbsolutePath().toString())
                .replace("{out}", outFile.toAbsolutePath().toString())
                .replace("{playbook}", playbookFile == null ? "" : playbookFile.toAbsolutePath().toString());
        List<String> args = new ArrayList<String>();
        args.add(command);
        if (StringUtils.hasText(rendered)) {
            for (String part : rendered.trim().split("\\s+")) {
                if (StringUtils.hasText(part)) {
                    args.add(part);
                }
            }
        }
        return args;
    }

    private static String readStream(Process process) throws IOException {
        byte[] bytes = new byte[4096];
        StringBuilder text = new StringBuilder();
        int read;
        int total = 0;
        while ((read = process.getInputStream().read(bytes)) >= 0) {
            total += read;
            if (total > 256 * 1024) {
                break;
            }
            text.append(new String(bytes, 0, read, StandardCharsets.UTF_8));
        }
        return text.toString();
    }

    private static String safe(String value) {
        return value.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private static String trim(String value, int max) {
        if (value == null) {
            return "";
        }
        String compact = value.replace('\n', ' ').trim();
        return compact.length() <= max ? compact : compact.substring(0, max);
    }
}
