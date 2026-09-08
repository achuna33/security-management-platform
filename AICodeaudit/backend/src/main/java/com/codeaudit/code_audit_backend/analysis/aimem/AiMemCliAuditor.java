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

    public List<UnifiedFinding> run(AnalysisRequest request, Path artifactPath, Path playbookFile,
                                    AiMemRunContext runContext) throws IOException {
        Path outFile = Files.createTempFile("ai-mem-engine-", ".json");
        Process process = null;
        try {
            runContext.checkAbort();
            List<String> command = buildCommand(request, artifactPath, playbookFile, outFile);
            log.info("AI_MEM CLI 启动 command={} timeout={}s", command, properties.getCliTimeoutSeconds());
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            if (artifactPath != null && Files.isDirectory(artifactPath)) {
                builder.directory(artifactPath.toFile());
            }
            process = builder.start();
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
            // 取消/停机传播：中断等待必须强杀子进程，避免遗留孤儿进程（方案 S1-4）
            if (process != null) {
                process.destroyForcibly();
            }
            Thread.currentThread().interrupt();
            throw new IOException("AI 技能引擎 CLI 被中断", e);
        } finally {
            Files.deleteIfExists(outFile);
        }
    }

    List<String> buildCommand(AnalysisRequest request, Path artifactPath, Path playbookFile, Path outFile) {
        String command = properties.getCliCommand();
        if (command.contains(" ") || command.contains(";") || command.contains("|") || command.contains("&")) {
            throw new IllegalArgumentException("analysis.ai-mem.cli.command 只能是单个可执行文件，禁止 shell 拼接");
        }
        List<String> args = new ArrayList<String>();
        args.add(command);
        args.addAll(renderArgs(request, artifactPath, playbookFile, outFile));
        return args;
    }

    /**
     * 参数渲染（方案 S1-5）：优先 JSON 数组配置 analysis.ai-mem.cli.args（每元素恰好一个参数，
     * 彻底消除路径含空格断词）；未配置时回落旧 arg-template 空白 split 并告警（保留一个版本的兼容）。
     */
    private List<String> renderArgs(AnalysisRequest request, Path artifactPath, Path playbookFile, Path outFile) {
        List<String> raw = parseJsonArrayArgs(properties.getCliArgs());
        if (raw == null || raw.isEmpty()) {
            warnTemplateFallbackOnce();
            raw = new ArrayList<String>();
            String rendered = properties.getCliArgTemplate()
                    .replace("{project}", safe(request.getProjectId() == null ? "project" : String.valueOf(request.getProjectId())))
                    .replace("{target}", artifactPath.toAbsolutePath().toString())
                    .replace("{out}", outFile.toAbsolutePath().toString())
                    .replace("{playbook}", playbookFile == null ? "" : playbookFile.toAbsolutePath().toString());
            if (StringUtils.hasText(rendered)) {
                for (String part : rendered.trim().split("\\s+")) {
                    if (StringUtils.hasText(part)) {
                        raw.add(part);
                    }
                }
            }
            return raw;
        }
        List<String> renderedArgs = new ArrayList<String>();
        for (String template : raw) {
            if (template == null) {
                continue;
            }
            String rendered = template
                    .replace("{project}", safe(request.getProjectId() == null ? "project" : String.valueOf(request.getProjectId())))
                    .replace("{target}", artifactPath.toAbsolutePath().toString())
                    .replace("{out}", outFile.toAbsolutePath().toString())
                    .replace("{playbook}", playbookFile == null ? "" : playbookFile.toAbsolutePath().toString());
            if (StringUtils.hasText(rendered)) {
                renderedArgs.add(rendered);
            }
        }
        return renderedArgs;
    }

    /** 解析 cli.args JSON 数组；空或非法返回 null（回落旧模板）。 */
    static List<String> parseJsonArrayArgs(String config) {
        if (!StringUtils.hasText(config)) {
            return null;
        }
        try {
            com.alibaba.fastjson2.JSONArray array = com.alibaba.fastjson2.JSONArray.parseArray(config);
            List<String> values = new ArrayList<String>();
            for (int i = 0; i < array.size(); i++) {
                String value = array.getString(i);
                if (StringUtils.hasText(value)) {
                    values.add(value.trim());
                }
            }
            return values;
        } catch (Exception e) {
            return null;
        }
    }

    private static void warnTemplateFallbackOnce() {
        if (TEMPLATE_FALLBACK_WARNED.compareAndSet(false, true)) {
            log.warn("analysis.ai-mem.cli.args 未配置或非法，回落旧版 arg-template 空白 split——"
                    + "路径含空格会断词，请尽快迁移为 JSON 数组配置（保留一个版本的兼容）");
        }
    }

    private static final java.util.concurrent.atomic.AtomicBoolean TEMPLATE_FALLBACK_WARNED =
            new java.util.concurrent.atomic.AtomicBoolean(false);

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
