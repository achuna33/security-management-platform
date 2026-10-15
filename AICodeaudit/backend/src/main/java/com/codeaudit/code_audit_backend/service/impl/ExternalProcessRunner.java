package com.codeaudit.code_audit_backend.service.impl;

import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * 依赖拉取子进程执行器：输出守护线程排空（防管道死锁）、超时强杀、错误输出脱敏截断。
 * 与 Git 拉取失败同口径：非零退出/超时抛 IllegalStateException，由调用方硬失败。
 */
final class ExternalProcessRunner {

    private static final int MAX_ERROR_OUTPUT_CHARS = 1500;

    private ExternalProcessRunner() {
    }

    static void run(Path workingDir, List<String> command, Map<String, String> environment,
            long timeoutSeconds, String actionLabel) {
        Result result = runCollect(workingDir, command, environment, timeoutSeconds, actionLabel);
        if (result.exitCode != 0) {
            throw new IllegalStateException(actionLabel + "失败: " + sanitizeOutput(result.output));
        }
    }

    /** 收集型执行：非零退出不抛异常（返回 exitCode+完整输出），供尽力拉取循环解析失败明细。 */
    static Result runCollect(Path workingDir, List<String> command, Map<String, String> environment,
            long timeoutSeconds, String actionLabel) {
        ProcessBuilder processBuilder = new ProcessBuilder(command);
        if (workingDir != null) {
            processBuilder.directory(workingDir.toFile());
        }
        if (environment != null && !environment.isEmpty()) {
            processBuilder.environment().putAll(environment);
        }
        processBuilder.redirectErrorStream(true);
        Process process;
        try {
            process = processBuilder.start();
        } catch (IOException ex) {
            throw new IllegalStateException(
                    "无法执行命令（" + command.get(0) + "）：请确认运行环境已安装对应工具链，"
                            + "或已通过 dependency-fetch.*.binary 指定可执行文件路径"
                            + "；cause=" + (ex.getMessage() != null ? ex.getMessage() : ex.getClass().getSimpleName()), ex);
        }

        ByteArrayOutputStream outputBuffer = new ByteArrayOutputStream();
        Thread outputThread = new Thread(() -> {
            try {
                byte[] chunk = new byte[1024];
                int read;
                while ((read = process.getInputStream().read(chunk)) != -1) {
                    outputBuffer.write(chunk, 0, read);
                }
            } catch (IOException ignored) {
                // 进程被终止时读取中断属预期
            }
        });
        outputThread.setDaemon(true);
        outputThread.start();

        long timeout = Math.max(60L, timeoutSeconds);
        boolean finished;
        try {
            finished = process.waitFor(timeout, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                throw new IllegalStateException(actionLabel + "超时（" + timeout + "s）");
            }
            outputThread.join();
        } catch (InterruptedException e) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
            throw new IllegalStateException(actionLabel + "中断", e);
        }
        String output = new String(outputBuffer.toByteArray(), StandardCharsets.UTF_8);
        return new Result(process.exitValue(), output);
    }

    /** 收集型执行结果：exitCode + 完整输出（调用方自行解析/脱敏）。 */
    static final class Result {
        final int exitCode;
        final String output;

        Result(int exitCode, String output) {
            this.exitCode = exitCode;
            this.output = output != null ? output : "";
        }
    }

    static String sanitizeOutput(String output) {
        if (!StringUtils.hasText(output)) {
            return "未知错误";
        }
        String sanitized = output.trim()
                // 掩码 URL 内嵌凭证，防止私服带密码地址落日志
                .replaceAll("://[^\\s/@]+:[^\\s/@]+@", "://***:***@");
        if (sanitized.length() > MAX_ERROR_OUTPUT_CHARS) {
            // 构建工具（Maven/npm 等）的关键错误通常在输出末尾，保留尾部
            return "…（前文截断）" + sanitized.substring(sanitized.length() - MAX_ERROR_OUTPUT_CHARS);
        }
        return sanitized;
    }
}
