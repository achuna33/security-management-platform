package com.codeaudit.verifier.service;

import com.alibaba.fastjson2.JSON;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.OffsetDateTime;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

@Service
public class HarnessExecutionService {

    static final String HARNESS_RESULT_FILE = "harness-result.json";

    @Value("${security-agent-verifier.harness-timeout-ms:5000}")
    private long harnessTimeoutMs;

    @Value("${security-agent-verifier.harness-max-output-bytes:65536}")
    private int harnessMaxOutputBytes;

    @Value("${security-agent-verifier.harness-allowed-executables:java,javac}")
    private String harnessAllowedExecutables;

    public HarnessOutcome run(String template,
                              Path workspace,
                              Callable<Map<String, Object>> action) {
        long timeoutMs = effectiveTimeoutMs();
        ExecutorService executor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable);
            thread.setName("security-agent-harness-" + template);
            thread.setDaemon(true);
            return thread;
        });
        String startedAt = OffsetDateTime.now().toString();
        long started = System.nanoTime();
        Map<String, Object> output = new LinkedHashMap<String, Object>();
        String status = "PASSED";
        String error = null;
        Future<Map<String, Object>> future = executor.submit(action);
        try {
            Map<String, Object> result = future.get(timeoutMs, TimeUnit.MILLISECONDS);
            if (result != null) {
                output.putAll(result);
            }
        } catch (TimeoutException timeout) {
            status = "TIMEOUT";
            error = "harness timeout";
            future.cancel(true);
        } catch (Exception failure) {
            status = "ERROR";
            error = failure.getMessage();
        } finally {
            executor.shutdownNow();
        }
        long durationMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        String completedAt = OffsetDateTime.now().toString();
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("template", template);
        snapshot.put("mode", "STATIC_PROPERTY_HARNESS");
        snapshot.put("status", status);
        snapshot.put("startedAt", startedAt);
        snapshot.put("completedAt", completedAt);
        snapshot.put("durationMs", durationMs);
        snapshot.put("timeoutMs", timeoutMs);
        snapshot.put("output", output);
        if (error != null) {
            snapshot.put("error", error);
        }
        writeSnapshot(workspace, snapshot);
        return new HarnessOutcome(template, status, durationMs, output, error);
    }

    public HarnessOutcome runProcess(String template,
                                     Path workspace,
                                     List<String> command) {
        if (command == null || command.isEmpty()) {
            return errorOutcome(template, workspace, "process command is empty");
        }
        if (!isAllowedExecutable(command.get(0))) {
            return errorOutcome(template, workspace, "process executable is not allowed");
        }
        long timeoutMs = effectiveTimeoutMs();
        String startedAt = OffsetDateTime.now().toString();
        long started = System.nanoTime();
        Map<String, Object> output = new LinkedHashMap<String, Object>();
        String status = "PASSED";
        String error = null;
        Process process = null;
        ExecutorService readerExecutor = Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable);
            thread.setName("security-agent-harness-output-" + template);
            thread.setDaemon(true);
            return thread;
        });
        try {
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.redirectErrorStream(true);
            builder.environment().clear();
            builder.environment().put("LANG", "C");
            builder.environment().put("LC_ALL", "C");
            if (workspace != null) {
                Files.createDirectories(workspace);
                builder.directory(workspace.toFile());
                builder.environment().put("HOME", workspace.toAbsolutePath().toString());
                builder.environment().put("TMPDIR", workspace.toAbsolutePath().toString());
            }
            process = builder.start();
            final Process running = process;
            Future<String> outputFuture = readerExecutor.submit(new Callable<String>() {
                @Override
                public String call() throws Exception {
                    return readOutput(running.getInputStream());
                }
            });
            boolean completed = process.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!completed) {
                status = "TIMEOUT";
                error = "process harness timeout";
                process.destroyForcibly();
            } else if (process.exitValue() != 0) {
                status = "EXIT_NONZERO";
                error = "process exited with " + process.exitValue();
            }
            output.put("command", redactedCommand(command, workspace));
            output.put("exitCode", completed ? process.exitValue() : null);
            output.put("stdout", completed ? outputFuture.get() : outputFuture.get(1, TimeUnit.SECONDS));
        } catch (TimeoutException timeout) {
            status = "TIMEOUT";
            error = "process output timeout";
            if (process != null) {
                process.destroyForcibly();
            }
        } catch (Exception failure) {
            status = "ERROR";
            error = failure.getMessage();
            if (process != null) {
                process.destroyForcibly();
            }
        } finally {
            readerExecutor.shutdownNow();
        }
        long durationMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started);
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("template", template);
        snapshot.put("mode", "PROCESS_HARNESS");
        snapshot.put("status", status);
        snapshot.put("startedAt", startedAt);
        snapshot.put("completedAt", OffsetDateTime.now().toString());
        snapshot.put("durationMs", durationMs);
        snapshot.put("timeoutMs", timeoutMs);
        snapshot.put("output", output);
        if (error != null) {
            snapshot.put("error", error);
        }
        writeSnapshot(workspace, snapshot);
        return new HarnessOutcome(template, status, durationMs, output, error);
    }

    private HarnessOutcome errorOutcome(String template, Path workspace, String error) {
        Map<String, Object> output = new LinkedHashMap<String, Object>();
        Map<String, Object> snapshot = new LinkedHashMap<String, Object>();
        snapshot.put("template", template);
        snapshot.put("mode", "PROCESS_HARNESS");
        snapshot.put("status", "ERROR");
        snapshot.put("error", error);
        snapshot.put("output", output);
        writeSnapshot(workspace, snapshot);
        return new HarnessOutcome(template, "ERROR", 0L, output, error);
    }

    private void writeSnapshot(Path workspace, Map<String, Object> snapshot) {
        if (workspace == null) {
            return;
        }
        try {
            Files.createDirectories(workspace);
            Files.write(workspace.resolve(HARNESS_RESULT_FILE),
                    JSON.toJSONString(snapshot).getBytes(StandardCharsets.UTF_8));
        } catch (Exception ignored) {
        }
    }

    private String readOutput(InputStream input) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[1024];
        int maxBytes = Math.max(1024, harnessMaxOutputBytes);
        int total = 0;
        int read;
        while ((read = input.read(buffer)) >= 0) {
            int allowed = Math.min(read, maxBytes - total);
            if (allowed > 0) {
                output.write(buffer, 0, allowed);
                total += allowed;
            }
            if (total >= maxBytes) {
                break;
            }
        }
        return output.toString(StandardCharsets.UTF_8.name());
    }

    private List<String> redactedCommand(List<String> command, Path workspace) {
        java.util.ArrayList<String> redacted = new java.util.ArrayList<String>();
        for (String item : command) {
            if (item != null && item.matches("(?i).*(token|secret|password|passwd|apikey|api-key).*")) {
                redacted.add("[REDACTED]");
            } else {
                redacted.add(redactWorkspacePath(item, workspace));
            }
        }
        return redacted;
    }

    private String redactWorkspacePath(String item, Path workspace) {
        if (!StringUtils.hasText(item) || workspace == null) {
            return item;
        }
        try {
            Path root = workspace.toAbsolutePath().normalize();
            String absoluteRoot = root.toString();
            if (item.contains(absoluteRoot)) {
                return item.replace(absoluteRoot, "[WORKSPACE]").replace('\\', '/');
            }
            Path value = Paths.get(item).toAbsolutePath().normalize();
            if (value.startsWith(root)) {
                Path relative = root.relativize(value);
                return relative.getNameCount() == 0
                        ? "[WORKSPACE]"
                        : "[WORKSPACE]/" + relative.toString().replace('\\', '/');
            }
        } catch (Exception ignored) {
        }
        return item;
    }

    private boolean isAllowedExecutable(String executable) {
        if (!StringUtils.hasText(executable)) {
            return false;
        }
        String fileName = Paths.get(executable).getFileName().toString();
        if (fileName.endsWith(".exe")) {
            fileName = fileName.substring(0, fileName.length() - 4);
        }
        String configured = StringUtils.hasText(harnessAllowedExecutables)
                ? harnessAllowedExecutables : "java,javac";
        for (String item : configured.split(",")) {
            if (fileName.equals(item.trim())) {
                return true;
            }
        }
        return false;
    }

    private long effectiveTimeoutMs() {
        return harnessTimeoutMs > 0L ? Math.max(100L, harnessTimeoutMs) : 5000L;
    }

    public static final class HarnessOutcome {
        private final String template;
        private final String status;
        private final long durationMs;
        private final Map<String, Object> output;
        private final String error;

        HarnessOutcome(String template,
                       String status,
                       long durationMs,
                       Map<String, Object> output,
                       String error) {
            this.template = template;
            this.status = status;
            this.durationMs = durationMs;
            this.output = output == null
                    ? Collections.<String, Object>emptyMap()
                    : new LinkedHashMap<String, Object>(output);
            this.error = error;
        }

        public String getTemplate() {
            return template;
        }

        public String getStatus() {
            return status;
        }

        public long getDurationMs() {
            return durationMs;
        }

        public Map<String, Object> getOutput() {
            return output;
        }

        public String getError() {
            return error;
        }
    }
}
