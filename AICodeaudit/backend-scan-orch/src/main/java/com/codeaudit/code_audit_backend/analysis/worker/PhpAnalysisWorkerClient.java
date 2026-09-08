package com.codeaudit.code_audit_backend.analysis.worker;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Component
@RequiredArgsConstructor
public class PhpAnalysisWorkerClient {

    private final PhpWorkerProperties properties;
    private final ObjectMapper objectMapper;

    public boolean localAvailable() {
        return properties.localAvailable();
    }

    public Map<String, Object> analyze(Path projectDirectory, String framework) throws IOException {
        if (!localAvailable()) {
            throw new IllegalStateException("PHP Worker is not enabled or scriptPath is empty");
        }
        if (projectDirectory == null || !Files.isDirectory(projectDirectory)) {
            throw new IllegalArgumentException("PHP Worker requires an unpacked project directory");
        }

        Path output = Files.createTempFile("php-facts-", ".json");
        List<String> command = new ArrayList<String>();
        command.add(properties.getCommand());
        command.add(properties.getScriptPath());
        command.add("--project");
        command.add(projectDirectory.toString());
        command.add("--output");
        command.add(output.toString());
        command.add("--framework");
        command.add(StringUtils.hasText(framework) ? framework : properties.getFramework());

        ProcessBuilder builder = new ProcessBuilder(command);
        builder.redirectErrorStream(true);
        Process process = builder.start();
        boolean completed;
        try {
            completed = process.waitFor(Math.max(1, properties.getTimeoutSeconds()), TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
            throw new IOException("PHP Worker interrupted", e);
        }

        String logs = readProcessOutput(process.getInputStream());
        if (!completed) {
            process.destroyForcibly();
            throw new IOException("PHP Worker timed out after " + properties.getTimeoutSeconds() + "s");
        }
        if (process.exitValue() != 0) {
            throw new IOException("PHP Worker failed with exitCode=" + process.exitValue() + ": " + logs);
        }
        if (!Files.exists(output)) {
            throw new IOException("PHP Worker did not create facts output: " + output);
        }
        try {
            return objectMapper.readValue(
                    Files.readAllBytes(output),
                    new TypeReference<Map<String, Object>>() {
                    });
        } finally {
            Files.deleteIfExists(output);
        }
    }

    private String readProcessOutput(InputStream inputStream) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[4096];
        int read;
        while ((read = inputStream.read(buffer)) >= 0) {
            out.write(buffer, 0, read);
        }
        return new String(out.toByteArray(), java.nio.charset.StandardCharsets.UTF_8);
    }
}
