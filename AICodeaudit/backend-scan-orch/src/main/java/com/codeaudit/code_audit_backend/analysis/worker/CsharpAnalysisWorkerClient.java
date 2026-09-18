package com.codeaudit.code_audit_backend.analysis.worker;

import com.codeaudit.code_audit_backend.analysis.AnalysisRequest;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestTemplate;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Component
@RequiredArgsConstructor
@Slf4j
public class CsharpAnalysisWorkerClient {

    private static final String RUNS_PATH = "/worker/v1/analysis-runs";

    private final CsharpWorkerProperties properties;
    private final ObjectMapper objectMapper;
    private volatile RestTemplate remoteRestTemplate;

    public boolean localAvailable() {
        return properties.localAvailable();
    }

    public boolean remoteAvailable() {
        return properties.remoteAvailable();
    }

    public Map<String, Object> analyze(Path projectDirectory, AnalysisRequest request) throws IOException {
        if (!localAvailable()) {
            throw new IllegalStateException("C# Worker is not enabled or scriptPath is empty");
        }
        Path output = Files.createTempFile("csharp-facts-", ".json");
        List<String> command = buildCliCommand(projectDirectory, output, request);
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        Process process = pb.start();
        ByteArrayOutputStream sink = new ByteArrayOutputStream();
        try (InputStream in = process.getInputStream()) {
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) >= 0) {
                sink.write(buf, 0, n);
            }
        }
        try {
            if (!process.waitFor(Math.max(1, properties.getTimeoutSeconds()), TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IOException("CSHARP worker timed out");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("CSHARP worker interrupted", e);
        }
        int code = process.exitValue();
        if (code != 0) {
            throw new IOException("CSHARP worker exit " + code + ": " + sink.toString(StandardCharsets.UTF_8.name()));
        }
        byte[] json = Files.readAllBytes(output);
        Files.deleteIfExists(output);
        return objectMapper.readValue(json, new TypeReference<Map<String, Object>>() { });
    }

    List<String> buildCliCommand(Path projectDirectory, Path output, AnalysisRequest request) {
        List<String> command = new ArrayList<String>();
        String resolvedCommand = CsharpDotnetLocator.resolve(properties.getCommand());
        command.add(resolvedCommand);
        String scriptPath = properties.getScriptPath();
        boolean usesDotnet = resolvedCommand.toLowerCase().contains("dotnet");
        if (usesDotnet
                && scriptPath != null
                && scriptPath.toLowerCase().endsWith(".csproj")) {
            command.add("run");
            command.add("--project");
            command.add(scriptPath);
            command.add("--");
            command.add("analyze");
        } else {
            command.add(scriptPath);
            command.add("analyze");
        }
        command.add("--project");
        command.add(projectDirectory.toAbsolutePath().toString());
        command.add("--output");
        command.add(output.toAbsolutePath().toString());
        String framework = properties.getFramework();
        if (request != null && request.getAnalyzerOptions() != null
                && request.getAnalyzerOptions().get("framework") != null) {
            framework = String.valueOf(request.getAnalyzerOptions().get("framework"));
        }
        if (StringUtils.hasText(framework)) {
            command.add("--framework");
            command.add(framework);
        }
        if (request != null && request.getRuleCodes() != null && !request.getRuleCodes().isEmpty()) {
            command.add("--rule-codes");
            StringBuilder joined = new StringBuilder();
            for (int i = 0; i < request.getRuleCodes().size(); i++) {
                if (i > 0) {
                    joined.append(',');
                }
                joined.append(request.getRuleCodes().get(i));
            }
            command.add(joined.toString());
        }
        return command;
    }

    public Map<String, Object> analyzeRemote(AnalysisRequest request, Path artifactPath) throws IOException {
        assertRemoteConfigured();
        HttpHeaders headers = headers();
        java.util.LinkedHashMap<String, Object> body = new java.util.LinkedHashMap<String, Object>();
        body.put("engine", "CSHARP_SAST");
        body.put("analysisRunId", sanitizeRunId(request.getAnalysisRunId()));
        body.put("artifactPath", artifactPath.toAbsolutePath().toString());
        if (request.getRuleCodes() != null && !request.getRuleCodes().isEmpty()) {
            body.put("ruleCodes", request.getRuleCodes());
        }
        if (request.getChangedFiles() != null) {
            body.put("changedFiles", request.getChangedFiles());
        }
        if (request.getCandidateSinkMethods() != null && !request.getCandidateSinkMethods().isEmpty()) {
            body.put("candidateSinkMethods", request.getCandidateSinkMethods());
        }
        if (request.getMaxCallDepth() != null) {
            body.put("maxCallDepth", request.getMaxCallDepth());
        }
        if (request.getAnalyzerOptions() != null) {
            body.put("analyzerOptions", request.getAnalyzerOptions());
        }
        ResponseEntity<Map<String, Object>> submitted = remoteRestTemplate().exchange(
                properties.normalizedEndpoint() + RUNS_PATH,
                HttpMethod.POST,
                new HttpEntity<Map<String, Object>>(body, headers),
                new ParameterizedTypeReference<Map<String, Object>>() { });
        Map<String, Object> handle = submitted.getBody();
        if (handle == null || handle.get("analysisRunId") == null) {
            throw new IOException("CSHARP worker did not return analysisRunId");
        }
        String runId = String.valueOf(handle.get("analysisRunId"));
        long deadline = System.currentTimeMillis() + Math.max(1, properties.getHttpPollTimeoutSeconds()) * 1000L;
        while (System.currentTimeMillis() <= deadline) {
            ResponseEntity<Map<String, Object>> statusResp = remoteRestTemplate().exchange(
                    properties.normalizedEndpoint() + RUNS_PATH + "/" + runId,
                    HttpMethod.GET,
                    new HttpEntity<Void>(null, headers),
                    new ParameterizedTypeReference<Map<String, Object>>() { });
            Map<String, Object> status = statusResp.getBody();
            String state = status == null ? null : String.valueOf(status.get("state"));
            if ("COMPLETED".equals(state)) {
                ResponseEntity<Map<String, Object>> resultResp = remoteRestTemplate().exchange(
                        properties.normalizedEndpoint() + RUNS_PATH + "/" + runId + "/result",
                        HttpMethod.GET,
                        new HttpEntity<Void>(null, headers),
                        new ParameterizedTypeReference<Map<String, Object>>() { });
                return resultResp.getBody();
            }
            if ("FAILED".equals(state) || "CANCELLED".equals(state) || "TIMEOUT".equals(state)) {
                throw new IOException("CSHARP worker " + state);
            }
            try {
                Thread.sleep(Math.max(100, properties.getHttpPollIntervalMillis()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("poll interrupted", e);
            }
        }
        throw new IOException("CSHARP worker poll timeout");
    }

    static String sanitizeRunId(String raw) {
        return raw == null ? null : raw.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    private void assertRemoteConfigured() {
        if (!remoteAvailable()) {
            throw new IllegalStateException("CSHARP HTTP worker is not configured");
        }
    }

    private HttpHeaders headers() {
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        if (StringUtils.hasText(properties.getHttpToken())) {
            headers.set(properties.getHttpAuthHeaderName(), properties.getHttpToken());
        }
        return headers;
    }

    private RestTemplate remoteRestTemplate() {
        if (remoteRestTemplate == null) {
            SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
            factory.setConnectTimeout(properties.getHttpConnectTimeoutMillis());
            factory.setReadTimeout(properties.getHttpReadTimeoutMillis());
            remoteRestTemplate = new RestTemplate(factory);
        }
        return remoteRestTemplate;
    }
}
