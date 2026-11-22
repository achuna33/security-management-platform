package com.codeaudit.code_audit_backend.audit.ai.evidence;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

final class AuditPythonAstRunner {
    static final String VERSION = "python-isolated-ast-subprocess/1";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    static Map<String, Object> parse(String resourceName, String version, Map<String, Object> packet, Set<String> statuses) {
        return parse(resourceName, null, version, packet, statuses);
    }

    static Map<String, Object> parseWithInitializationBase(String resourceName, String version, Map<String, Object> packet, Set<String> statuses) {
        return parse(resourceName, "/audit/python_initialization_ast.py", version, packet, statuses);
    }

    private static Map<String, Object> parse(String resourceName, String baseResourceName, String version, Map<String, Object> packet, Set<String> statuses) {
        Map<String, Object> failure = new TreeMap<String, Object>(); failure.put("version", version);
        failure.put("status", "UNRESOLVED"); failure.put("reasonCode", "AST_RUNTIME_UNAVAILABLE_OR_FAILED");
        ExecutorService exchange = Executors.newSingleThreadExecutor(task -> {
            Thread thread = new Thread(task, "audit-python-ast-io"); thread.setDaemon(true); return thread;
        });
        Process process = null;
        try (InputStream resource = AuditPythonAstRunner.class.getResourceAsStream(resourceName)) {
            if (resource == null) return failure;
            String script = new String(read(resource, "/audit/python_authorization_core_ast.py".equals(resourceName) ? 49152 : 32768), StandardCharsets.UTF_8);
            if (baseResourceName != null) {
                try (InputStream base = AuditPythonAstRunner.class.getResourceAsStream(baseResourceName)) {
                    if (base == null) return failure;
                    script = "__audit_base = {'__name__': 'frozen_initialization_base'}\nexec("
                            + MAPPER.writeValueAsString(new String(read(base, 32768), StandardCharsets.UTF_8)) + ", __audit_base)\n" + script;
                }
            }
            byte[] input = MAPPER.writeValueAsBytes(packet);
            if (input.length > 512 * 1024) { failure.put("reasonCode", "AST_INPUT_LIMIT"); return failure; }
            ProcessBuilder builder = new ProcessBuilder("python3", "-I", "-S", "-B", "-X", "utf8", "-c", script);
            builder.directory(new File(System.getProperty("java.io.tmpdir"))); builder.redirectErrorStream(true);
            process = builder.start(); final Process running = process;
            Future<byte[]> response = exchange.submit(() -> {
                try (OutputStream output = running.getOutputStream()) { output.write(input); }
                return read(running.getInputStream(), 262144);
            });
            byte[] bytes = response.get(3, TimeUnit.SECONDS);
            if (!process.waitFor(1, TimeUnit.SECONDS) || process.exitValue() != 0) return failure;
            Map<String, Object> parsed = MAPPER.readValue(bytes, Map.class);
            if (!version.equals(parsed.get("version")) || !statuses.contains(parsed.get("status"))) return failure;
            parsed.put("scriptSha256", SourceEvidenceBundle.sha256(script.getBytes(StandardCharsets.UTF_8)));
            return parsed;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt(); failure.put("reasonCode", "AST_INTERRUPTED"); return failure;
        } catch (TimeoutException timedOut) {
            failure.put("reasonCode", "AST_RUNTIME_TIMEOUT"); return failure;
        } catch (IOException | ExecutionException | RuntimeException unavailable) {
            return failure;
        } finally {
            if (process != null) process.destroyForcibly();
            exchange.shutdownNow();
        }
    }

    private static byte[] read(InputStream input, int maximum) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream(); byte[] buffer = new byte[4096]; int count;
        while ((count = input.read(buffer)) != -1) {
            if (output.size() + count > maximum) throw new IOException("AST_IO_LIMIT");
            output.write(buffer, 0, count);
        }
        return output.toByteArray();
    }
}
