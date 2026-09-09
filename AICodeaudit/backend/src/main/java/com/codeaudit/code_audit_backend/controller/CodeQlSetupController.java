package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResponses;

import com.codeaudit.code_audit_backend.dto.CodeQlInstallRequest;
import com.codeaudit.code_audit_backend.utils.CodeQlBundleResolver;
import com.codeaudit.code_audit_backend.utils.CodeQlBundleResolver.PlatformKind;
import com.codeaudit.code_audit_backend.utils.RepoRootResolver;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * CodeQL CLI 安装与状态（高危：仅建议在受信环境使用；后续可接管理员角色）。
 */
@RestController
@RequestMapping("/api/system/codeql")
@Slf4j
public class CodeQlSetupController {

    @Value("${codeql.runner.mode:docker}")
    private String runnerMode;

    @Value("${codeql.cli.path:${user.dir}/../tools/codeql/codeql}")
    private String codeqlCliPath;

    @Value("${codeql.install.zip-path:${user.dir}/../third-party/codeql-cli.zip}")
    private String defaultInstallZipPath;

    @Value("${codeql.install.script-path:${user.dir}/../scripts/install-codeql.sh}")
    private String installScriptPath;

    private static final long CLI_VERSION_TIMEOUT_SEC = 30L;
    private static final long DOCKER_PROBE_TIMEOUT_SEC = 15L;
    private static final long INSTALL_TIMEOUT_MIN = 20L;

    @GetMapping("/status")
    public ResponseEntity<Map<String, Object>> status() throws IOException {
        Map<String, Object> body = new HashMap<>();
        Path repoRoot = RepoRootResolver.resolveRepoRoot();
        Path thirdPartyDir = repoRoot.resolve("third-party");
        PlatformKind platformKind = CodeQlBundleResolver.detectPlatform();
        List<String> candidates = new ArrayList<>(CodeQlBundleResolver.candidateZipNames(platformKind));

        body.put("jvmOsName", System.getProperty("os.name", ""));
        body.put("jvmOsArch", System.getProperty("os.arch", ""));
        body.put("detectedPlatform", platformKind.name());
        body.put("detectedPlatformLabel", CodeQlBundleResolver.platformDescription(platformKind));
        body.put("candidateZipFiles", candidates);
        body.put("thirdPartyDir", thirdPartyDir.toString());

        Path matchedBundle = CodeQlBundleResolver.findExistingBundle(thirdPartyDir, platformKind);
        body.put("matchedBundleZip", matchedBundle != null ? matchedBundle.toString() : null);

        Path expectedTools = repoRoot.resolve("tools").resolve("codeql").resolve("codeql");
        body.put("runnerMode", runnerMode);
        body.put("configuredCliPath", codeqlCliPath);
        body.put("expectedToolsPath", expectedTools.toString());
        body.put("repoRoot", repoRoot.toString());
        body.put("localModeHint", "使用本机 CLI 时请在 application.properties 设置 codeql.runner.mode=local");

        Path cli = Paths.get(codeqlCliPath).normalize();
        boolean exists = Files.isRegularFile(cli);
        if (exists) {
            try {
                exists = Files.isExecutable(cli);
            } catch (Exception ignored) {
                exists = true;
            }
        }
        body.put("cliExists", exists);

        if (exists) {
            try {
                ProcessResult pr = runProcessWithTimeout(
                        new ProcessBuilder(cli.toString(), "version"),
                        CLI_VERSION_TIMEOUT_SEC, TimeUnit.SECONDS);
                if (pr.exitCode == 0) {
                    body.put("cliVersion", pr.output != null ? pr.output.trim() : "");
                    body.put("cliVersionError", null);
                } else {
                    body.put("cliVersion", null);
                    body.put("cliVersionError", "exit=" + pr.exitCode + "\n" + pr.output);
                }
            } catch (Exception e) {
                body.put("cliVersion", null);
                body.put("cliVersionError", e.getMessage());
            }
        } else {
            body.put("cliVersion", null);
            body.put("cliVersionError", "CLI 文件不存在");
        }

        try {
            ProcessResult pr = runProcessWithTimeout(
                    new ProcessBuilder("docker", "version"),
                    DOCKER_PROBE_TIMEOUT_SEC, TimeUnit.SECONDS);
            body.put("dockerAvailable", pr.exitCode == 0);
            body.put("dockerProbeError", pr.exitCode == 0 ? null : ("exit=" + pr.exitCode + "\n" + pr.output));
            String dockerOut = pr.output != null ? pr.output : "";
            if (dockerOut.length() > 500) {
                body.put("dockerVersionSnippet", dockerOut.substring(0, 500) + "...");
            } else {
                body.put("dockerVersionSnippet", dockerOut);
            }
        } catch (Exception e) {
            body.put("dockerAvailable", false);
            body.put("dockerProbeError", e.getMessage());
            body.put("dockerVersionSnippet", null);
        }

        return ResponseEntity.ok(body);
    }

    @PostMapping("/install")
    public ResponseEntity<Map<String, Object>> install(@RequestBody(required = false) CodeQlInstallRequest request)
            throws IOException {
        Map<String, Object> response = new HashMap<>();
        Path repoRoot = RepoRootResolver.resolveRepoRoot();
        Path thirdPartyDir = repoRoot.resolve("third-party");
        PlatformKind platformKind = CodeQlBundleResolver.detectPlatform();

        String zipRaw = request != null ? request.getZipPath() : null;
        Path zipPath;
        if (zipRaw != null && !zipRaw.trim().isEmpty()) {
            Path p = Paths.get(zipRaw.trim());
            if (p.isAbsolute()) {
                zipPath = p.normalize();
            } else {
                zipPath = repoRoot.resolve(p).normalize();
            }
        } else {
            Path explicit = Paths.get(defaultInstallZipPath).normalize();
            if (!explicit.isAbsolute()) {
                explicit = repoRoot.resolve(explicit).normalize();
            }
            if (Files.isRegularFile(explicit)) {
                zipPath = explicit;
                log.info("CodeQL install: using configured zip path {}", zipPath);
            } else {
                Path auto = CodeQlBundleResolver.findExistingBundle(thirdPartyDir, platformKind);
                if (auto != null) {
                    zipPath = auto;
                    log.info("CodeQL install: auto-selected bundle for {}: {}", platformKind, zipPath);
                } else {
                    zipPath = explicit;
                }
            }
        }

        if (!Files.isRegularFile(zipPath)) {
            String message = "未找到可用的 CodeQL CLI zip。当前平台: "
                    + CodeQlBundleResolver.platformDescription(platformKind)
                    + "。请将对应官方包放入 " + thirdPartyDir
                    + "，文件名建议为: " + CodeQlBundleResolver.candidateZipNames(platformKind).get(0)
                    + "（或保留通用名 codeql-cli.zip），详见文档。";
            Map<String, Object> details = new HashMap<>();
            details.put("log", "");
            details.put("detectedPlatform", platformKind.name());
            details.put("candidateZipFiles", CodeQlBundleResolver.candidateZipNames(platformKind));
            return ResponseEntity.status(ErrorCode.BAD_REQUEST.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.BAD_REQUEST, message, details));
        }

        Path scriptPath = Paths.get(installScriptPath).normalize();
        if (!scriptPath.isAbsolute()) {
            scriptPath = repoRoot.resolve(scriptPath).normalize();
        }
        if (!Files.isRegularFile(scriptPath)) {
            Map<String, Object> details = new HashMap<>();
            details.put("log", "");
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "安装脚本不存在: " + scriptPath, details));
        }

        ProcessBuilder pb = new ProcessBuilder("/bin/bash", scriptPath.toString());
        pb.environment().put("CODEQL_ZIP", zipPath.toString());
        pb.redirectErrorStream(true);

        try {
            Process p = pb.start();
            ProcessResult pr = runProcessWithTimeout(p, INSTALL_TIMEOUT_MIN, TimeUnit.MINUTES);
            response.put("success", pr.exitCode == 0);
            response.put("message", pr.exitCode == 0 ? "安装完成" : "安装失败，退出码 " + pr.exitCode);
            response.put("log", pr.output != null ? pr.output : "");
            response.put("exitCode", pr.exitCode);
            response.put("zipPath", zipPath.toString());
            response.put("scriptPath", scriptPath.toString());
            if (pr.exitCode == 0) {
                return ResponseEntity.ok(response);
            }
            Map<String, Object> details = new HashMap<>();
            details.put("log", pr.output != null ? pr.output : "");
            details.put("exitCode", pr.exitCode);
            details.put("zipPath", zipPath.toString());
            details.put("scriptPath", scriptPath.toString());
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "安装失败，退出码 " + pr.exitCode, details));
        } catch (Exception e) {
            log.error("CodeQL install failed", e);
            Map<String, Object> details = new HashMap<>();
            details.put("log", "");
            return ResponseEntity.status(ErrorCode.INTERNAL_ERROR.getHttpStatus())
                    .body(ErrorResponses.toHttpBody(ErrorCode.INTERNAL_ERROR,
                            "执行安装失败: " + e.getMessage(), details));
        }
    }

    private static final class ProcessResult {
        private final int exitCode;
        private final String output;

        private ProcessResult(int exitCode, String output) {
            this.exitCode = exitCode;
            this.output = output;
        }
    }

    private static ProcessResult runProcessWithTimeout(ProcessBuilder pb, long timeout, TimeUnit unit)
            throws IOException, InterruptedException, ExecutionException, TimeoutException {
        pb.redirectErrorStream(true);
        Process p = pb.start();
        return runProcessWithTimeout(p, timeout, unit);
    }

    /**
     * 并行等待进程结束并读取合并后的 stdout/stderr，避免阻塞与 Java 8 无 {@code waitFor(timeout)} 问题。
     */
    private static ProcessResult runProcessWithTimeout(Process p, long timeout, TimeUnit unit)
            throws IOException, InterruptedException, ExecutionException, TimeoutException {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<String> readFuture = pool.submit(() -> readStreamFully(p.getInputStream()));
            Future<Integer> waitFuture = pool.submit(() -> p.waitFor());
            int code = waitFuture.get(timeout, unit);
            String output = readFuture.get(timeout, unit);
            return new ProcessResult(code, output);
        } catch (TimeoutException e) {
            p.destroyForcibly();
            throw e;
        } finally {
            pool.shutdownNow();
        }
    }

    private static String readStreamFully(InputStream is) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        byte[] b = new byte[8192];
        int n;
        while ((n = is.read(b)) >= 0) {
            buf.write(b, 0, n);
        }
        return new String(buf.toByteArray(), StandardCharsets.UTF_8);
    }
}
