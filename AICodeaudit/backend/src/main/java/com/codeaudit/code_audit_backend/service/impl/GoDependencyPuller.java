package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

/**
 * Go 依赖拉取器：go.mod → go mod vendor 到包内 vendor/。
 * GOPROXY 决策：平台设置 Nexus Go 仓库（,direct）→ dependency-fetch.go.proxy → Go 默认。
 * Nexus Basic Auth 通过临时 _netrc（env NETRC）注入。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class GoDependencyPuller implements DependencyPuller {

    private final ScaRuntimeConfig scaRuntimeConfig;

    @Value("${dependency-fetch.go.binary:go}")
    private String goBinary;

    @Value("${dependency-fetch.go.proxy:}")
    private String configuredProxy;

    @Value("${dependency-fetch.timeout-seconds:1800}")
    private long timeoutSeconds;

    @Override
    public String ecosystem() {
        return "go";
    }

    @Override
    public boolean applies(Path sourceDir) {
        return sourceDir != null && Files.isRegularFile(sourceDir.resolve("go.mod"));
    }

    @Override
    public List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> pull(Path sourceDir, Path cacheRoot) {
        String goproxy = DependencyFetchRegistries.goProxy(scaRuntimeConfig, configuredProxy);
        Path netrc = writeNetrc(goproxy);
        try {
            Map<String, String> env = new HashMap<String, String>();
            if (goproxy != null) {
                env.put("GOPROXY", goproxy);
            }
            // 私服代理场景跳过 sum.golang.org 校验（本地校验仍保留）
            env.put("GOSUMDB", "off");
            if (cacheRoot != null) {
                Path goRoot = cacheRoot.resolve("go");
                env.put("GOPATH", goRoot.toString());
                env.put("GOMODCACHE", goRoot.resolve("pkg").resolve("mod").toString());
            }
            if (netrc != null) {
                env.put("NETRC", netrc.toString());
            }
            ExternalProcessRunner.Result result = ExternalProcessRunner.runCollect(
                    sourceDir, buildCommand(), env, timeoutSeconds, "Go 依赖拉取");
            if (result.exitCode == 0) {
                log.info("Go dependencies vendored under {} (goproxy={})", sourceDir,
                        goproxy != null ? goproxy : "default");
                return java.util.Collections.emptyList();
            }
            return java.util.Collections.singletonList(new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                    "go", "go mod vendor", "", ExternalProcessRunner.sanitizeOutput(result.output)));
        } catch (RuntimeException ex) {
            log.warn("Go dependency fetch aborted: {}", ex.getMessage());
            return java.util.Collections.singletonList(new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                    "go", "go", "", ex.getMessage()));
        } finally {
            deleteQuietly(netrc);
        }
    }

    java.util.List<String> buildCommand() {
        return java.util.Arrays.asList(
                StringUtils.hasText(goBinary) ? goBinary.trim() : "go",
                "mod", "vendor");
    }

    /** Nexus Basic Auth：machine {host} login {user} password {pass}。 */
    private Path writeNetrc(String goproxy) {
        if (goproxy == null || !DependencyFetchRegistries.nexusAuthConfigured(scaRuntimeConfig)) {
            return null;
        }
        String host = DependencyFetchRegistries.hostOf(goproxy);
        if (host.isEmpty()) {
            return null;
        }
        try {
            Path netrc = Files.createTempFile("dependency-fetch-netrc-", ".txt");
            String content = "machine " + host
                    + " login " + scaRuntimeConfig.getNexusUsername().trim()
                    + " password " + (scaRuntimeConfig.getNexusPassword() != null
                    ? scaRuntimeConfig.getNexusPassword() : "") + "\n";
            Files.write(netrc, content.getBytes(StandardCharsets.UTF_8));
            return netrc;
        } catch (IOException ex) {
            log.warn("Generate go netrc failed, fallback anonymous: {}", ex.getMessage());
            return null;
        }
    }

    private static void deleteQuietly(Path path) {
        if (path == null) {
            return;
        }
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignored) {
        }
    }
}
