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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * npm 依赖拉取器：package.json → npm install（生产依赖）到包内 node_modules。
 * registry 决策：平台设置 Nexus npm 仓库 → dependency-fetch.npm.registry → npm 官方源。
 * Nexus 启用 Basic Auth 时生成临时 .npmrc（--userconfig）。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class NpmDependencyPuller implements DependencyPuller {

    private final ScaRuntimeConfig scaRuntimeConfig;

    @Value("${dependency-fetch.npm.binary:npm}")
    private String npmBinary;

    @Value("${dependency-fetch.npm.registry:}")
    private String configuredRegistry;

    @Value("${dependency-fetch.timeout-seconds:1800}")
    private long timeoutSeconds;

    @Override
    public String ecosystem() {
        return "npm";
    }

    @Override
    public boolean applies(Path sourceDir) {
        return sourceDir != null && Files.isRegularFile(sourceDir.resolve("package.json"));
    }

    @Override
    public List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> pull(Path sourceDir, Path cacheRoot) {
        String registry = DependencyFetchRegistries.npmRegistry(scaRuntimeConfig, configuredRegistry);
        Path userconfig = writeNpmrc(registry);
        try {
            List<String> command = buildCommand(registry, userconfig);
            Map<String, String> env = new HashMap<String, String>();
            if (cacheRoot != null) {
                env.put("npm_config_cache", cacheRoot.resolve("npm").toString());
            }
            ExternalProcessRunner.Result result = ExternalProcessRunner.runCollect(
                    sourceDir, command, env, timeoutSeconds, "npm 依赖拉取");
            if (result.exitCode == 0) {
                log.info("npm dependencies fetched under {} (registry={})", sourceDir,
                        registry != null ? registry : "default");
                return java.util.Collections.emptyList();
            }
            // 尽力语义：整体失败转单条失败记录（npm 无单包排除重跑机制），不阻断保存
            return java.util.Collections.singletonList(new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                    "npm", "npm install", "", ExternalProcessRunner.sanitizeOutput(result.output)));
        } catch (RuntimeException ex) {
            log.warn("npm dependency fetch aborted: {}", ex.getMessage());
            return java.util.Collections.singletonList(new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                    "npm", "npm", "", ex.getMessage()));
        } finally {
            deleteQuietly(userconfig);
        }
    }

    List<String> buildCommand(String registry, Path userconfig) {
        List<String> command = new ArrayList<String>();
        command.add(normalizeBinary());
        command.add("install");
        // 安全分析口径：生产依赖；--legacy-peer-deps 降低 peer 冲突误失败
        command.add("--omit=dev");
        command.add("--no-audit");
        command.add("--no-fund");
        command.add("--legacy-peer-deps");
        if (registry != null) {
            command.add("--registry");
            command.add(registry);
        }
        if (userconfig != null) {
            command.add("--userconfig");
            command.add(userconfig.toString());
        }
        return command;
    }

    /** Nexus Basic Auth：生成临时 .npmrc（_auth=base64(user:pass)，按 registry 域隔离）。 */
    private Path writeNpmrc(String registry) {
        if (registry == null || !DependencyFetchRegistries.nexusAuthConfigured(scaRuntimeConfig)) {
            return null;
        }
        String auth = base64(scaRuntimeConfig.getNexusUsername().trim() + ":"
                + (scaRuntimeConfig.getNexusPassword() != null ? scaRuntimeConfig.getNexusPassword() : ""));
        String scopedKey = registry.replaceFirst("^https?://", "") + ":_auth";
        try {
            Path npmrc = Files.createTempFile("dependency-fetch-npmrc-", ".txt");
            StringBuilder content = new StringBuilder();
            content.append("always-auth=true\n");
            content.append(scopedKey).append("=").append(auth).append('\n');
            Files.write(npmrc, content.toString().getBytes(StandardCharsets.UTF_8));
            return npmrc;
        } catch (IOException ex) {
            log.warn("Generate npm auth config failed, fallback anonymous: {}", ex.getMessage());
            return null;
        }
    }

    private String normalizeBinary() {
        return StringUtils.hasText(npmBinary) ? npmBinary.trim() : "npm";
    }

    static String base64(String value) {
        return java.util.Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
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
