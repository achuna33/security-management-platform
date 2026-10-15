package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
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
 * PHP/Composer 依赖拉取器：composer.json → composer install（生产依赖）到包内 vendor/。
 * 依赖源决策：平台设置 Nexus composer 仓库（临时 COMPOSER_HOME：禁用 packagist + 指定仓库 + auth.json）
 * → dependency-fetch.composer.repository-url → composer.json 默认源。
 * --no-scripts：不执行第三方包安装脚本，规避不可信 composer.json 的任意代码执行。
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class PhpDependencyPuller implements DependencyPuller {

    private final ScaRuntimeConfig scaRuntimeConfig;

    @Value("${dependency-fetch.composer.binary:composer}")
    private String composerBinary;

    @Value("${dependency-fetch.composer.repository-url:}")
    private String configuredRepositoryUrl;

    @Value("${dependency-fetch.timeout-seconds:1800}")
    private long timeoutSeconds;

    @Override
    public String ecosystem() {
        return "composer";
    }

    @Override
    public boolean applies(Path sourceDir) {
        return sourceDir != null && Files.isRegularFile(sourceDir.resolve("composer.json"));
    }

    @Override
    public List<com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO> pull(Path sourceDir, Path cacheRoot) {
        String repositoryUrl = DependencyFetchRegistries.composerRepositoryUrl(
                scaRuntimeConfig, configuredRepositoryUrl);
        Path composerHome = prepareComposerHome(cacheRoot, repositoryUrl);
        try {
            Map<String, String> env = new HashMap<String, String>();
            if (composerHome != null) {
                env.put("COMPOSER_HOME", composerHome.toString());
            }
            if (cacheRoot != null) {
                env.put("COMPOSER_CACHE_DIR", cacheRoot.resolve("composer").toString());
            }
            // 容器内常以 root/appuser 运行，禁用交互与超级用户告警
            env.put("COMPOSER_ALLOW_SUPERUSER", "1");
            ExternalProcessRunner.Result result = ExternalProcessRunner.runCollect(
                    sourceDir, buildCommand(), env, timeoutSeconds, "Composer 依赖拉取");
            if (result.exitCode == 0) {
                log.info("Composer dependencies fetched under {} (repository={})", sourceDir,
                        repositoryUrl != null ? repositoryUrl : "composer.json default");
                return java.util.Collections.emptyList();
            }
            return java.util.Collections.singletonList(new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                    "composer", "composer install", "", ExternalProcessRunner.sanitizeOutput(result.output)));
        } catch (RuntimeException ex) {
            log.warn("Composer dependency fetch aborted: {}", ex.getMessage());
            return java.util.Collections.singletonList(new com.codeaudit.code_audit_backend.dto.DependencyFetchFailureDTO(
                    "composer", "composer", "", ex.getMessage()));
        } finally {
            deleteRecursively(composerHome);
        }
    }

    List<String> buildCommand() {
        List<String> command = new ArrayList<String>();
        command.add(StringUtils.hasText(composerBinary) ? composerBinary.trim() : "composer");
        command.add("install");
        command.add("--no-dev");
        command.add("--no-interaction");
        command.add("--no-progress");
        // 忽略本机 PHP 扩展/版本差异，只取依赖包文件
        command.add("--ignore-platform-reqs");
        // 不执行第三方安装脚本（不可信 composer.json 的任意代码执行面）
        command.add("--no-scripts");
        return command;
    }

    /**
     * 生成临时 COMPOSER_HOME：config.json 禁用 packagist 并指定私服仓库；
     * Nexus 启用 Basic Auth 时写 auth.json（按 host 认证）。
     */
    private Path prepareComposerHome(Path cacheRoot, String repositoryUrl) {
        try {
            Path home = Files.createTempDirectory("dependency-fetch-composer-home-");
            if (repositoryUrl != null) {
                String configJson = "{\n"
                        + "  \"repositories\": {\n"
                        + "    \"packagist\": false,\n"
                        + "    \"nexus\": { \"type\": \"composer\", \"url\": \"" + repositoryUrl + "\" }\n"
                        + "  }\n"
                        + "}\n";
                Files.write(home.resolve("config.json"), configJson.getBytes(StandardCharsets.UTF_8));
                if (DependencyFetchRegistries.nexusAuthConfigured(scaRuntimeConfig)) {
                    String host = DependencyFetchRegistries.hostOf(repositoryUrl);
                    if (!host.isEmpty()) {
                        String authJson = "{\n"
                                + "  \"http-basic\": {\n"
                                + "    \"" + host + "\": { \"username\": \""
                                + escapeJson(scaRuntimeConfig.getNexusUsername().trim())
                                + "\", \"password\": \"" + escapeJson(scaRuntimeConfig.getNexusPassword())
                                + "\" }\n"
                                + "  }\n"
                                + "}\n";
                        Files.write(home.resolve("auth.json"), authJson.getBytes(StandardCharsets.UTF_8));
                    }
                }
            }
            return home;
        } catch (IOException ex) {
            log.warn("Generate composer home failed, fallback composer defaults: {}", ex.getMessage());
            return null;
        }
    }

    private static String escapeJson(String value) {
        if (value == null) {
            return "";
        }
        return value.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static void deleteRecursively(Path path) {
        if (path == null) {
            return;
        }
        try {
            java.nio.file.Path finalPath = path;
            Files.walk(finalPath)
                    .sorted((a, b) -> b.getNameCount() - a.getNameCount())
                    .forEach(p -> {
                        try {
                            Files.deleteIfExists(p);
                        } catch (IOException ignored) {
                        }
                    });
        } catch (IOException ignored) {
        }
    }
}
