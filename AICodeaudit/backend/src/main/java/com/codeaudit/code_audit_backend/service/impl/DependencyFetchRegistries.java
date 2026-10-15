package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import org.springframework.util.StringUtils;

import java.net.URI;
import java.net.URISyntaxException;

/**
 * 依赖源决策：平台设置 Nexus（各生态代理仓库名）优先 → 服务端配置键回退 → 各生态默认源。
 * Nexus 生效条件：nexusEnabled 且 Base URL 与该生态仓库名均非空。
 */
final class DependencyFetchRegistries {

    private DependencyFetchRegistries() {
    }

    static String nexusContentUrl(ScaRuntimeConfig config, String repository) {
        return ScaRuntimeConfig.normalizeBaseUrl(config.getNexusBaseUrl())
                + "/repository/" + repository.trim();
    }

    /** npm registry：Nexus npm 仓库 → 配置键回退 → null（npm 官方源）。 */
    static String npmRegistry(ScaRuntimeConfig config, String configuredFallback) {
        if (nexusActive(config) && StringUtils.hasText(config.getNexusNpmRepository())) {
            return nexusContentUrl(config, config.getNexusNpmRepository());
        }
        return normalizeFallback(configuredFallback);
    }

    /** GOPROXY：Nexus Go 仓库（附 ,direct）→ 配置键回退 → null（Go 默认 GOPROXY）。 */
    static String goProxy(ScaRuntimeConfig config, String configuredFallback) {
        if (nexusActive(config) && StringUtils.hasText(config.getNexusGoRepository())) {
            return nexusContentUrl(config, config.getNexusGoRepository()) + ",direct";
        }
        return normalizeFallback(configuredFallback);
    }

    /** Composer 仓库 URL：Nexus composer 仓库 → 配置键回退 → null（composer.json 默认源）。 */
    static String composerRepositoryUrl(ScaRuntimeConfig config, String configuredFallback) {
        if (nexusActive(config) && StringUtils.hasText(config.getNexusComposerRepository())) {
            return nexusContentUrl(config, config.getNexusComposerRepository());
        }
        return normalizeFallback(configuredFallback);
    }

    static boolean nexusActive(ScaRuntimeConfig config) {
        return config != null && config.isNexusEnabled() && StringUtils.hasText(config.getNexusBaseUrl());
    }

    static boolean nexusAuthConfigured(ScaRuntimeConfig config) {
        return nexusActive(config) && StringUtils.hasText(config.getNexusUsername());
    }

    /** 提取 URL 的 host:port，供 .netrc / composer auth.json 按 host 认证。 */
    static String hostOf(String url) {
        if (!StringUtils.hasText(url)) {
            return "";
        }
        try {
            URI uri = new URI(url.trim());
            String host = uri.getHost();
            if (host == null) {
                return "";
            }
            return uri.getPort() > 0 ? host + ":" + uri.getPort() : host;
        } catch (URISyntaxException ex) {
            return "";
        }
    }

    private static String normalizeFallback(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
