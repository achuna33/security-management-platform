package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

/**
 * 依赖源三级决策：平台设置 Nexus（各生态仓库名）→ 服务端配置键 → 各生态默认源。
 */
@ExtendWith(MockitoExtension.class)
class DependencyFetchRegistriesTest {

    @Mock
    private ScaRuntimeConfig config;

    private void nexusReady(String npmRepo, String goRepo, String composerRepo) {
        // 不同断言路径会短路不同 getter，统一 lenient
        lenient().when(config.isNexusEnabled()).thenReturn(true);
        lenient().when(config.getNexusBaseUrl()).thenReturn("https://nexus.example.com/");
        lenient().when(config.getNexusNpmRepository()).thenReturn(npmRepo);
        lenient().when(config.getNexusGoRepository()).thenReturn(goRepo);
        lenient().when(config.getNexusComposerRepository()).thenReturn(composerRepo);
    }

    @Test
    void npmRegistry_prefersNexusThenConfigThenDefault() {
        nexusReady("npm-proxy", null, null);
        assertEquals("https://nexus.example.com/repository/npm-proxy",
                DependencyFetchRegistries.npmRegistry(config, "https://mirror.example.com"));

        // Nexus 未接管该生态（仓库名空）→ 配置键回退
        nexusReady(" ", null, null);
        assertEquals("https://mirror.example.com",
                DependencyFetchRegistries.npmRegistry(config, "https://mirror.example.com"));

        // 均未配置 → null（npm 官方源）
        when(config.isNexusEnabled()).thenReturn(false);
        assertNull(DependencyFetchRegistries.npmRegistry(config, "  "));
    }

    @Test
    void goProxy_appendsDirectAndHonorsFallback() {
        nexusReady(null, "go-proxy", null);
        assertEquals("https://nexus.example.com/repository/go-proxy,direct",
                DependencyFetchRegistries.goProxy(config, null));

        nexusReady(null, "", null);
        // 配置键回退值由运维原样使用（含不含 ,direct 由配置决定）
        assertEquals("https://goproxy.cn",
                DependencyFetchRegistries.goProxy(config, "https://goproxy.cn"));

        when(config.isNexusEnabled()).thenReturn(false);
        assertNull(DependencyFetchRegistries.goProxy(config, ""));
    }

    @Test
    void composerRepository_fallsBackToConfiguredUrl() {
        nexusReady(null, null, "composer-proxy");
        assertEquals("https://nexus.example.com/repository/composer-proxy",
                DependencyFetchRegistries.composerRepositoryUrl(config, null));

        when(config.isNexusEnabled()).thenReturn(false);
        assertEquals("https://mirrors.example.com/composer",
                DependencyFetchRegistries.composerRepositoryUrl(config, "https://mirrors.example.com/composer"));
        assertNull(DependencyFetchRegistries.composerRepositoryUrl(config, null));
    }

    @Test
    void nexusAuthRequiresUsername() {
        nexusReady("npm-proxy", null, null);
        when(config.getNexusUsername()).thenReturn("deploy");
        assertTrue(DependencyFetchRegistries.nexusAuthConfigured(config));

        when(config.getNexusUsername()).thenReturn(" ");
        assertFalse(DependencyFetchRegistries.nexusAuthConfigured(config));
    }

    @Test
    void hostOfExtractsHostAndPort() {
        assertEquals("nexus.example.com:8081",
                DependencyFetchRegistries.hostOf("http://nexus.example.com:8081/repository/npm-proxy"));
        assertEquals("nexus.example.com",
                DependencyFetchRegistries.hostOf("https://nexus.example.com/repository/npm-proxy"));
        assertEquals("", DependencyFetchRegistries.hostOf("not a url"));
    }

    @Test
    void hostOfToleratesPathOnly() {
        assertEquals("", DependencyFetchRegistries.hostOf(java.nio.file.Paths.get("/tmp").toString()));
    }
}
