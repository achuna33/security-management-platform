package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * Maven 依赖拉取器单测：settings.xml 三级地址决策与内容生成。
 */
@ExtendWith(MockitoExtension.class)
class MavenDependencyFetcherTest {

    @Mock
    private ScaRuntimeConfig scaRuntimeConfig;

    @Test
    void nexusReadyRequiresEnabledBaseUrlAndRepository() {
        MavenDependencyFetcher fetcher = new MavenDependencyFetcher(scaRuntimeConfig);
        when(scaRuntimeConfig.isNexusEnabled()).thenReturn(true);
        when(scaRuntimeConfig.getNexusBaseUrl()).thenReturn("https://nexus.example.com");
        when(scaRuntimeConfig.getNexusRepository()).thenReturn("  ");
        assertFalse(fetcher.nexusReady());

        when(scaRuntimeConfig.getNexusRepository()).thenReturn("maven-public");
        assertTrue(fetcher.nexusReady());
    }

    @Test
    void nexusMirrorUrlNormalizesBaseUrlAndAppendsRepositoryPath() {
        when(scaRuntimeConfig.getNexusBaseUrl()).thenReturn("https://nexus.example.com/");
        when(scaRuntimeConfig.getNexusRepository()).thenReturn("maven-public");
        MavenDependencyFetcher fetcher = new MavenDependencyFetcher(scaRuntimeConfig);
        assertEquals("https://nexus.example.com/repository/maven-public", fetcher.nexusMirrorUrl());
    }

    @Test
    void writeTempNexusSettingsProducesMirrorWithEscapedCredentials(@TempDir Path tempDir) throws Exception {
        when(scaRuntimeConfig.getNexusBaseUrl()).thenReturn("https://nexus.example.com");
        when(scaRuntimeConfig.getNexusRepository()).thenReturn("maven-public");
        when(scaRuntimeConfig.getNexusUsername()).thenReturn("deploy&ops");
        when(scaRuntimeConfig.getNexusPassword()).thenReturn("p@ss<word>");
        MavenDependencyFetcher fetcher = new MavenDependencyFetcher(scaRuntimeConfig);

        Path settings = fetcher.writeTempNexusSettings();
        assertNotNull(settings);
        try {
            String xml = new String(Files.readAllBytes(settings), StandardCharsets.UTF_8);
            assertTrue(xml.contains("<mirrorOf>*</mirrorOf>"));
            assertTrue(xml.contains("<url>https://nexus.example.com/repository/maven-public</url>"));
            assertTrue(xml.contains("<username>deploy&amp;ops</username>"));
            assertTrue(xml.contains("<password>p@ss&lt;word&gt;</password>"));
        } finally {
            Files.deleteIfExists(settings);
        }
    }

    @Test
    void buildNexusSettingsXmlOmitsServerBlockWithoutUsername() {
        String xml = MavenDependencyFetcher.buildNexusSettingsXml(
                "https://nexus.example.com/repository/maven-public", " ", "secret");
        assertFalse(xml.contains("<servers>"));
        assertFalse(xml.contains("secret"));
    }

    @Test
    void resolveConfiguredSettingsFallsBackToConfiguredPathThenDefault(@TempDir Path tempDir)
            throws Exception {
        MavenDependencyFetcher fetcher = new MavenDependencyFetcher(scaRuntimeConfig);
        // 未配置 → null（mvn 默认）
        assertNull(fetcher.resolveConfiguredSettings());

        Path settingsFile = tempDir.resolve("maven-settings.xml");
        Files.write(settingsFile, "<settings/>".getBytes(StandardCharsets.UTF_8));
        ReflectionTestUtils.setField(fetcher, "configuredSettingsXml", settingsFile.toString());
        assertEquals(settingsFile, fetcher.resolveConfiguredSettings());

        // 配置了但文件缺失 → 回退默认
        ReflectionTestUtils.setField(fetcher, "configuredSettingsXml",
                tempDir.resolve("missing.xml").toString());
        assertNull(fetcher.resolveConfiguredSettings());
    }

    @Test
    void skipsFetchWhenNoRootPom(@TempDir Path tempDir) {
        MavenDependencyFetcher fetcher = new MavenDependencyFetcher(scaRuntimeConfig);
        // 非 Maven 工程：直接跳过，不抛异常、不启动子进程
        fetcher.pull(tempDir, tempDir.resolve("dep-cache"));
    }

    @Test
    void buildCommandDefaultsBinaryAndInjectsRepoLocal() {
        MavenDependencyFetcher fetcher = new MavenDependencyFetcher(scaRuntimeConfig);
        List<String> command = fetcher.buildCommand(null, null);
        assertEquals("mvn", command.get(0));
        assertTrue(command.contains("--no-transfer-progress"));
        assertTrue(command.contains(MavenDependencyFetcher.COPY_DEPENDENCIES_GOAL));
        assertTrue(command.contains("-DincludeScope=runtime"));
        assertFalse(command.contains("-s"));

        List<String> withExtras = fetcher.buildCommand(
                java.nio.file.Paths.get("/data/m2-repo"), java.nio.file.Paths.get("/tmp/settings.xml"));
        assertTrue(withExtras.contains("-s"));
        assertTrue(withExtras.contains("/tmp/settings.xml"));
        assertTrue(withExtras.contains("-Dmaven.repo.local=/data/m2-repo"));
    }
}
