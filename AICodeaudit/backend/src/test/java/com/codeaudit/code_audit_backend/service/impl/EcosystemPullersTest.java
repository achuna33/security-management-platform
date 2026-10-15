package com.codeaudit.code_audit_backend.service.impl;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * npm/Go/PHP 拉取器：清单探测与命令构造。
 */
@ExtendWith(MockitoExtension.class)
class EcosystemPullersTest {

    @Mock
    private ScaRuntimeConfig scaRuntimeConfig;

    @Test
    void appliesDetectsRootManifests(@TempDir Path dir) throws Exception {
        NpmDependencyPuller npm = new NpmDependencyPuller(scaRuntimeConfig);
        GoDependencyPuller go = new GoDependencyPuller(scaRuntimeConfig);
        PhpDependencyPuller composer = new PhpDependencyPuller(scaRuntimeConfig);

        assertFalse(npm.applies(dir));
        assertFalse(go.applies(dir));
        assertFalse(composer.applies(dir));

        Files.write(dir.resolve("package.json"), "{}".getBytes("UTF-8"));
        Files.write(dir.resolve("go.mod"), "module x".getBytes("UTF-8"));
        Files.write(dir.resolve("composer.json"), "{}".getBytes("UTF-8"));
        assertTrue(npm.applies(dir));
        assertTrue(go.applies(dir));
        assertTrue(composer.applies(dir));
    }

    @Test
    void npmCommand_defaultsAndRegistryOverride() {
        NpmDependencyPuller puller = new NpmDependencyPuller(scaRuntimeConfig);
        List<String> command = puller.buildCommand(null, null);
        assertEquals("npm", command.get(0));
        assertTrue(command.contains("install"));
        assertTrue(command.contains("--omit=dev"));
        assertTrue(command.contains("--legacy-peer-deps"));
        assertFalse(command.contains("--registry"));

        List<String> withRegistry = puller.buildCommand(
                "https://nexus.example.com/repository/npm-proxy",
                java.nio.file.Paths.get("/tmp/npmrc"));
        assertTrue(withRegistry.contains("--registry"));
        assertTrue(withRegistry.contains("https://nexus.example.com/repository/npm-proxy"));
        assertTrue(withRegistry.contains("--userconfig"));
        assertTrue(withRegistry.contains("/tmp/npmrc"));
    }

    @Test
    void goCommand_isModVendor() {
        GoDependencyPuller puller = new GoDependencyPuller(scaRuntimeConfig);
        assertEquals(Arrays.asList("go", "mod", "vendor"), puller.buildCommand());
    }

    @Test
    void composerCommand_skipsScriptsAndPlatformReqs() {
        PhpDependencyPuller puller = new PhpDependencyPuller(scaRuntimeConfig);
        List<String> command = puller.buildCommand();
        assertEquals("composer", command.get(0));
        assertTrue(command.contains("install"));
        assertTrue(command.contains("--no-dev"));
        assertTrue(command.contains("--no-scripts"));
        assertTrue(command.contains("--ignore-platform-reqs"));
    }
}
