package com.codeaudit.code_audit_backend.vulnintel;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class VulnIntelProxyRuntimeConfigTest {

    @Test
    void ignoreSystemProxyAddsDirectJvmFlags() {
        VulnIntelProxyRuntimeConfig config = new VulnIntelProxyRuntimeConfig(true, false, "", 0);
        assertTrue(config.toWorkerJvmArgs().contains("-Djava.net.useSystemProxies=false"));
    }

    @Test
    void customProxyAddsHostAndPortJvmFlags() {
        VulnIntelProxyRuntimeConfig config = new VulnIntelProxyRuntimeConfig(false, true, "127.0.0.1", 7891);
        config.apply(false, true, "127.0.0.1", 7891, "user", "secret", true);
        assertTrue(config.hasUsableCustomProxy());
        assertTrue(config.toWorkerJvmArgs().contains("-Dhttps.proxyHost=127.0.0.1"));
        assertTrue(config.toWorkerJvmArgs().contains("-Dhttps.proxyPort=7891"));
        assertTrue(config.isProxyPasswordConfigured());
    }

    @Test
    void invalidPortIsNotUsable() {
        VulnIntelProxyRuntimeConfig config = new VulnIntelProxyRuntimeConfig(false, true, "127.0.0.1", 0);
        assertFalse(config.hasUsableCustomProxy());
    }
}
