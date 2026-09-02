package com.codeaudit.code_audit_backend.component.nexus;

import com.codeaudit.code_audit_backend.config.ScaRuntimeConfig;
import com.codeaudit.code_audit_backend.config.ScaSettingsDefaults;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class NexusPomClientAdapterSelectionTest {

    @Mock
    private Nexus2PomAdapter nexus2PomAdapter;

    @Mock
    private Nexus3PomAdapter nexus3PomAdapter;

    private ScaRuntimeConfig runtimeConfig;
    private NexusPomClient client;

    @BeforeEach
    void setUp() {
        runtimeConfig = new ScaRuntimeConfig(
                true, true, 500, 3, false, true, true, false, true, true, false,
                false, "syft", 180);
        client = new NexusPomClient(runtimeConfig, nexus2PomAdapter, nexus3PomAdapter);
    }

    @Test
    void resolveAdapter_prefersNexus3OnAuto() throws Exception {
        NexusEndpointConfig config = NexusEndpointConfig.builder()
                .baseUrl("http://nx")
                .repository("maven-public")
                .username("")
                .password("")
                .timeoutSeconds(ScaSettingsDefaults.NEXUS_TIMEOUT_SECONDS)
                .build();
        when(nexus3PomAdapter.probeStatus(any(NexusEndpointConfig.class))).thenReturn(true);

        assertSame(nexus3PomAdapter, client.resolveAdapter("AUTO", config));
        verify(nexus2PomAdapter, never()).probeStatus(any(NexusEndpointConfig.class));
    }

    @Test
    void resolveAdapter_fallsBackToNexus2OnAuto() throws Exception {
        NexusEndpointConfig config = NexusEndpointConfig.builder()
                .baseUrl("http://nx")
                .repository("maven-public")
                .username("")
                .password("")
                .timeoutSeconds(15)
                .build();
        when(nexus3PomAdapter.probeStatus(any(NexusEndpointConfig.class))).thenReturn(false);
        when(nexus2PomAdapter.probeStatus(any(NexusEndpointConfig.class))).thenReturn(true);

        assertSame(nexus2PomAdapter, client.resolveAdapter("AUTO", config));
    }

    @Test
    void resolveAdapter_respectsExplicitVersion() throws Exception {
        NexusEndpointConfig config = NexusEndpointConfig.builder()
                .baseUrl("http://nx")
                .repository("r")
                .username("")
                .password("")
                .timeoutSeconds(15)
                .build();
        assertSame(nexus2PomAdapter, client.resolveAdapter("NEXUS2", config));
        assertSame(nexus3PomAdapter, client.resolveAdapter("NEXUS3", config));
        verify(nexus2PomAdapter, never()).probeStatus(any(NexusEndpointConfig.class));
        verify(nexus3PomAdapter, never()).probeStatus(any(NexusEndpointConfig.class));
    }

    @Test
    void fetchPom_returnsNullWhenDisabled() {
        assertNull(client.fetchPom("g", "a", "1"));
        assertFalse(runtimeConfig.isNexusEnabled());
    }
}
