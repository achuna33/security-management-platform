package com.codeaudit.code_audit_backend.component;

import com.codeaudit.code_audit_backend.component.nexus.NexusPomClient;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class MavenPomResolverTest {

    @Mock
    private NexusPomClient nexusPomClient;

    @Test
    void resolve_fallsBackToNexusWhenLocalMissing() throws Exception {
        Path scanRoot = Files.createTempDirectory("sca-nexus-resolve");
        byte[] pom = "<project/>".getBytes(StandardCharsets.UTF_8);
        when(nexusPomClient.fetchPom("com.acme", "widget", "1.2.3")).thenReturn(pom);

        MavenPomResolver resolver = new MavenPomResolver(nexusPomClient);
        byte[] result = resolver.resolve("com.acme", "widget", "1.2.3", scanRoot);

        assertArrayEquals(pom, result);
        verify(nexusPomClient).fetchPom("com.acme", "widget", "1.2.3");
    }

    @Test
    void resolve_returnsNullWhenNexusAlsoMisses() {
        when(nexusPomClient.fetchPom("a", "b", "1")).thenReturn(null);
        MavenPomResolver resolver = new MavenPomResolver(nexusPomClient);
        assertNull(resolver.resolve("a", "b", "1", null));
        verify(nexusPomClient).fetchPom("a", "b", "1");
    }
}
