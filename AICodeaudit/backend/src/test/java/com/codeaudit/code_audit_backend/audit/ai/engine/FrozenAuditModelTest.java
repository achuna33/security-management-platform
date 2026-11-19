package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class FrozenAuditModelTest {
    @Test
    void freezesEffectiveModelParametersWithoutPersistingEndpointOrCredentials() {
        SkillEngineConfigService configs = mock(SkillEngineConfigService.class);
        SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SkillEngineConfig parameters = new SkillEngineConfig();
        parameters.setSkillTemperature(0.2);
        parameters.setSkillMaxTokens(1000);
        SharedModelConfig resolved = new SharedModelConfig();
        resolved.setOk(true);
        resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        resolved.setProviderId("provider");
        resolved.setModel("model-a");
        resolved.setEndpoint("https://private-gateway.example/v1");
        resolved.setApiKey("private-credential-value");
        when(configs.get()).thenReturn(parameters);
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        SkillEngineInvoker invoker = new SkillEngineInvoker(configs, null, resolver);
        SkillEngineInvoker.FrozenAuditModel frozen = invoker.freezeAuditModel(null, null, null);
        String fingerprint = frozen.fingerprint();
        resolved.setModel("model-b");
        resolved.setApiKey("rotated-key");
        parameters.setSkillTemperature(0.9);
        parameters.setSkillMaxTokens(2000);
        assertEquals(fingerprint, frozen.fingerprint());
        assertEquals("model-a", frozen.descriptor().get("model"));
        assertEquals(1000, frozen.maxOutputTokens());
        assertEquals(0.2, frozen.descriptor().get("temperature"));
        assertFalse(frozen.descriptor().toString().contains("private-credential"));
        assertFalse(frozen.descriptor().toString().contains("private-gateway"));
        assertThrows(UnsupportedOperationException.class, () -> frozen.descriptor().put("model", "changed"));
        assertNotEquals(fingerprint, invoker.freezeAuditModel(null, null, null).fingerprint());
    }

    @Test
    void v2RequiresAnExplicitProviderOutputLimit() {
        SkillEngineConfigService configs = mock(SkillEngineConfigService.class);
        SharedModelConfigResolver resolver = mock(SharedModelConfigResolver.class);
        SharedModelConfig resolved = new SharedModelConfig();
        resolved.setOk(true);
        resolved.setProtocol(LlmProtocol.OPENAI_COMPATIBLE);
        when(configs.get()).thenReturn(new SkillEngineConfig());
        when(resolver.resolve(null, null, null)).thenReturn(resolved);
        SkillEngineInvoker invoker = new SkillEngineInvoker(configs, null, resolver);
        assertThrows(IllegalStateException.class, () -> invoker.freezeAuditModel(null, null, null));
    }
}
