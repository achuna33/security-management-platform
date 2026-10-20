package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.security.JwtProperties;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/** 共享模型配置存储：§6 映射/默认端点/分流、覆盖式双写 vs 迁移补缺、绑定指纹、读取回放。 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class SharedModelConfigStoreTest {

    @Mock
    private EnvVariableRepository envRepo;

    private SecurityAgentSecretCipher cipher;

    private final Map<String, EnvVariable> store = new HashMap<>();
    private SharedModelConfigStore sharedStore;

    @BeforeEach
    void setUp() {
        store.clear();
        when(envRepo.findByVarName(anyString()))
                .thenAnswer(inv -> Optional.ofNullable(store.get(inv.getArgument(0))));
        when(envRepo.save(any())).thenAnswer(inv -> {
            EnvVariable ev = inv.getArgument(0);
            store.put(ev.getVarName(), ev);
            return ev;
        });
        JwtProperties jwtProperties = new JwtProperties();
        jwtProperties.setSecret("unit-test-shared-model-config-secret-0123456789ab");
        cipher = new SecurityAgentSecretCipher(jwtProperties);
        cipher.initialize();
        sharedStore = new SharedModelConfigStore(envRepo, cipher, null);
    }

    private void put(String key, String value) {
        EnvVariable ev = new EnvVariable();
        ev.setVarName(key);
        ev.setVarValue(value);
        ev.setEnabled(true);
        store.put(key, ev);
    }

    private String get(String key) {
        EnvVariable ev = store.get(key);
        return ev != null ? ev.getVarValue() : null;
    }

    @Test
    void providerMappingTable() {
        assertEquals(LlmProtocol.OPENAI_COMPATIBLE,
                SharedModelConfigStore.matchProvider("openai_api_compatible").protocol);
        assertEquals(LlmProtocol.OPENAI_COMPATIBLE,
                SharedModelConfigStore.matchProvider("deepseek").protocol);
        assertEquals("deepseek", SharedModelConfigStore.matchProvider("deepseek").providerId);
        assertEquals(LlmProtocol.OPENAI_COMPATIBLE,
                SharedModelConfigStore.matchProvider("langgenius/moonshot/moonshot").protocol);
        assertEquals("moonshot",
                SharedModelConfigStore.matchProvider("langgenius/moonshot/moonshot").providerId);
        // 完整插件 ID（末段匹配）
        SharedModelConfigStore.ProviderMatch zhipu =
                SharedModelConfigStore.matchProvider("langgenius/zhipuai/zhipuai");
        assertEquals(LlmProtocol.OPENAI_COMPATIBLE, zhipu.protocol);
        assertEquals("zhipuai", zhipu.providerId);
        SharedModelConfigStore.ProviderMatch tongyi =
                SharedModelConfigStore.matchProvider("langgenius/tongyi/tongyi");
        assertEquals(LlmProtocol.DASHSCOPE, tongyi.protocol);
        assertEquals("tongyi", tongyi.providerId);
        assertEquals(LlmProtocol.ANTHROPIC, SharedModelConfigStore.matchProvider("anthropic").protocol);
        // 空值按缺省 openai_api_compatible（无默认端点）
        SharedModelConfigStore.ProviderMatch blank = SharedModelConfigStore.matchProvider("");
        assertEquals(LlmProtocol.OPENAI_COMPATIBLE, blank.protocol);
        assertNull(blank.defaultEndpoint);
        assertNull(SharedModelConfigStore.matchProvider("some_dify_plugin"));
    }

    @Test
    void defaultEndpointsPerProvider() {
        assertEquals(SharedModelConfigStore.DEFAULT_ENDPOINT_ZHIPUAI,
                SharedModelConfigStore.matchProvider("zhipuai").defaultEndpoint);
        assertEquals(SharedModelConfigStore.DEFAULT_ENDPOINT_DASHSCOPE,
                SharedModelConfigStore.matchProvider("tongyi").defaultEndpoint);
        assertEquals(SharedModelConfigStore.DEFAULT_ENDPOINT_ANTHROPIC,
                SharedModelConfigStore.matchProvider("anthropic").defaultEndpoint);
        assertNull(SharedModelConfigStore.matchProvider("openai_api_compatible").defaultEndpoint);
    }

    @Test
    void tongyiCompatibleEndpointRoutesToOpenAiCompatible() {
        // §6.2：兼容形态 endpoint → OPENAI_COMPATIBLE，端点直用
        SharedModelConfigStore.ProviderMatch m1 = SharedModelConfigStore
                .matchWithEndpoint("tongyi", "https://dashscope.aliyuncs.com/compatible-mode/v1");
        assertEquals(LlmProtocol.OPENAI_COMPATIBLE, m1.protocol);
        SharedModelConfigStore.ProviderMatch m2 = SharedModelConfigStore
                .matchWithEndpoint("tongyi", "https://gw.example.com/v1");
        assertEquals(LlmProtocol.OPENAI_COMPATIBLE, m2.protocol);
        // 空 endpoint / 原生形态 → DASHSCOPE + 默认端点（§6.1）
        SharedModelConfigStore.ProviderMatch m3 = SharedModelConfigStore.matchWithEndpoint("tongyi", "");
        assertEquals(LlmProtocol.DASHSCOPE, m3.protocol);
        assertEquals(SharedModelConfigStore.DEFAULT_ENDPOINT_DASHSCOPE,
                SharedModelConfigStore.effectiveEndpoint(m3, ""));
    }

    @Test
    void syncWritesProviderIdAndEncryptsApiKeyOverwriteSemantics() {
        put(SharedModelConfigStore.LEGACY_KEY_PROVIDER, "langgenius/tongyi/tongyi");
        put(SharedModelConfigStore.LEGACY_KEY_ENDPOINT, "");
        put(SharedModelConfigStore.LEGACY_KEY_API_KEY, "sk-plain");
        put(SharedModelConfigStore.LEGACY_KEY_LLM_AUDIT, "qwen-plus");
        put(SharedModelConfigStore.LEGACY_KEY_CUSTOM_MODEL, "legacy-model");

        sharedStore.syncFromEnvSettings();

        assertEquals("tongyi", get(SharedModelConfigStore.KEY_PROVIDER_ID));
        assertEquals("DASHSCOPE", get(SharedModelConfigStore.KEY_PROTOCOL));
        // 空 endpoint → §6.1 默认补齐写入
        assertEquals(SharedModelConfigStore.DEFAULT_ENDPOINT_DASHSCOPE, get(SharedModelConfigStore.KEY_ENDPOINT));
        assertTrue(get(SharedModelConfigStore.KEY_API_KEY_ENC).startsWith("v1:"));
        assertEquals("qwen-plus", get(SharedModelConfigStore.KEY_AUDIT_MODEL));
        // 明文 Key 从不搬移/删除
        assertEquals("sk-plain", get(SharedModelConfigStore.LEGACY_KEY_API_KEY));

        // 覆盖式（最近一次保存为准）：改 endpoint 再保存 → 新值生效，含 §6.2 分流
        put(SharedModelConfigStore.LEGACY_KEY_ENDPOINT, "https://gw.example.com/compatible-mode/v1");
        sharedStore.syncFromEnvSettings();
        assertEquals("https://gw.example.com/compatible-mode/v1", get(SharedModelConfigStore.KEY_ENDPOINT));
        assertEquals("OPENAI_COMPATIBLE", get(SharedModelConfigStore.KEY_PROTOCOL));
    }

    @Test
    void unmappableProviderWritesEmptyProtocolWithAlias() {
        put(SharedModelConfigStore.LEGACY_KEY_PROVIDER, "some_dify_plugin");
        put(SharedModelConfigStore.LEGACY_KEY_ENDPOINT, "https://host/v1");
        sharedStore.syncFromEnvSettings();
        assertEquals("", get(SharedModelConfigStore.KEY_PROTOCOL));
        assertEquals("some_dify_plugin", get(SharedModelConfigStore.KEY_ALIAS));
    }

    @Test
    void migrateOnlyFillsMissingAndNeverOverwrites() {
        put(SharedModelConfigStore.LEGACY_KEY_PROVIDER, "zhipuai");
        put(SharedModelConfigStore.LEGACY_KEY_API_KEY, "sk-old");
        put(SharedModelConfigStore.KEY_ENDPOINT, "https://custom.example/v1");
        put(SharedModelConfigStore.KEY_API_KEY_ENC, cipher.encrypt("sk-existing"));

        sharedStore.migrateSharedKeys();

        // 已有非空不被覆盖（幂等保护）
        assertEquals("https://custom.example/v1", get(SharedModelConfigStore.KEY_ENDPOINT));
        assertEquals("sk-existing", cipher.decrypt(get(SharedModelConfigStore.KEY_API_KEY_ENC)));
        // 缺失项被补齐
        assertEquals("zhipuai", get(SharedModelConfigStore.KEY_PROVIDER_ID));
        assertEquals("OPENAI_COMPATIBLE", get(SharedModelConfigStore.KEY_PROTOCOL));
    }

    @Test
    void readSharedAppliesDefaultsAndBinding() {
        put(SharedModelConfigStore.KEY_ALIAS, "tongyi");
        put(SharedModelConfigStore.KEY_API_KEY_ENC, cipher.encrypt("sk-x"));
        // 未写 PROVIDER_ID/PROTOCOL/ENDPOINT → 以别名重匹配补齐（§6.1 默认端点）
        put(SharedModelConfigStore.LEGACY_KEY_CUSTOM_MODEL, "qwen-turbo");

        SharedModelConfig view = sharedStore.readShared();
        assertEquals("tongyi", view.getProviderId());
        assertEquals(LlmProtocol.DASHSCOPE, view.getProtocol());
        assertEquals(SharedModelConfigStore.DEFAULT_ENDPOINT_DASHSCOPE, view.getEndpoint());
        assertTrue(view.isApiKeyConfigured());
        assertEquals("sk-x", view.getApiKey());
        assertEquals("qwen-turbo", view.getModel());
        // 绑定指纹 = providerId + endpoint（不可逆，§7.1）
        assertEquals(SharedModelConfigStore.providerBinding("tongyi",
                SharedModelConfigStore.DEFAULT_ENDPOINT_DASHSCOPE), view.getProviderBinding());
    }
}
