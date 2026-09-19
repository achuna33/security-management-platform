package com.codeaudit.code_audit_backend.service.aiprovider;

import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import com.codeaudit.code_audit_backend.entity.AiPurposeBinding;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.model.SecurityAgentModelConfig;
import com.codeaudit.code_audit_backend.repository.AiProviderEntryRepository;
import com.codeaudit.code_audit_backend.repository.AiPurposeBindingRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.repository.SkillEngineConfigRepository;
import com.codeaudit.code_audit_backend.security.JwtProperties;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * 注册表 V2 迁移幂等性（§3.4）：存量三处 → 条目+绑定；重跑（含状态丢失场景）结果一致；
 * 旧中性键迁移后置 disabled；DEDICATED 技能引擎切 SHARED 且行为等价（同端点同模型走绑定）。
 */
class AiProviderRegistryMigrationRunnerTest {

    private final Map<String, EnvVariable> env = new HashMap<>();
    private final Map<Long, AiProviderEntry> entries = new HashMap<>();
    private final Map<String, AiPurposeBinding> bindings = new HashMap<>();
    private SkillEngineConfig skillConfig;
    private com.codeaudit.code_audit_backend.repository.SkillEngineConfigRepository skillRepo;
    private SecurityAgentModelConfig agentConfig;
    private SecurityAgentModelConfigRepository agentRepo;
    private AiProviderRegistryMigrationRunner runner;
    private long nextId = 1L;

    @BeforeEach
    void setUp() {
        EnvVariableRepository envRepo = mock(EnvVariableRepository.class);
        AiProviderEntryRepository entryRepo = mock(AiProviderEntryRepository.class);
        AiPurposeBindingRepository bindingRepo = mock(AiPurposeBindingRepository.class);
        skillRepo = mock(SkillEngineConfigRepository.class);
        agentRepo = mock(SecurityAgentModelConfigRepository.class);
        JwtProperties jwtProperties = new JwtProperties();
        jwtProperties.setSecret("unit-test-registry-migration-secret-0123456789ab");
        SecurityAgentSecretCipher cipher = new SecurityAgentSecretCipher(jwtProperties);
        cipher.initialize();

        when(envRepo.findByVarName(anyString()))
                .thenAnswer(inv -> Optional.ofNullable(env.get(inv.getArgument(0))));
        when(envRepo.save(any(EnvVariable.class))).thenAnswer(inv -> {
            EnvVariable ev = inv.getArgument(0);
            env.put(ev.getVarName(), ev);
            return ev;
        });
        when(entryRepo.findAll()).thenAnswer(inv -> new java.util.ArrayList<>(entries.values()));
        when(entryRepo.save(any(AiProviderEntry.class))).thenAnswer(inv -> {
            AiProviderEntry e = inv.getArgument(0);
            if (e.getId() == null) {
                e.setId(nextId++);
            }
            entries.put(e.getId(), e);
            return e;
        });
        when(bindingRepo.findById(anyString()))
                .thenAnswer(inv -> Optional.ofNullable(bindings.get(inv.getArgument(0))));
        when(bindingRepo.save(any(AiPurposeBinding.class))).thenAnswer(inv -> {
            AiPurposeBinding b = inv.getArgument(0);
            bindings.put(b.getPurpose(), b);
            return b;
        });

        // 存量：共享中性键（V1 已迁移形态）
        putEnv("LLM_PROVIDER_ALIAS", "langgenius/openai_api_compatible/openai_api_compatible");
        putEnv("LLM_PROVIDER_PROTOCOL", "OPENAI_COMPATIBLE");
        putEnv("LLM_PROVIDER_ENDPOINT", "https://api.deepseek.com/v1");
        putEnv("LLM_PROVIDER_API_KEY_ENC", cipher.encrypt("sk-shared-key"));
        putEnv("LLM_AUDIT_MODEL", "deepseek-v4-flash");
        putEnv("DIFY_LLM_MODEL_RAG", "deepseek-chat");
        putEnv("DIFY_EMBEDDING_MODEL", "text-embedding-3-small");

        agentConfig = new SecurityAgentModelConfig();
        agentConfig.setProvider("DASHSCOPE");
        agentConfig.setApiKeyEncrypted(cipher.encrypt("sk-agent-key"));
        agentConfig.setModelName("qwen-plus");
        agentConfig.setModelEnabled(false);
        when(agentRepo.findTopByOrderByIdAsc()).thenReturn(Optional.of(agentConfig));

        skillConfig = new SkillEngineConfig();
        skillConfig.setId(SkillEngineConfig.SINGLETON_ID);
        skillConfig.setSkillMode("SKILL");
        skillConfig.setSkillModelSource("DEDICATED");
        skillConfig.setSkillProtocol("OPENAI_COMPATIBLE");
        skillConfig.setSkillEndpoint("https://direct.example.com/v1");
        skillConfig.setSkillApiKeyEncrypted(cipher.encrypt("sk-dedicated-key"));
        skillConfig.setSkillModel("glm-4.7");
        when(skillRepo.findById(SkillEngineConfig.SINGLETON_ID)).thenReturn(Optional.of(skillConfig));
        when(skillRepo.save(any(SkillEngineConfig.class))).thenAnswer(inv -> inv.getArgument(0));

        runner = new AiProviderRegistryMigrationRunner(envRepo, entryRepo, bindingRepo,
                skillRepo, agentRepo, cipher);
    }

    private void putEnv(String key, String value) {
        EnvVariable ev = new EnvVariable();
        ev.setVarName(key);
        ev.setVarValue(value);
        ev.setEnabled(true);
        env.put(key, ev);
    }

    @Test
    void migratesAllThreeSourcesAndDisablesLegacyKeys() {
        runner.run(null);

        assertEquals(3, entries.size());
        assertEquals(5, bindings.size());
        assertTrue(bindings.containsKey("AUDIT_LLM"));
        assertEquals("deepseek-v4-flash", bindings.get("AUDIT_LLM").getModelName());
        assertTrue(bindings.containsKey("RAG_LLM"));
        assertTrue(bindings.containsKey("RAG_EMBEDDING"));
        assertEquals("qwen-plus", bindings.get("SECURITY_AGENT").getModelName());
        assertEquals("glm-4.7", bindings.get("SKILL_ENGINE").getModelName());
        assertEquals("SHARED", skillConfig.getSkillModelSource());
        assertFalse(env.get("LLM_PROVIDER_API_KEY_ENC").isEnabled());
        assertFalse(env.get("LLM_PROVIDER_ENDPOINT").isEnabled());
    }

    @Test
    void secondRunWithLostStateIsIdempotent() {
        runner.run(null);
        int entriesAfterFirst = entries.size();
        int bindingsAfterFirst = bindings.size();

        env.remove(AiProviderRegistryMigrationRunner.STATE_KEY);
        runner.run(null);

        assertEquals(entriesAfterFirst, entries.size());
        assertEquals(bindingsAfterFirst, bindings.size());
    }

    @Test
    void completedStateSkipsSubsequentRuns() {
        runner.run(null);
        entries.clear();
        bindings.clear();
        runner.run(null);
        // SUCCESS 状态存在 → 跳过，不再重建
        assertTrue(entries.isEmpty());
    }

    @Test
    void blankEnvironmentCreatesNothing() {
        env.clear();
        when(agentRepo.findTopByOrderByIdAsc()).thenReturn(Optional.empty());
        when(skillRepo.findById(SkillEngineConfig.SINGLETON_ID)).thenReturn(Optional.empty());
        runner.run(null);
        assertTrue(entries.isEmpty());
        assertTrue(bindings.isEmpty());
    }
}
