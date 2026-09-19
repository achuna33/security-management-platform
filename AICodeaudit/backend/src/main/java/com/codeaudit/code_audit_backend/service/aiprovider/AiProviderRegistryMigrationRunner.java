package com.codeaudit.code_audit_backend.service.aiprovider;

import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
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
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Date;

/**
 * 注册表 V2 迁移（§3.4）：存量三处模型配置 → 注册表条目 + 用途绑定。幂等、带锁与版本标记、失败不阻断启动。
 * <ul>
 *   <li>① 共享中性键/Dify 键 → entry「共享模型配置（迁移）」+ AUDIT_LLM / RAG_LLM / RAG_EMBEDDING 绑定；</li>
 *   <li>② SecurityAgentModelConfig → entry（DASHSCOPE）+ SECURITY_AGENT 绑定；</li>
 *   <li>③ SkillEngineConfig DEDICATED 完整 → entry + SKILL_ENGINE 绑定，skillModelSource 切 SHARED（直连降级为逃生门）。</li>
 * </ul>
 * 每步独立幂等（绑定已存在即跳过）。旧 LLM_PROVIDER_* 中性键仅置 disabled（保留值以支撑版本回滚，§5.4 红线①；
 * 密文彻底清理待稳定期单独执行——环境变量页已隐藏系统密文行）。
 */
@Component
@Order(100)
@RequiredArgsConstructor
@Slf4j
public class AiProviderRegistryMigrationRunner implements ApplicationRunner {

    public static final String STATE_KEY = "AI_PROVIDER_REGISTRY_MIGRATION_V2_STATE";
    private static final long STALE_RUNNING_MS = 5 * 60 * 1000L;

    private final EnvVariableRepository envRepo;
    private final AiProviderEntryRepository entryRepository;
    private final AiPurposeBindingRepository bindingRepository;
    private final SkillEngineConfigRepository skillEngineConfigRepository;
    private final SecurityAgentModelConfigRepository securityAgentConfigRepository;
    private final SecurityAgentSecretCipher secretCipher;

    @Override
    public void run(ApplicationArguments args) {
        try {
            if (!acquireLock()) {
                log.info("模型注册表 V2 迁移：其它实例持有锁或已完成，跳过");
                return;
            }
            int created = migrate();
            markState("SUCCESS", null);
            log.info("模型注册表 V2 迁移完成（幂等）：新建条目 {} 个", created);
        } catch (Exception e) {
            log.warn("模型注册表 V2 迁移失败（不影响启动，下次重试）: {}", e.getMessage());
            markState("FAILED", e.getMessage());
        }
    }

    private int migrate() {
        int created = 0;
        // ① 共享模型 → 条目 + AUDIT_LLM / RAG_LLM / RAG_EMBEDDING
        String alias = firstNonBlank(read("LLM_PROVIDER_ALIAS"), read("DIFY_MODEL_PROVIDER"));
        String endpoint = firstNonBlank(read("LLM_PROVIDER_ENDPOINT"), read("DIFY_MODEL_ENDPOINT"));
        String keyEnc = firstNonBlank(read("LLM_PROVIDER_API_KEY_ENC"), encryptIfPresent("DIFY_MODEL_API_KEY"));
        String auditModel = firstNonBlank(read("LLM_AUDIT_MODEL"), read("DIFY_LLM_MODEL_AUDIT"),
                read("DIFY_CUSTOM_MODEL_NAME"));
        String ragModel = firstNonBlank(read("LLM_RAG_MODEL"), read("DIFY_LLM_MODEL_RAG"));
        String embedModel = read("DIFY_EMBEDDING_MODEL");

        AiProviderEntry sharedEntry = null;
        if (StringUtils.hasText(endpoint) || StringUtils.hasText(keyEnc)) {
            SharedModelConfigStore.ProviderMatch match =
                    SharedModelConfigStore.matchWithEndpoint(alias, endpoint);
            if (match == null) {
                log.info("共享模型 Provider 无法识别（alias={}），跳过共享条目迁移", alias);
            } else {
                String effectiveEndpoint = StringUtils.hasText(endpoint)
                        ? endpoint : SharedModelConfigStore.effectiveEndpoint(match, null);
                sharedEntry = findOrCreateEntry("共享模型配置（迁移）", match.protocol.name(), alias,
                        effectiveEndpoint, keyEnc);
                if (sharedEntry != null && StringUtils.hasText(auditModel)) {
                    upsertBinding(AiPurpose.AUDIT_LLM, sharedEntry.getId(), auditModel.trim());
                }
                if (sharedEntry != null && StringUtils.hasText(ragModel)) {
                    upsertBinding(AiPurpose.RAG_LLM, sharedEntry.getId(), ragModel.trim());
                }
                if (sharedEntry != null && StringUtils.hasText(embedModel)) {
                    upsertBinding(AiPurpose.RAG_EMBEDDING, sharedEntry.getId(), embedModel.trim());
                }
            }
        }

        // ② Security Agent 模型 → DASHSCOPE 条目 + SECURITY_AGENT 绑定（ADR-4）
        SecurityAgentModelConfig agentConfig = securityAgentConfigRepository.findTopByOrderByIdAsc().orElse(null);
        if (agentConfig != null && (StringUtils.hasText(agentConfig.getApiKeyEncrypted())
                || StringUtils.hasText(agentConfig.getEndpoint()))) {
            String agentEndpoint = StringUtils.hasText(agentConfig.getEndpoint())
                    ? agentConfig.getEndpoint().trim()
                    : "https://dashscope.aliyuncs.com";
            AiProviderEntry agentEntry = findOrCreateEntry("Security Agent（迁移）",
                    LlmProtocol.DASHSCOPE.name(), "dashscope", agentEndpoint,
                    agentConfig.getApiKeyEncrypted());
            if (agentEntry != null && StringUtils.hasText(agentConfig.getModelName())) {
                upsertBinding(AiPurpose.SECURITY_AGENT, agentEntry.getId(),
                        agentConfig.getModelName().trim());
            }
        }

        // ③ 技能引擎 DEDICATED 完整 → 条目 + SKILL_ENGINE 绑定，来源切 SHARED（行为等价：同端点同模型）
        SkillEngineConfig skillConfig = skillEngineConfigRepository
                .findById(SkillEngineConfig.SINGLETON_ID).orElse(null);
        if (skillConfig != null
                && isDedicated(skillConfig)
                && StringUtils.hasText(skillConfig.getSkillEndpoint())
                && StringUtils.hasText(skillConfig.getSkillModel())) {
            LlmProtocol protocol = LlmProtocol.parse(skillConfig.getSkillProtocol(),
                    LlmProtocol.OPENAI_COMPATIBLE);
            AiProviderEntry skillEntry = findOrCreateEntry("技能引擎直连（迁移）", protocol.name(), "",
                    skillConfig.getSkillEndpoint().trim(), skillConfig.getSkillApiKeyEncrypted());
            if (skillEntry != null) {
                upsertBinding(AiPurpose.SKILL_ENGINE, skillEntry.getId(),
                        skillConfig.getSkillModel().trim());
                skillConfig.setSkillModelSource("SHARED");
                skillEngineConfigRepository.save(skillConfig);
            }
        }

        created = sharedEntry != null ? 1 : 0;

        // 旧中性键置 disabled（保留值供版本回滚；注册表读路径不再依赖）
        disableQuietly("LLM_PROVIDER_ID");
        disableQuietly("LLM_PROVIDER_ALIAS");
        disableQuietly("LLM_PROVIDER_PROTOCOL");
        disableQuietly("LLM_PROVIDER_ENDPOINT");
        disableQuietly("LLM_PROVIDER_API_KEY_ENC");
        return created;
    }

    /** 已存在同名条目则复用（幂等）；否则新建。密文直接复用（同一 SecurityAgentSecretCipher）。 */
    private AiProviderEntry findOrCreateEntry(String entryName, String protocol, String alias,
                                               String endpoint, String apiKeyEncrypted) {
        AiProviderEntry entry = entryRepository.findAll().stream()
                .filter(e -> entryName.equals(e.getEntryName()))
                .findFirst().orElse(null);
        if (entry != null) {
            return entry;
        }
        entry = new AiProviderEntry();
        entry.setEntryName(entryName);
        entry.setProtocol(protocol);
        entry.setProviderAlias(alias != null ? alias : "");
        entry.setEndpoint(endpoint != null ? endpoint : "");
        if (StringUtils.hasText(apiKeyEncrypted)) {
            entry.setApiKeyEncrypted(apiKeyEncrypted.trim());
        }
        entry.setEnabled(Boolean.TRUE);
        AiProviderEntry saved = entryRepository.save(entry);
        log.info("注册表迁移：新建条目 {}（{}）", saved.getEntryName(), saved.getProtocol());
        return saved;
    }

    private void upsertBinding(AiPurpose purpose, Long entryId, String modelName) {
        AiPurposeBinding existing = bindingRepository.findById(purpose.name()).orElse(null);
        if (existing != null) {
            return;
        }
        AiPurposeBinding binding = new AiPurposeBinding();
        binding.setPurpose(purpose.name());
        binding.setEntryId(entryId);
        binding.setModelName(modelName);
        binding.setEnabled(Boolean.TRUE);
        binding.setUpdatedBy("migration-v2");
        bindingRepository.save(binding);
        log.info("注册表迁移：用途 {} 绑定条目 {} 模型 {}", purpose, entryId, modelName);
    }

    private String encryptIfPresent(String plainKey) {
        String plain = read(plainKey);
        if (!StringUtils.hasText(plain)) {
            return "";
        }
        try {
            return secretCipher.encrypt(plain.trim());
        } catch (Exception e) {
            log.warn("迁移加密 {} 失败: {}", plainKey, e.getMessage());
            return "";
        }
    }

    private void disableQuietly(String key) {
        try {
            EnvVariable ev = envRepo.findByVarName(key).orElse(null);
            if (ev != null && Boolean.TRUE.equals(ev.isEnabled())) {
                ev.setEnabled(false);
                envRepo.save(ev);
            }
        } catch (Exception e) {
            log.warn("禁用旧键 {} 失败（不影响迁移）: {}", key, e.getMessage());
        }
    }

    private boolean acquireLock() {
        String state = read(STATE_KEY);
        if (StringUtils.hasText(state)) {
            try {
                JSONObject json = JSONObject.parseObject(state);
                String status = json.getString("status");
                long startedAt = json.getLongValue("startedAt");
                if ("SUCCESS".equals(status)) {
                    return false;
                }
                if ("RUNNING".equals(status)
                        && System.currentTimeMillis() - startedAt < STALE_RUNNING_MS) {
                    return false;
                }
            } catch (Exception ignored) {
                // 状态损坏视为可抢锁
            }
        }
        JSONObject running = new JSONObject();
        running.put("status", "RUNNING");
        running.put("startedAt", System.currentTimeMillis());
        write(STATE_KEY, running.toJSONString(), "模型注册表迁移状态 v2");
        return true;
    }

    private void markState(String status, String error) {
        JSONObject json = new JSONObject();
        json.put("status", status);
        json.put("finishedAt", System.currentTimeMillis());
        if (error != null) {
            json.put("error", error);
        }
        write(STATE_KEY, json.toJSONString(), "模型注册表迁移状态 v2");
    }

    private String read(String key) {
        EnvVariable ev = envRepo.findByVarName(key).orElse(null);
        return ev != null && Boolean.TRUE.equals(ev.isEnabled()) && StringUtils.hasText(ev.getVarValue())
                ? ev.getVarValue().trim() : "";
    }

    private void write(String key, String value, String description) {
        EnvVariable ev = envRepo.findByVarName(key).orElse(new EnvVariable());
        ev.setVarName(key);
        ev.setVarValue(value);
        ev.setVarType("JSON".equals(ev.getVarType()) || key.equals(STATE_KEY) ? "JSON" : "STRING");
        ev.setEnabled(true);
        if (!StringUtils.hasText(ev.getVarDescription())) {
            ev.setVarDescription(description);
        }
        envRepo.save(ev);
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return "";
    }

    /** DEDICATED 判定（与 SkillEngineConfigService 语义一致，避免循环依赖）。 */
    static boolean isDedicated(SkillEngineConfig config) {
        return config != null && "DEDICATED".equalsIgnoreCase(
                config.getSkillModelSource() == null ? "" : config.getSkillModelSource());
    }
}
