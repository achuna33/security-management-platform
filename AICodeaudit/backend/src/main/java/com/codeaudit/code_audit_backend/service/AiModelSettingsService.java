package com.codeaudit.code_audit_backend.service;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigResolver;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRegistryCompatService;
import com.codeaudit.code_audit_backend.service.aiprovider.AiPurpose;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 系统设置中的 AI 模型配置：保存 Provider API Key / Endpoint，双写共享键供 NativeAgent 直连。
 * <p>Dify Console 客户端已下线，仅保留本地模型配置读写（旧模型键继续用于解析回退）。</p>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class AiModelSettingsService {

    /** 历史模型键：保留写入以免破坏既有模型解析回退。 */
    static final String KEY_MODEL_API_KEY = "DIFY_MODEL_API_KEY";
    static final String KEY_MODEL_PROVIDER = "DIFY_MODEL_PROVIDER";
    static final String KEY_MODEL_ENDPOINT = "DIFY_MODEL_ENDPOINT";
    static final String KEY_CUSTOM_MODEL_NAME = "DIFY_CUSTOM_MODEL_NAME";
    static final String KEY_MODEL_TYPE = "DIFY_MODEL_TYPE";
    static final String KEY_MODEL_MODE = "DIFY_MODEL_MODE";
    static final String KEY_LLM_RAG = "DIFY_LLM_MODEL_RAG";
    static final String KEY_LLM_AUDIT = "DIFY_LLM_MODEL_AUDIT";
    static final String KEY_EMBED_MODEL = "DIFY_EMBEDDING_MODEL";
    static final String KEY_EMBED_PROVIDER = "DIFY_EMBEDDING_PROVIDER";

    static final String DEFAULT_PROVIDER = "openai_api_compatible";
    static final String DEFAULT_MODEL_TYPE = "llm";
    static final String DEFAULT_MODE = "chat";

    private final EnvVariableRepository envRepo;
    private final SharedModelConfigStore sharedModelConfigStore;
    private final SharedModelConfigResolver sharedModelConfigResolver;
    private final SkillEngineInvoker skillEngineInvoker;
    private final AiModelRegistryCompatService registryCompat;
    private final AiModelRouter aiModelRouter;

    public AiModelSettingsDTO getSettings() {
        AiModelSettingsDTO dto = new AiModelSettingsDTO();
        if (registryCompat.registryActive()) {
            // 注册表读聚合（T3）：模型四元组与模型选择来自条目 + 用途绑定
            AiModelRouter.Resolution audit = aiModelRouter.resolveQuietly(AiPurpose.AUDIT_LLM);
            if (audit != null) {
                dto.setProvider(StringUtils.hasText(audit.getEntry().getProviderAlias())
                        ? audit.getEntry().getProviderAlias() : audit.getProtocol().name());
                dto.setModelEndpoint(audit.getEntry().getEndpoint());
                dto.setModelApiKeyConfigured(audit.isApiKeyConfigured());
                dto.setCustomModelName(audit.getBinding().getModelName());
                dto.setLlmModelAudit(audit.getBinding().getModelName());
            }
            dto.setLlmModelRag(registryCompat.boundModelOrEnv(AiPurpose.RAG_LLM, KEY_LLM_RAG));
            dto.setEmbeddingModel(registryCompat.boundModelOrEnv(AiPurpose.RAG_EMBEDDING, KEY_EMBED_MODEL));
            AiModelRouter.Resolution embed = aiModelRouter.resolveQuietly(AiPurpose.RAG_EMBEDDING);
            dto.setEmbeddingProvider(embed != null && StringUtils.hasText(embed.getEntry().getProviderAlias())
                    ? embed.getEntry().getProviderAlias() : read(KEY_EMBED_PROVIDER, ""));
            dto.setModelType(read(KEY_MODEL_TYPE, DEFAULT_MODEL_TYPE));
            dto.setMode(read(KEY_MODEL_MODE, DEFAULT_MODE));
        } else {
            dto.setProvider(read(KEY_MODEL_PROVIDER, DEFAULT_PROVIDER));
            dto.setModelEndpoint(read(KEY_MODEL_ENDPOINT, ""));
            dto.setModelApiKeyConfigured(StringUtils.hasText(read(KEY_MODEL_API_KEY, ""))
                    || StringUtils.hasText(read(SharedModelConfigStore.KEY_API_KEY_ENC, "")));
            dto.setCustomModelName(read(KEY_CUSTOM_MODEL_NAME, ""));
            dto.setModelType(read(KEY_MODEL_TYPE, DEFAULT_MODEL_TYPE));
            dto.setMode(read(KEY_MODEL_MODE, DEFAULT_MODE));
            dto.setLlmModelRag(read(KEY_LLM_RAG, ""));
            dto.setLlmModelAudit(read(KEY_LLM_AUDIT, ""));
            dto.setEmbeddingModel(read(KEY_EMBED_MODEL, ""));
            dto.setEmbeddingProvider(read(KEY_EMBED_PROVIDER, ""));
        }
        dto.setConfigured(isConfigured(dto));
        return dto;
    }

    @Transactional
    public Map<String, Object> updateSettings(AiModelSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }

        // 写转发（T3，ADR-3）：注册表激活时模型字段转发为「更新条目 + 用途绑定」，不双写旧键
        boolean forwarded = registryCompat.forwardProviderSettings(
                update.getProvider(), update.getModelEndpoint(),
                update.getModelApiKey(), update.getCustomModelName());
        if (forwarded) {
            registryCompat.writeModelSelection(
                    firstNonBlank(update.getLlmModelAudit(), update.getCustomModelName()),
                    update.getLlmModelRag(), update.getEmbeddingModel());
        } else {
            if (update.getProvider() != null) {
                write(KEY_MODEL_PROVIDER, firstNonBlank(update.getProvider(), DEFAULT_PROVIDER), "模型 Provider");
            }
            if (update.getModelEndpoint() != null) {
                write(KEY_MODEL_ENDPOINT, normalizeEndpoint(update.getModelEndpoint()), "模型服务 API Endpoint");
            }
            if (StringUtils.hasText(update.getModelApiKey())) {
                write(KEY_MODEL_API_KEY, update.getModelApiKey().trim(), "模型 Provider API Key");
            }
            if (update.getCustomModelName() != null) {
                write(KEY_CUSTOM_MODEL_NAME, update.getCustomModelName().trim(), "自定义模型名称");
            }
            if (update.getLlmModelRag() != null) {
                write(KEY_LLM_RAG, update.getLlmModelRag().trim(), "RAG生成模型");
            }
            if (update.getLlmModelAudit() != null) {
                write(KEY_LLM_AUDIT, update.getLlmModelAudit().trim(), "代码审计模型");
            }
            if (update.getEmbeddingModel() != null) {
                write(KEY_EMBED_MODEL, update.getEmbeddingModel().trim(), "嵌入模型名称");
            }
            if (update.getEmbeddingProvider() != null) {
                write(KEY_EMBED_PROVIDER, update.getEmbeddingProvider().trim(), "嵌入模型提供商");
            }
        }
        if (update.getModelType() != null) {
            write(KEY_MODEL_TYPE, normalizeModelType(update.getModelType()), "模型类型 llm/text-embedding");
        }
        if (update.getMode() != null) {
            write(KEY_MODEL_MODE, firstNonBlank(update.getMode(), DEFAULT_MODE), "兼容 Provider 对话模式");
        }

        // 双写共享中性键：仅注册表未激活时保留（迁移后注册表为权威，ADR-3）
        if (!forwarded) {
            try {
                sharedModelConfigStore.syncFromEnvSettings();
            } catch (Exception e) {
                log.warn("共享模型配置双写失败（不影响模型配置保存）: {}", e.getMessage());
            }
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("success", true);
        result.put("settings", getSettings());
        return result;
    }

    public Map<String, Object> testConnection() {
        Map<String, Object> result = new LinkedHashMap<>();
        if (!registryCompat.shouldSkipLegacyDualWrite()) {
            try {
                sharedModelConfigStore.syncFromEnvSettings();
            } catch (Exception e) {
                log.warn("测试连接前双写共享配置失败: {}", e.getMessage());
            }
        }
        SharedModelConfig resolved = sharedModelConfigResolver.resolve(null);
        if (resolved == null || !resolved.isOk()) {
            String msg = resolved != null && StringUtils.hasText(resolved.getMessage())
                    ? resolved.getMessage()
                    : "自建 Agent 未就绪：请填写 Provider、Endpoint、API Key 与审计模型";
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, msg);
            return result;
        }
        SkillEngineInvoker.EngineStreamOutcome ping = skillEngineInvoker.testConnection(resolved);
        if (ping != null && ping.getError() == null) {
            result.put("success", true);
            result.put("message", "直连模型成功（" + firstNonBlank(resolved.getModel(), resolved.getProtocol() != null
                    ? resolved.getProtocol().name() : "provider") + "）");
            result.put("endpoint", resolved.getEndpoint());
            result.put("model", resolved.getModel());
            return result;
        }
        String err = ping != null ? ping.getError() : "探测无响应";
        ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, err);
        result.put("endpoint", resolved.getEndpoint());
        result.put("model", resolved.getModel());
        return result;
    }

    public List<Map<String, String>> listAvailableModels(String type) {
        List<Map<String, String>> result = new ArrayList<>();
        boolean embedding = "embedding".equalsIgnoreCase(type) || "text-embedding".equalsIgnoreCase(type);
        if (embedding) {
            addModelOption(result, read(KEY_EMBED_MODEL, ""), read(KEY_EMBED_PROVIDER, ""));
            return result;
        }
        addModelOption(result, read(KEY_LLM_AUDIT, ""), read(KEY_MODEL_PROVIDER, ""));
        addModelOption(result, read(SharedModelConfigStore.KEY_AUDIT_MODEL, ""), read(KEY_MODEL_PROVIDER, ""));
        addModelOption(result, read(KEY_CUSTOM_MODEL_NAME, ""), read(KEY_MODEL_PROVIDER, ""));
        addModelOption(result, read(KEY_LLM_RAG, ""), read(KEY_MODEL_PROVIDER, ""));
        addModelOption(result, read(SharedModelConfigStore.KEY_RAG_MODEL, ""), read(KEY_MODEL_PROVIDER, ""));
        return result;
    }

    private void addModelOption(List<Map<String, String>> result, String model, String provider) {
        if (!StringUtils.hasText(model)) {
            return;
        }
        String value = model.trim();
        for (Map<String, String> existing : result) {
            if (value.equals(existing.get("value"))) {
                return;
            }
        }
        Map<String, String> row = new LinkedHashMap<>();
        row.put("value", value);
        row.put("label", value);
        row.put("provider", provider == null ? "" : provider.trim());
        result.add(row);
    }

    private boolean isConfigured(AiModelSettingsDTO dto) {
        boolean hasModel = StringUtils.hasText(dto.getLlmModelAudit())
                || StringUtils.hasText(dto.getCustomModelName());
        boolean hasEndpoint = StringUtils.hasText(dto.getModelEndpoint());
        return dto.isModelApiKeyConfigured() && hasEndpoint && hasModel;
    }

    private String normalizeEndpoint(String endpoint) {
        if (!StringUtils.hasText(endpoint)) {
            return "";
        }
        String e = endpoint.trim();
        while (e.endsWith("/")) {
            e = e.substring(0, e.length() - 1);
        }
        return e;
    }

    private String normalizeModelType(String type) {
        if (!StringUtils.hasText(type)) {
            return DEFAULT_MODEL_TYPE;
        }
        String t = type.trim().toLowerCase(Locale.ROOT);
        if ("embedding".equals(t) || "text-embedding".equals(t) || "text_embedding".equals(t)) {
            return "text-embedding";
        }
        return "llm";
    }

    private String firstNonBlank(String... values) {
        if (values == null) {
            return null;
        }
        for (String v : values) {
            if (v != null && !v.trim().isEmpty()) {
                return v.trim();
            }
        }
        return null;
    }

    private String read(String key, String defaultVal) {
        return envRepo.findByVarName(key)
                .filter(e -> e.isEnabled() && e.getVarValue() != null && !e.getVarValue().isEmpty())
                .map(EnvVariable::getVarValue)
                .orElse(defaultVal);
    }

    private void write(String key, String value, String desc) {
        EnvVariable ev = envRepo.findByVarName(key).orElse(new EnvVariable());
        ev.setVarName(key);
        ev.setVarValue(value == null ? "" : value.trim());
        ev.setVarType("STRING");
        ev.setEnabled(true);
        if (ev.getVarDescription() == null || ev.getVarDescription().isEmpty()) {
            ev.setVarDescription(desc);
        }
        envRepo.save(ev);
    }
}
