package com.codeaudit.code_audit_backend.service.aiprovider;

import com.codeaudit.code_audit_backend.dto.AiProviderEntryUpsertDTO;
import com.codeaudit.code_audit_backend.dto.AiPurposeBindingUpsertDTO;
import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.AiProviderEntryRepository;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 旧配置入口 ↔ 注册表 兼容层（T3，ADR-3：注册表激活后读聚合/写转发，不双写）。
 * <ul>
 *   <li>读：用途模型名优先注册表绑定，无绑定回退旧 env 键；</li>
 *   <li>写：注册表已有条目时转发为「更新条目 + 绑定」，否则返回 false 由调用方走旧 env 写；</li>
 *   <li>供 ModelConfigController（审计页模型选择）、AiModelSettingsService（旧设置页）、
 *       NativeAgentReadinessService、LocalRagEmbeddingService 复用。</li>
 * </ul>
 */
@Service
@Slf4j
@RequiredArgsConstructor
public class AiModelRegistryCompatService {

    private final AiModelRouter aiModelRouter;
    private final AiProviderRegistryService registryService;
    private final AiProviderEntryRepository entryRepository;
    private final EnvVariableRepository envRepo;

    /** 注册表是否已激活（有条目 = 迁移完成或已手工配置）。 */
    public boolean registryActive() {
        return registryService.hasAnyEntry();
    }

    /** 用途模型名：绑定优先，无绑定回退旧 env 键（readOnly，不抛异常）。 */
    public String boundModelOrEnv(AiPurpose purpose, String legacyEnvKey) {
        AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(purpose);
        if (resolution != null && StringUtils.hasText(resolution.getBinding().getModelName())) {
            return resolution.getBinding().getModelName().trim();
        }
        return readEnv(legacyEnvKey);
    }

    /** 用途绑定条目的端点（未绑定/未填返回 null；供跨 Provider 错配判断）。 */
    public String boundEndpointOrNull(AiPurpose purpose) {
        AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(purpose);
        if (resolution == null || resolution.getEntry() == null) {
            return null;
        }
        String endpoint = resolution.getEntry().getEndpoint();
        return StringUtils.hasText(endpoint) ? endpoint.trim() : null;
    }

    /** 审计页模型选择契约（/api/ai-audit/model-config）的读聚合。 */
    public Map<String, String> readModelSelection() {
        Map<String, String> cfg = new LinkedHashMap<>();
        if (registryActive()) {
            cfg.put("llmModelAudit", boundModelOrEnv(AiPurpose.AUDIT_LLM, "DIFY_LLM_MODEL_AUDIT"));
            cfg.put("llmModelRag", boundModelOrEnv(AiPurpose.RAG_LLM, "DIFY_LLM_MODEL_RAG"));
            cfg.put("embeddingModel", boundModelOrEnv(AiPurpose.RAG_EMBEDDING, "DIFY_EMBEDDING_MODEL"));
            AiModelRouter.Resolution embed = aiModelRouter.resolveQuietly(AiPurpose.RAG_EMBEDDING);
            String embedProvider = embed != null && embed.getEntry() != null
                    && StringUtils.hasText(embed.getEntry().getProviderAlias())
                    ? embed.getEntry().getProviderAlias() : readEnv("DIFY_EMBEDDING_PROVIDER");
            cfg.put("embeddingProvider", embedProvider);
            return cfg;
        }
        cfg.put("llmModelRag", readEnv("DIFY_LLM_MODEL_RAG"));
        cfg.put("llmModelAudit", readEnv("DIFY_LLM_MODEL_AUDIT"));
        cfg.put("embeddingModel", readEnv("DIFY_EMBEDDING_MODEL"));
        cfg.put("embeddingProvider", readEnv("DIFY_EMBEDDING_PROVIDER"));
        return cfg;
    }

    /**
     * 审计页/旧设置页的模型选择写转发：llmAudit/llmRag/embedModel → 对应用途绑定。
     * 绑定缺失时挂到 AUDIT_LLM 现有条目或首条目。注册表未激活返回 false（调用方走旧 env 写）。
     */
    @Transactional
    public boolean writeModelSelection(String llmAudit, String llmRag, String embedModel) {
        if (!registryActive()) {
            return false;
        }
        Long defaultEntryId = boundEntryIdOrFirst(AiPurpose.AUDIT_LLM);
        if (defaultEntryId == null) {
            return false;
        }
        if (StringUtils.hasText(llmAudit)) {
            upsertBinding(AiPurpose.AUDIT_LLM, defaultEntryId, llmAudit.trim());
        }
        if (StringUtils.hasText(llmRag)) {
            upsertBinding(AiPurpose.RAG_LLM,
                    boundEntryIdOrFirst(AiPurpose.RAG_LLM) != null
                            ? boundEntryIdOrFirst(AiPurpose.RAG_LLM) : defaultEntryId,
                    llmRag.trim());
        }
        if (StringUtils.hasText(embedModel)) {
            upsertBinding(AiPurpose.RAG_EMBEDDING,
                    boundEntryIdOrFirst(AiPurpose.RAG_EMBEDDING) != null
                            ? boundEntryIdOrFirst(AiPurpose.RAG_EMBEDDING) : defaultEntryId,
                    embedModel.trim());
        }
        return true;
    }

    /** 旧设置页「测试连接前兜底」：注册表激活时无需从 Dify 键双写中性键。 */
    public boolean shouldSkipLegacyDualWrite() {
        return registryActive();
    }

    /** 旧设置页保存时，模型四元组字段转发到 AUDIT_LLM 绑定条目；返回 false = 走旧 env 写。 */
    @Transactional
    public boolean forwardProviderSettings(String provider, String endpoint, String apiKey,
                                           String customModelName) {
        if (!registryActive()) {
            return false;
        }
        Long entryId = boundEntryIdOrFirst(AiPurpose.AUDIT_LLM);
        if (entryId == null) {
            return false;
        }
        AiProviderEntryUpsertDTO upsert = new AiProviderEntryUpsertDTO();
        if (StringUtils.hasText(provider)) {
            upsert.setProviderAlias(provider.trim());
        }
        if (StringUtils.hasText(endpoint)) {
            upsert.setEndpoint(endpoint.trim());
        }
        if (StringUtils.hasText(apiKey)) {
            upsert.setApiKey(apiKey.trim());
        }
        boolean touched = provider != null || endpoint != null || StringUtils.hasText(apiKey);
        if (touched) {
            try {
                registryService.updateEntry(entryId, upsert);
            } catch (Exception e) {
                log.warn("旧设置页写转发失败（保留旧路径）: {}", e.getMessage());
                return false;
            }
        }
        if (StringUtils.hasText(customModelName)) {
            AiProviderEntry entry = entryRepository.findById(entryId).orElse(null);
            if (entry != null) {
                upsertBinding(AiPurpose.AUDIT_LLM, entryId, customModelName.trim());
            }
        }
        return true;
    }

    private void upsertBinding(AiPurpose purpose, Long entryId, String modelName) {
        AiPurposeBindingUpsertDTO upsert = new AiPurposeBindingUpsertDTO();
        upsert.setEntryId(entryId);
        upsert.setModelName(modelName);
        upsert.setEnabled(Boolean.TRUE);
        try {
            registryService.updateBinding(purpose.name(), upsert);
        } catch (Exception e) {
            log.warn("用途 {} 绑定转发失败: {}", purpose, e.getMessage());
        }
    }

    private Long boundEntryIdOrFirst(AiPurpose purpose) {
        AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(purpose);
        if (resolution != null && resolution.getBinding() != null) {
            return resolution.getBinding().getEntryId();
        }
        return entryRepository.findFirstByOrderByIdAsc().map(AiProviderEntry::getId).orElse(null);
    }

    private String readEnv(String key) {
        EnvVariable ev = envRepo.findByVarName(key).orElse(null);
        return ev != null && Boolean.TRUE.equals(ev.isEnabled()) && StringUtils.hasText(ev.getVarValue())
                ? ev.getVarValue().trim() : "";
    }
}
