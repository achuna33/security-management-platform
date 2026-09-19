package com.codeaudit.code_audit_backend.service;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerConfigClient;
import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.AiProviderEntryUpsertDTO;
import com.codeaudit.code_audit_backend.dto.AiPurposeBindingUpsertDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentReviewerConfigStatusDTO;
import com.codeaudit.code_audit_backend.model.SecurityAgentModelConfig;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.code_audit_backend.service.aiprovider.AiModelRouter;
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
 * Security Agent 模型设置（T4 收编）：模型四元组（provider/endpoint/apiKey/modelName）
 * 在 SECURITY_AGENT 用途绑定存在时改读注册表（AiModelRouter），Agent 评审专属参数
 * （temperature/failOpen/maxCandidates/minConfidence/includeEvidence/modelEnabled）仍存本表；
 * Sidecar 推送与 Reconciler 语义不变（绑定存在但不可解析时跳过本轮并告警，不推送半配置）。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class SecurityAgentModelSettingsService {

    private final SecurityAgentModelConfigRepository repository;
    private final SecurityAgentSecretCipher secretCipher;
    private final SecurityAgentReviewerConfigClient sidecarClient;
    private final AiModelRouter aiModelRouter;
    private final com.codeaudit.code_audit_backend.service.aiprovider.AiProviderRegistryService registryService;

    /** 生效模型四元组：注册表绑定优先，未绑定时回退本表（迁移前/逃生门）。 */
    @lombok.Data
    static class EffectiveModel {
        private String provider = "DASHSCOPE";
        private String endpoint = "";
        private boolean apiKeyConfigured;
        private String apiKey = "";
        private String modelName = "";
        private boolean fromRegistry;
    }

    private EffectiveModel effectiveModel(SecurityAgentModelConfig config) {
        EffectiveModel view = new EffectiveModel();
        if (aiModelRouter.hasBinding(AiPurpose.SECURITY_AGENT)) {
            AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(AiPurpose.SECURITY_AGENT);
            if (resolution != null) {
                view.setProvider(resolution.getProtocol() != null ? resolution.getProtocol().name() : "DASHSCOPE");
                view.setEndpoint(resolution.getEntry().getEndpoint());
                view.setApiKeyConfigured(resolution.isApiKeyConfigured());
                view.setApiKey(resolution.getApiKey() != null ? resolution.getApiKey() : "");
                view.setModelName(resolution.getBinding().getModelName());
                view.setFromRegistry(true);
                return view;
            }
            // 绑定存在但不可解析：返回空视图，由调用方决定跳过/报错
            view.setFromRegistry(true);
            return view;
        }
        view.setProvider(normalizeProvider(config.getProvider()));
        view.setEndpoint(value(config.getEndpoint()));
        view.setApiKeyConfigured(StringUtils.hasText(config.getApiKeyEncrypted()));
        if (view.isApiKeyConfigured()) {
            try {
                view.setApiKey(secretCipher.decrypt(config.getApiKeyEncrypted()));
            } catch (Exception e) {
                log.warn("Security Agent API Key 解密失败: {}", e.getMessage());
                view.setApiKey("");
            }
        }
        view.setModelName(value(config.getModelName()));
        return view;
    }

    public SecurityAgentModelSettingsDTO getSettings() {
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        return toDto(config, effectiveModel(config), sidecarClient.status());
    }

    @Transactional
    public SecurityAgentModelSettingsDTO updateSettings(SecurityAgentModelSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        applyParamUpdate(config, update);

        boolean useRegistry = aiModelRouter.hasBinding(AiPurpose.SECURITY_AGENT);
        if (useRegistry) {
            forwardModelUpdate(update);
        } else {
            applyModelUpdate(config, update);
        }

        EffectiveModel effective = effectiveModel(config);
        if (effective.isFromRegistry() && !StringUtils.hasText(effective.getModelName())) {
            throw new IllegalArgumentException("Security Agent 用途绑定不可用，请到 设置→模型与密钥 检查条目与绑定");
        }
        validate(config, effective);
        SecurityAgentModelConfig saved = repository.save(config);
        SecurityAgentReviewerConfigStatusDTO status;
        try {
            status = sidecarClient.update(toRuntime(saved, effective));
        } catch (RuntimeException error) {
            status = unavailable(error);
        }
        return toDto(saved, effectiveModel(saved), status);
    }

    public Map<String, Object> test(SecurityAgentModelSettingsUpdateDTO update) {
        SecurityAgentModelConfig preview = copyOf(
                repository.findTopByOrderByIdAsc().orElseGet(this::defaults));
        EffectiveModel effective = effectiveModel(preview);
        if (effective.isFromRegistry() && !StringUtils.hasText(effective.getModelName())) {
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST,
                    "Security Agent 用途绑定不可用，请到 设置→模型与密钥 检查条目与绑定");
            return result;
        }
        if (update != null) {
            applyParamUpdate(preview, update);
            if (!effective.isFromRegistry()) {
                applyModelUpdate(preview, update);
                effective = effectiveModel(preview);
            }
        }
        validate(preview, effective);
        try {
            return sidecarClient.test(toRuntime(preview, effective));
        } catch (RuntimeException error) {
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "模型连接测试失败: " + safeMessage(error));
            return result;
        }
    }

    public SecurityAgentReviewerConfigStatusDTO sync() {
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        EffectiveModel effective = effectiveModel(config);
        validate(config, effective);
        try {
            return sidecarClient.update(toRuntime(config, effective));
        } catch (RuntimeException error) {
            return unavailable(error);
        }
    }

    /** 定时对账：绑定存在但不可解析时跳过本轮（不推送半配置），日志告警。 */
    public void reconcileIfNeeded() {
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc().orElse(null);
        if (config == null) {
            return;
        }
        EffectiveModel effective = effectiveModel(config);
        if (effective.isFromRegistry() && !StringUtils.hasText(effective.getModelName())) {
            log.warn("Security Agent 用途绑定不可解析，跳过本轮 Sidecar 对账（请到 设置→模型与密钥 修复）");
            return;
        }
        SecurityAgentReviewerConfigStatusDTO status = sidecarClient.status();
        if (needsSync(config, effective, status)) {
            try {
                sidecarClient.update(toRuntime(config, effective));
                log.info("Security Agent Sidecar runtime model configuration reconciled");
            } catch (RuntimeException error) {
                log.warn("Security Agent Sidecar configuration reconciliation failed: {}",
                        safeMessage(error));
            }
        }
    }

    /** 写转发（T4）：模型名 → SECURITY_AGENT 绑定；端点/Key → 绑定条目。 */
    private void forwardModelUpdate(SecurityAgentModelSettingsUpdateDTO update) {
        AiModelRouter.Resolution current = aiModelRouter.resolveQuietly(AiPurpose.SECURITY_AGENT);
        Long entryId = current != null && current.getBinding() != null
                ? current.getBinding().getEntryId() : null;
        if (entryId == null) {
            throw new IllegalArgumentException("Security Agent 用途绑定不可用，请到 设置→模型与密钥 修复条目与绑定");
        }
        if (StringUtils.hasText(update.getEndpoint()) || StringUtils.hasText(update.getApiKey())
                || Boolean.TRUE.equals(update.getClearApiKey())) {
            AiProviderEntryUpsertDTO entryUpsert = new AiProviderEntryUpsertDTO();
            if (StringUtils.hasText(update.getEndpoint())) {
                entryUpsert.setEndpoint(update.getEndpoint().trim());
            }
            if (StringUtils.hasText(update.getApiKey())) {
                entryUpsert.setApiKey(update.getApiKey().trim());
            }
            entryUpsert.setClearApiKey(Boolean.TRUE.equals(update.getClearApiKey()) ? Boolean.TRUE : null);
            try {
                registryService.updateEntry(entryId, entryUpsert);
            } catch (Exception e) {
                throw new IllegalArgumentException("Security Agent 条目更新失败: " + e.getMessage());
            }
        }
        if (StringUtils.hasText(update.getModelName())) {
            AiPurposeBindingUpsertDTO bindingUpsert = new AiPurposeBindingUpsertDTO();
            bindingUpsert.setEntryId(entryId);
            bindingUpsert.setModelName(update.getModelName().trim());
            bindingUpsert.setEnabled(Boolean.TRUE);
            try {
                registryService.updateBinding(AiPurpose.SECURITY_AGENT.name(), bindingUpsert);
            } catch (Exception e) {
                throw new IllegalArgumentException("Security Agent 绑定更新失败: " + e.getMessage());
            }
        }
        if (StringUtils.hasText(update.getProvider())
                && !"DASHSCOPE".equalsIgnoreCase(update.getProvider().trim())) {
            throw new IllegalArgumentException("Security Agent 当前仅支持 DASHSCOPE Provider（ADR-4），"
                    + "模型四元组请在 设置→模型与密钥 管理");
        }
    }

    /** Agent 评审专属参数（存本表，不入注册表）。 */
    private void applyParamUpdate(SecurityAgentModelConfig config,
                                  SecurityAgentModelSettingsUpdateDTO update) {
        if (update.getModelEnabled() != null) {
            config.setModelEnabled(update.getModelEnabled());
        }
        if (update.getTemperature() != null) {
            config.setTemperature(update.getTemperature());
        }
        if (update.getFailOpen() != null) {
            config.setFailOpen(update.getFailOpen());
        }
        if (update.getMaxCandidates() != null) {
            config.setMaxCandidates(update.getMaxCandidates());
        }
        if (update.getMinConfidence() != null) {
            config.setMinConfidence(update.getMinConfidence());
        }
        if (update.getIncludeEvidence() != null) {
            config.setIncludeEvidence(update.getIncludeEvidence());
        }
    }

    /** 旧路径：四元组写本表（无 SECURITY_AGENT 绑定时）。 */
    private void applyModelUpdate(SecurityAgentModelConfig config,
                                  SecurityAgentModelSettingsUpdateDTO update) {
        if (update.getProvider() != null) {
            config.setProvider(normalizeProvider(update.getProvider()));
        }
        if (update.getEndpoint() != null) {
            config.setEndpoint(update.getEndpoint().trim());
        }
        if (Boolean.TRUE.equals(update.getClearApiKey())) {
            config.setApiKeyEncrypted(null);
        } else if (StringUtils.hasText(update.getApiKey())) {
            config.setApiKeyEncrypted(secretCipher.encrypt(update.getApiKey().trim()));
        }
        if (update.getModelName() != null) {
            config.setModelName(update.getModelName().trim());
        }
    }

    private void validate(SecurityAgentModelConfig config, EffectiveModel effective) {
        if (!"DASHSCOPE".equals(normalizeProvider(effective.getProvider()))) {
            throw new IllegalArgumentException("当前仅支持 DASHSCOPE Provider");
        }
        if (!StringUtils.hasText(effective.getModelName())) {
            throw new IllegalArgumentException("模型名称不能为空");
        }
        if (config.getTemperature() == null
                || config.getTemperature() < 0D
                || config.getTemperature() > 2D) {
            throw new IllegalArgumentException("temperature 必须在 0 到 2 之间");
        }
        if (config.getMaxCandidates() == null
                || config.getMaxCandidates() < 1
                || config.getMaxCandidates() > 200) {
            throw new IllegalArgumentException("maxCandidates 必须在 1 到 200 之间");
        }
        if (config.getMinConfidence() == null
                || config.getMinConfidence() < 0D
                || config.getMinConfidence() > 1D) {
            throw new IllegalArgumentException("minConfidence 必须在 0 到 1 之间");
        }
        if (Boolean.TRUE.equals(config.getModelEnabled()) && !effective.isApiKeyConfigured()) {
            throw new IllegalArgumentException("启用模型前必须配置 DashScope API Key");
        }
    }

    private boolean needsSync(SecurityAgentModelConfig config, EffectiveModel effective,
                              SecurityAgentReviewerConfigStatusDTO status) {
        if (status == null || "UNAVAILABLE".equals(status.getState())) {
            return false;
        }
        return !same(effective.getProvider(), status.getProvider())
                || !same(effective.getEndpoint(), status.getEndpoint())
                || !same(effective.getModelName(), status.getModelName())
                || Boolean.TRUE.equals(config.getModelEnabled()) != status.isModelEnabled()
                || Math.abs(config.getTemperature() - status.getTemperature()) > 0.0001D
                || Boolean.TRUE.equals(config.getFailOpen()) != status.isFailOpen()
                || config.getMaxCandidates().intValue() != status.getMaxCandidates()
                || Math.abs(config.getMinConfidence() - status.getMinConfidence()) > 0.0001D
                || Boolean.TRUE.equals(config.getIncludeEvidence()) != status.isIncludeEvidence()
                || effective.isApiKeyConfigured() != status.isApiKeyConfigured();
    }

    private SecurityAgentReviewerRuntimeConfig toRuntime(SecurityAgentModelConfig config,
                                                         EffectiveModel effective) {
        return SecurityAgentReviewerRuntimeConfig.builder()
                .provider(normalizeProvider(effective.getProvider()))
                .endpoint(value(effective.getEndpoint()))
                .apiKey(effective.getApiKey())
                .clearApiKey(!effective.isApiKeyConfigured())
                .modelName(effective.getModelName())
                .modelEnabled(Boolean.TRUE.equals(config.getModelEnabled()))
                .temperature(config.getTemperature())
                .failOpen(Boolean.TRUE.equals(config.getFailOpen()))
                .maxCandidates(config.getMaxCandidates())
                .minConfidence(config.getMinConfidence())
                .includeEvidence(Boolean.TRUE.equals(config.getIncludeEvidence()))
                .build();
    }

    public List<Map<String, String>> listModels() {
        SecurityAgentModelConfig current = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        List<Map<String, String>> models = new ArrayList<Map<String, String>>();
        addModel(models, effectiveModel(current).getModelName(), "当前配置");
        addModel(models, "qwen-plus", "通义千问 Plus");
        addModel(models, "qwen-max", "通义千问 Max");
        addModel(models, "qwen-turbo", "通义千问 Turbo");
        return models;
    }

    private SecurityAgentModelSettingsDTO toDto(
            SecurityAgentModelConfig config,
            EffectiveModel effective,
            SecurityAgentReviewerConfigStatusDTO status) {
        SecurityAgentModelSettingsDTO dto = new SecurityAgentModelSettingsDTO();
        dto.setProvider(normalizeProvider(effective.getProvider()));
        dto.setEndpoint(value(effective.getEndpoint()));
        dto.setApiKeyConfigured(effective.isApiKeyConfigured());
        dto.setApiKeyMasked(effective.isApiKeyConfigured() ? "********" : "");
        dto.setModelName(effective.getModelName());
        dto.setModelEnabled(Boolean.TRUE.equals(config.getModelEnabled()));
        dto.setTemperature(config.getTemperature());
        dto.setFailOpen(Boolean.TRUE.equals(config.getFailOpen()));
        dto.setMaxCandidates(config.getMaxCandidates());
        dto.setMinConfidence(config.getMinConfidence());
        dto.setIncludeEvidence(Boolean.TRUE.equals(config.getIncludeEvidence()));
        dto.setUpdatedAt(config.getUpdatedAt());
        dto.setSidecarStatus(status);
        return dto;
    }

    private SecurityAgentModelConfig defaults() {
        return new SecurityAgentModelConfig();
    }

    private SecurityAgentModelConfig copyOf(SecurityAgentModelConfig source) {
        SecurityAgentModelConfig target = defaults();
        target.setId(source.getId());
        target.setProvider(source.getProvider());
        target.setEndpoint(source.getEndpoint());
        target.setApiKeyEncrypted(source.getApiKeyEncrypted());
        target.setModelName(source.getModelName());
        target.setModelEnabled(source.getModelEnabled());
        target.setTemperature(source.getTemperature());
        target.setFailOpen(source.getFailOpen());
        target.setMaxCandidates(source.getMaxCandidates());
        target.setMinConfidence(source.getMinConfidence());
        target.setIncludeEvidence(source.getIncludeEvidence());
        target.setCreatedAt(source.getCreatedAt());
        target.setUpdatedAt(source.getUpdatedAt());
        return target;
    }

    private SecurityAgentReviewerConfigStatusDTO unavailable(RuntimeException error) {
        SecurityAgentReviewerConfigStatusDTO status = new SecurityAgentReviewerConfigStatusDTO();
        status.setState("UNAVAILABLE");
        status.setMessage("Sidecar 配置同步失败: " + safeMessage(error));
        return status;
    }

    private void addModel(List<Map<String, String>> models, String value, String label) {
        if (!StringUtils.hasText(value)) {
            return;
        }
        for (Map<String, String> model : models) {
            if (value.equals(model.get("value"))) {
                return;
            }
        }
        Map<String, String> model = new LinkedHashMap<String, String>();
        model.put("value", value);
        model.put("label", label + " (" + value + ")");
        models.add(model);
    }

    private String normalizeProvider(String provider) {
        return StringUtils.hasText(provider)
                ? provider.trim().toUpperCase(Locale.ROOT)
                : "DASHSCOPE";
    }

    private String value(String value) {
        return value == null ? "" : value.trim();
    }

    private boolean same(String left, String right) {
        return value(left).equals(value(right));
    }

    private String safeMessage(Exception error) {
        String message = error.getMessage();
        if (!StringUtils.hasText(message)) {
            return error.getClass().getSimpleName();
        }
        return message.length() > 240 ? message.substring(0, 240) : message;
    }
}
