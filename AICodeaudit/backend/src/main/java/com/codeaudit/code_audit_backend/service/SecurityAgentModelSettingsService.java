package com.codeaudit.code_audit_backend.service;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerConfigClient;
import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerRuntimeConfig;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentModelSettingsUpdateDTO;
import com.codeaudit.code_audit_backend.dto.SecurityAgentReviewerConfigStatusDTO;
import com.codeaudit.code_audit_backend.model.SecurityAgentModelConfig;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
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

@Service
@RequiredArgsConstructor
@Slf4j
public class SecurityAgentModelSettingsService {

    private final SecurityAgentModelConfigRepository repository;
    private final SecurityAgentSecretCipher secretCipher;
    private final SecurityAgentReviewerConfigClient sidecarClient;

    public SecurityAgentModelSettingsDTO getSettings() {
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        return toDto(config, sidecarClient.status());
    }

    @Transactional
    public SecurityAgentModelSettingsDTO updateSettings(SecurityAgentModelSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        applyUpdate(config, update);
        validate(config);
        SecurityAgentModelConfig saved = repository.save(config);
        SecurityAgentReviewerConfigStatusDTO status;
        try {
            status = sidecarClient.update(toRuntime(saved));
        } catch (RuntimeException error) {
            status = unavailable(error);
        }
        return toDto(saved, status);
    }

    public Map<String, Object> test(SecurityAgentModelSettingsUpdateDTO update) {
        SecurityAgentModelConfig preview = copyOf(
                repository.findTopByOrderByIdAsc().orElseGet(this::defaults));
        if (update != null) {
            applyUpdate(preview, update);
        }
        validate(preview);
        try {
            return sidecarClient.test(toRuntime(preview));
        } catch (RuntimeException error) {
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "模型连接测试失败: " + safeMessage(error));
            return result;
        }
    }

    public SecurityAgentReviewerConfigStatusDTO sync() {
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        validate(config);
        try {
            return sidecarClient.update(toRuntime(config));
        } catch (RuntimeException error) {
            return unavailable(error);
        }
    }

    public List<Map<String, String>> listModels() {
        SecurityAgentModelConfig current = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        List<Map<String, String>> models = new ArrayList<Map<String, String>>();
        addModel(models, current.getModelName(), "当前配置");
        addModel(models, "qwen-plus", "通义千问 Plus");
        addModel(models, "qwen-max", "通义千问 Max");
        addModel(models, "qwen-turbo", "通义千问 Turbo");
        return models;
    }

    public void reconcileIfNeeded() {
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc().orElse(null);
        if (config == null) {
            return;
        }
        SecurityAgentReviewerConfigStatusDTO status = sidecarClient.status();
        if (needsSync(config, status)) {
            try {
                sidecarClient.update(toRuntime(config));
                log.info("Security Agent Sidecar runtime model configuration reconciled");
            } catch (RuntimeException error) {
                log.warn("Security Agent Sidecar configuration reconciliation failed: {}",
                        safeMessage(error));
            }
        }
    }

    private void applyUpdate(SecurityAgentModelConfig config,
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

    private void validate(SecurityAgentModelConfig config) {
        if (!"DASHSCOPE".equals(normalizeProvider(config.getProvider()))) {
            throw new IllegalArgumentException("当前仅支持 DASHSCOPE Provider");
        }
        if (!StringUtils.hasText(config.getModelName())) {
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
        if (Boolean.TRUE.equals(config.getModelEnabled())
                && !StringUtils.hasText(config.getApiKeyEncrypted())) {
            throw new IllegalArgumentException("启用模型前必须配置 DashScope API Key");
        }
    }

    private boolean needsSync(SecurityAgentModelConfig config,
                              SecurityAgentReviewerConfigStatusDTO status) {
        if (status == null || "UNAVAILABLE".equals(status.getState())) {
            return false;
        }
        return !same(config.getProvider(), status.getProvider())
                || !same(config.getEndpoint(), status.getEndpoint())
                || !same(config.getModelName(), status.getModelName())
                || Boolean.TRUE.equals(config.getModelEnabled()) != status.isModelEnabled()
                || Math.abs(config.getTemperature() - status.getTemperature()) > 0.0001D
                || Boolean.TRUE.equals(config.getFailOpen()) != status.isFailOpen()
                || config.getMaxCandidates().intValue() != status.getMaxCandidates()
                || Math.abs(config.getMinConfidence() - status.getMinConfidence()) > 0.0001D
                || Boolean.TRUE.equals(config.getIncludeEvidence()) != status.isIncludeEvidence()
                || StringUtils.hasText(config.getApiKeyEncrypted()) != status.isApiKeyConfigured();
    }

    private SecurityAgentReviewerRuntimeConfig toRuntime(SecurityAgentModelConfig config) {
        return SecurityAgentReviewerRuntimeConfig.builder()
                .provider(normalizeProvider(config.getProvider()))
                .endpoint(value(config.getEndpoint()))
                .apiKey(secretCipher.decrypt(config.getApiKeyEncrypted()))
                .clearApiKey(!StringUtils.hasText(config.getApiKeyEncrypted()))
                .modelName(config.getModelName())
                .modelEnabled(Boolean.TRUE.equals(config.getModelEnabled()))
                .temperature(config.getTemperature())
                .failOpen(Boolean.TRUE.equals(config.getFailOpen()))
                .maxCandidates(config.getMaxCandidates())
                .minConfidence(config.getMinConfidence())
                .includeEvidence(Boolean.TRUE.equals(config.getIncludeEvidence()))
                .build();
    }

    private SecurityAgentModelSettingsDTO toDto(
            SecurityAgentModelConfig config,
            SecurityAgentReviewerConfigStatusDTO status) {
        SecurityAgentModelSettingsDTO dto = new SecurityAgentModelSettingsDTO();
        boolean keyConfigured = StringUtils.hasText(config.getApiKeyEncrypted());
        dto.setProvider(normalizeProvider(config.getProvider()));
        dto.setEndpoint(value(config.getEndpoint()));
        dto.setApiKeyConfigured(keyConfigured);
        dto.setApiKeyMasked(keyConfigured ? "********" : "");
        dto.setModelName(config.getModelName());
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
