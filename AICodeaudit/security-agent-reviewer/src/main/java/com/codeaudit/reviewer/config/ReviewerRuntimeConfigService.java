package com.codeaudit.reviewer.config;

import com.codeaudit.reviewer.model.ReviewerConfigRequest;
import com.codeaudit.reviewer.model.ReviewerConfigStatus;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicReference;

@Service
public class ReviewerRuntimeConfigService {

    private final AtomicReference<ReviewerRuntimeConfig> current;

    public ReviewerRuntimeConfigService(ReviewerProperties properties) {
        current = new AtomicReference<>(new ReviewerRuntimeConfig(
                normalizeProvider(properties.getProvider()),
                trim(properties.getEndpoint()),
                trim(properties.getApiKey()),
                defaultValue(properties.getChatModel(), "qwen-plus"),
                properties.isModelEnabled(),
                clamp(properties.getTemperature(), 0D, 2D),
                properties.isFailOpen(),
                clamp(properties.getMaxCandidates(), 1, 200),
                clamp(properties.getMinConfidence(), 0D, 1D),
                properties.isIncludeEvidence(),
                Instant.now()));
    }

    public ReviewerRuntimeConfig snapshot() {
        return current.get();
    }

    public ReviewerRuntimeConfig preview(ReviewerConfigRequest request) {
        if (request == null) {
            return snapshot();
        }
        ReviewerRuntimeConfig existing = snapshot();
        String apiKey = Boolean.TRUE.equals(request.getClearApiKey())
                ? ""
                : (StringUtils.hasText(request.getApiKey())
                        ? request.getApiKey().trim()
                        : existing.getApiKey());
        return new ReviewerRuntimeConfig(
                request.getProvider() != null
                        ? normalizeProvider(request.getProvider())
                        : existing.getProvider(),
                request.getEndpoint() != null ? trim(request.getEndpoint()) : existing.getEndpoint(),
                apiKey,
                request.getModelName() != null
                        ? defaultValue(request.getModelName(), "qwen-plus")
                        : existing.getModelName(),
                request.getModelEnabled() != null
                        ? request.getModelEnabled()
                        : existing.isModelEnabled(),
                request.getTemperature() != null
                        ? clamp(request.getTemperature(), 0D, 2D)
                        : existing.getTemperature(),
                request.getFailOpen() != null ? request.getFailOpen() : existing.isFailOpen(),
                request.getMaxCandidates() != null
                        ? clamp(request.getMaxCandidates(), 1, 200)
                        : existing.getMaxCandidates(),
                request.getMinConfidence() != null
                        ? clamp(request.getMinConfidence(), 0D, 1D)
                        : existing.getMinConfidence(),
                request.getIncludeEvidence() != null
                        ? request.getIncludeEvidence()
                        : existing.isIncludeEvidence(),
                Instant.now());
    }

    public ReviewerConfigStatus apply(ReviewerConfigRequest request) {
        ReviewerRuntimeConfig updated = preview(request);
        validate(updated);
        current.set(updated);
        return status(updated);
    }

    public ReviewerConfigStatus status() {
        return status(snapshot());
    }

    public void validate(ReviewerRuntimeConfig config) {
        if (!"DASHSCOPE".equals(config.getProvider())) {
            throw new IllegalArgumentException("当前仅支持 DASHSCOPE Provider");
        }
        if (!StringUtils.hasText(config.getModelName())) {
            throw new IllegalArgumentException("模型名称不能为空");
        }
        if (config.isModelEnabled() && !StringUtils.hasText(config.getApiKey())) {
            throw new IllegalArgumentException("启用模型前必须配置 DashScope API Key");
        }
    }

    public ReviewerConfigStatus status(ReviewerRuntimeConfig config) {
        ReviewerConfigStatus status = new ReviewerConfigStatus();
        boolean keyConfigured = StringUtils.hasText(config.getApiKey());
        status.setProvider(config.getProvider());
        status.setEndpoint(config.getEndpoint());
        status.setApiKeyConfigured(keyConfigured);
        status.setModelName(config.getModelName());
        status.setModelEnabled(config.isModelEnabled());
        status.setTemperature(config.getTemperature());
        status.setFailOpen(config.isFailOpen());
        status.setMaxCandidates(config.getMaxCandidates());
        status.setMinConfidence(config.getMinConfidence());
        status.setIncludeEvidence(config.isIncludeEvidence());
        status.setUpdatedAt(config.getUpdatedAt());
        if (!config.isModelEnabled()) {
            status.setState("DISABLED");
            status.setMessage("模型复核未启用，使用本地启发式筛选");
        } else if (!keyConfigured) {
            status.setState("INVALID");
            status.setMessage("模型已启用但 API Key 未配置");
        } else {
            status.setState("READY");
            status.setMessage("模型运行时配置已就绪");
        }
        return status;
    }

    private String normalizeProvider(String value) {
        return defaultValue(value, "DASHSCOPE").toUpperCase(Locale.ROOT);
    }

    private String defaultValue(String value, String fallback) {
        return StringUtils.hasText(value) ? value.trim() : fallback;
    }

    private String trim(String value) {
        return value == null ? "" : value.trim();
    }

    private double clamp(double value, double min, double max) {
        return Math.max(min, Math.min(max, value));
    }

    private int clamp(int value, int min, int max) {
        return Math.max(min, Math.min(max, value));
    }
}
