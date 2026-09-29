package com.codeaudit.code_audit_backend.service;

import com.codeaudit.common.error.ErrorCode;
import com.codeaudit.common.error.ErrorResultMaps;

import com.codeaudit.code_audit_backend.agent.InProcessSecurityAgentReviewer;
import com.codeaudit.code_audit_backend.agent.SecurityAgentReviewerStatus;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmClient;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmRequest;
import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmResult;
import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineInvoker;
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
 * Security Agent 模型设置（Sidecar 退役版）：复核在平台进程内执行
 * （{@link InProcessSecurityAgentReviewer}），本服务只管参数与展示——
 * SECURITY_AGENT 用途已退役：模型四元组（provider/endpoint/apiKey/modelName）跟随
 * AUDIT_LLM（代码审计）用途绑定解析，评审参数（temperature/failOpen/maxCandidates/
 * minConfidence/includeEvidence/modelEnabled）存本表；本表四元组仅作绑定不可用时的逃生门。
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class SecurityAgentModelSettingsService {

    private static final int TEST_TIMEOUT_SECONDS = 30;

    private final SecurityAgentModelConfigRepository repository;
    private final SecurityAgentSecretCipher secretCipher;
    private final AiModelRouter aiModelRouter;
    private final InProcessSecurityAgentReviewer reviewer;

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
        AiModelRouter.Resolution resolution = aiModelRouter.resolveQuietly(AiPurpose.AUDIT_LLM);
        if (resolution != null) {
            view.setProvider(resolution.getProtocol() != null ? resolution.getProtocol().name() : "DASHSCOPE");
            view.setEndpoint(resolution.getEntry().getEndpoint());
            view.setApiKeyConfigured(resolution.isApiKeyConfigured());
            view.setApiKey(resolution.getApiKey() != null ? resolution.getApiKey() : "");
            view.setModelName(resolution.getBinding().getModelName());
            view.setFromRegistry(true);
            return view;
        }
        // 代码审计绑定不可解析时回退本表（逃生门），由调用方决定跳过/报错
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
        return toDto(config, effectiveModel(config), reviewerStatus(config));
    }

    @Transactional
    public SecurityAgentModelSettingsDTO updateSettings(SecurityAgentModelSettingsUpdateDTO update) {
        if (update == null) {
            throw new IllegalArgumentException("请求体不能为空");
        }
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc()
                .orElseGet(this::defaults);
        applyParamUpdate(config, update);

        EffectiveModel effective = effectiveModel(config);
        if (!effective.isFromRegistry()) {
            // 逃生门：代码审计绑定不可用时模型四元组写本表，评审直连使用
            applyModelUpdate(config, update);
            effective = effectiveModel(config);
        }
        validate(config, effective);
        SecurityAgentModelConfig saved = repository.save(config);
        return toDto(saved, effectiveModel(saved), reviewerStatus(saved));
    }

    /** 连接测试：进程内直连（复用技能引擎三协议客户端），不再代理 Sidecar。 */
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
        if (!effective.isApiKeyConfigured()) {
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "API Key 未配置，请先在 设置→模型与密钥 配置");
            return result;
        }
        LlmProtocol protocol = LlmProtocol.parse(effective.getProvider(), LlmProtocol.DASHSCOPE);
        long startedAt = System.currentTimeMillis();
        try {
            List<AuditLlmMessage> messages = new ArrayList<AuditLlmMessage>();
            messages.add(AuditLlmMessage.user("请仅回答 OK。"));
            AuditLlmRequest request = AuditLlmRequest.builder()
                    .messages(messages)
                    .model(effective.getModelName())
                    .timeoutSeconds(TEST_TIMEOUT_SECONDS)
                    .endpoint(effective.getEndpoint())
                    .apiKey(effective.getApiKey())
                    .userId("security-agent-model-test")
                    .build();
            AuditLlmResult result = SkillEngineInvoker.clientFor(protocol).sendBlocking(request, null);
            long latencyMs = System.currentTimeMillis() - startedAt;
            Map<String, Object> body = new LinkedHashMap<String, Object>();
            if (result != null && result.hasAnswer()
                    && !StringUtils.hasText(result.getError()) && !result.isTimedOut()) {
                body.put("success", true);
                body.put("message", "连接成功（" + protocol.getLabel() + " · " + effective.getModelName() + "）");
                body.put("latencyMs", latencyMs);
            } else {
                body.put("success", false);
                body.put("message", result != null && StringUtils.hasText(result.getError())
                        ? result.getError() : "模型返回空结果");
                body.put("latencyMs", latencyMs);
            }
            return body;
        } catch (RuntimeException error) {
            Map<String, Object> result = new LinkedHashMap<String, Object>();
            ErrorResultMaps.markFailed(result, ErrorCode.BAD_REQUEST, "模型连接测试失败: " + safeMessage(error));
            return result;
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

    /** 逃生门路径：代码审计绑定不可用时四元组写本表。 */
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
        if (!StringUtils.hasText(effective.getModelName())) {
            throw new IllegalArgumentException("模型名称不能为空");
        }
        if (!StringUtils.hasText(effective.getEndpoint())) {
            throw new IllegalArgumentException("模型服务端点不能为空");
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
            throw new IllegalArgumentException("启用模型前必须配置 API Key");
        }
    }

    /** 复核就绪状态：复用进程内复核器本地探针（UP/DEGRADED/UNAVAILABLE/DISABLED）。 */
    private SecurityAgentReviewerConfigStatusDTO reviewerStatus(SecurityAgentModelConfig config) {
        EffectiveModel effective = effectiveModel(config);
        SecurityAgentReviewerStatus probe = reviewer.probe();
        SecurityAgentReviewerConfigStatusDTO status = new SecurityAgentReviewerConfigStatusDTO();
        status.setState(probe.getState());
        status.setMessage(probe.getSummary());
        status.setProvider(effective.getProvider());
        status.setModelName(effective.getModelName());
        status.setApiKeyConfigured(effective.isApiKeyConfigured());
        status.setModelEnabled(Boolean.TRUE.equals(config.getModelEnabled()));
        status.setTemperature(config.getTemperature());
        status.setFailOpen(Boolean.TRUE.equals(config.getFailOpen()));
        status.setMaxCandidates(config.getMaxCandidates());
        status.setMinConfidence(config.getMinConfidence());
        status.setIncludeEvidence(Boolean.TRUE.equals(config.getIncludeEvidence()));
        if (config.getUpdatedAt() != null) {
            status.setUpdatedAt(config.getUpdatedAt()
                    .atZone(java.time.ZoneId.systemDefault()).toInstant());
        }
        return status;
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
        dto.setReviewerStatus(status);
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

    private String safeMessage(Exception error) {
        String message = error.getMessage();
        if (!StringUtils.hasText(message)) {
            return error.getClass().getSimpleName();
        }
        return message.length() > 240 ? message.substring(0, 240) : message;
    }
}
