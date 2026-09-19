package com.codeaudit.code_audit_backend.service.aiprovider;

import com.codeaudit.code_audit_backend.audit.ai.engine.LlmProtocol;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.entity.AiProviderEntry;
import com.codeaudit.code_audit_backend.entity.AiPurposeBinding;
import com.codeaudit.code_audit_backend.repository.AiProviderEntryRepository;
import com.codeaudit.code_audit_backend.repository.AiPurposeBindingRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.common.error.ErrorCode;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

/**
 * 用途解析路由（§3.4）：resolve(purpose) = 绑定 → 条目 → 协议约束 → 解密 Key。
 * 任何未配置/不可解析均快速失败并返回稳定错误码（沿用 §7.6 风格），不静默降级、不静默用错模型。
 * 明文 Key 仅解析瞬间存在于返回对象中，调用方不得落日志/落库。
 */
@Component
@Slf4j
@RequiredArgsConstructor
public class AiModelRouter {

    public static final String NEW_SETTINGS_PAGE_HINT = "设置→模型与密钥";

    private final AiPurposeBindingRepository bindingRepository;
    private final AiProviderEntryRepository entryRepository;
    private final SecurityAgentSecretCipher secretCipher;

    /** 解析结果：ok=false 时 message 为面向用户的可读指引（含稳定 errorCode）。 */
    @Data
    public static class Resolution {
        private boolean ok;
        private String message = "";
        private ErrorCode errorCode;
        private AiPurpose purpose;
        private AiPurposeBinding binding;
        private AiProviderEntry entry;
        private LlmProtocol protocol;
        /** 已解密明文，仅内存使用；未配置为空串 */
        private String apiKey = "";
        private boolean apiKeyConfigured;

        public static Resolution fail(ErrorCode errorCode, String message) {
            Resolution resolution = new Resolution();
            resolution.setOk(false);
            resolution.setErrorCode(errorCode);
            resolution.setMessage(message != null ? message : "");
            return resolution;
        }
    }

    /**
     * 解析用途绑定的生效模型四元组。strict=false 时不抛异常、返回 fail 结果（供就绪检查/展示）。
     */
    public Resolution resolve(AiPurpose purpose) {
        AiPurposeBinding binding = bindingRepository.findById(purpose.name()).orElse(null);
        if (binding == null || !Boolean.TRUE.equals(binding.getEnabled()) || !StringUtils.hasText(binding.getModelName())) {
            return Resolution.fail(ErrorCode.AI_PURPOSE_BINDING_MISSING,
                    purpose.getLabel() + " 未绑定模型：请到 " + NEW_SETTINGS_PAGE_HINT + " 完成用途分配");
        }
        AiProviderEntry entry = binding.getEntryId() != null
                ? entryRepository.findById(binding.getEntryId()).orElse(null) : null;
        if (entry == null) {
            return Resolution.fail(ErrorCode.AI_PROVIDER_ENTRY_MISSING,
                    purpose.getLabel() + " 绑定的模型条目已不存在：请到 " + NEW_SETTINGS_PAGE_HINT + " 重新绑定");
        }
        if (!Boolean.TRUE.equals(entry.getEnabled())) {
            return Resolution.fail(ErrorCode.AI_PROVIDER_ENTRY_DISABLED,
                    purpose.getLabel() + " 绑定的模型条目已停用：请到 " + NEW_SETTINGS_PAGE_HINT + " 启用或更换条目");
        }
        LlmProtocol protocol = LlmProtocol.parse(entry.getProtocol(), null);
        if (protocol == null) {
            return Resolution.fail(ErrorCode.SHARED_PROVIDER_UNSUPPORTED,
                    "条目「" + entry.getEntryName() + "」协议无法识别（" + entry.getProtocol() + "）");
        }
        if (!purpose.supports(protocol)) {
            return Resolution.fail(ErrorCode.AI_PROVIDER_PROTOCOL_UNSUPPORTED,
                    purpose.getLabel() + " 不支持条目「" + entry.getEntryName() + "」的协议（"
                            + protocol.getLabel() + "，支持：" + purpose.getSupportedProtocols() + "）");
        }
        if (!StringUtils.hasText(entry.getEndpoint())) {
            return Resolution.fail(ErrorCode.SHARED_ENDPOINT_MISSING,
                    "条目「" + entry.getEntryName() + "」缺少服务端点：请到 " + NEW_SETTINGS_PAGE_HINT + " 补齐");
        }

        Resolution resolution = new Resolution();
        resolution.setOk(true);
        resolution.setPurpose(purpose);
        resolution.setBinding(binding);
        resolution.setEntry(entry);
        resolution.setProtocol(protocol);
        resolution.setApiKeyConfigured(StringUtils.hasText(entry.getApiKeyEncrypted()));
        if (resolution.isApiKeyConfigured()) {
            try {
                String decrypted = secretCipher.decrypt(entry.getApiKeyEncrypted());
                resolution.setApiKey(decrypted != null ? decrypted : "");
                if (!StringUtils.hasText(resolution.getApiKey())) {
                    resolution.setApiKey("");
                }
            } catch (Exception e) {
                log.warn("模型条目「{}」API Key 解密失败: {}", entry.getEntryName(), e.getMessage());
                resolution.setApiKey("");
            }
        }
        return resolution;
    }

    /** 静默解析（不记 warn）：绑定缺失/未迁移时返回 null，供适配层降级到旧键路径（回滚通道，§5.4）。 */
    public Resolution resolveQuietly(AiPurpose purpose) {
        try {
            Resolution resolution = resolve(purpose);
            return resolution.isOk() ? resolution : null;
        } catch (Exception e) {
            log.warn("用途 {} 解析异常（降级旧键路径）: {}", purpose, e.getMessage());
            return null;
        }
    }

    /** 用途是否已有绑定行（区别于"可解析"：绑定存在但条目失效时为 true）。 */
    public boolean hasBinding(AiPurpose purpose) {
        return bindingRepository.existsById(purpose.name());
    }

    /** 条目 → 规范化 providerId（复用共享匹配逻辑；无法匹配时用协议名兜底）。 */
    public static String providerIdOf(AiProviderEntry entry) {
        if (entry == null) {
            return "";
        }
        SharedModelConfigStore.ProviderMatch match = SharedModelConfigStore.matchWithEndpoint(
                StringUtils.hasText(entry.getProviderAlias()) ? entry.getProviderAlias() : entry.getProtocol(),
                entry.getEndpoint());
        return match != null ? match.providerId : entry.getProtocol().trim().toLowerCase();
    }

    /** 条目 + endpoint 的不可逆绑定指纹（§7.1 语义对齐）。 */
    public static String providerBindingOf(AiProviderEntry entry) {
        return SharedModelConfigStore.providerBinding(providerIdOf(entry), entry != null ? entry.getEndpoint() : "");
    }
}
