package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import com.codeaudit.code_audit_backend.model.SecurityAgentModelConfig;
import com.codeaudit.code_audit_backend.repository.SecurityAgentModelConfigRepository;
import com.codeaudit.code_audit_backend.security.SecurityAgentSecretCipher;
import com.codeaudit.code_audit_backend.utils.MaskingUtil;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.time.ZoneId;
import java.util.Collections;
import java.util.List;

/**
 * Reads the Security Agent model row from the repository only — never calls the sidecar (no upstream probe).
 */
@Component
@Order(2)
@RequiredArgsConstructor
@Slf4j
public class SecurityAgentModelConfigSourceCollector implements AiConfigSourceCollector {

    public static final String SOURCE_KEY = "security-agent-model";

    private final SecurityAgentModelConfigRepository repository;
    private final SecurityAgentSecretCipher secretCipher;

    @Override
    public String sourceKey() {
        return SOURCE_KEY;
    }

    @Override
    public String module() {
        return "Security Agent 模型";
    }

    @Override
    public String purpose() {
        return "Security Agent 评审模型";
    }

    @Override
    public List<AiConfigOverviewEntryDTO> collect() {
        SecurityAgentModelConfig config = repository.findTopByOrderByIdAsc().orElse(null);
        AiConfigOverviewEntryDTO entry = AiConfigOverviewSupport.baseEntry(this);
        if (config == null) {
            entry.setKeyConfigured(Boolean.FALSE);
            entry.setConfigured(Boolean.FALSE);
            return Collections.singletonList(entry);
        }
        String plainKey = decryptKey(config.getApiKeyEncrypted());
        boolean keyConfigured = StringUtils.hasText(config.getApiKeyEncrypted());
        entry.setProvider(AiConfigOverviewSupport.blankToNull(config.getProvider()));
        entry.setEndpoint(AiConfigOverviewSupport.blankToNull(config.getEndpoint()));
        entry.setModelName(AiConfigOverviewSupport.blankToNull(config.getModelName()));
        entry.setKeyConfigured(Boolean.valueOf(keyConfigured));
        entry.setKeyMasked(StringUtils.hasText(plainKey) ? MaskingUtil.mask(plainKey) : null);
        boolean configured = Boolean.TRUE.equals(config.getModelEnabled()) && keyConfigured
                && StringUtils.hasText(config.getModelName());
        entry.setConfigured(Boolean.valueOf(configured));
        entry.setLastTestResult(null);
        entry.setLastTestAt(null);
        entry.setUpdatedAt(config.getUpdatedAt() == null
                ? null
                : config.getUpdatedAt().atZone(ZoneId.systemDefault()).toInstant());
        return Collections.singletonList(entry);
    }

    private String decryptKey(String encrypted) {
        if (!StringUtils.hasText(encrypted)) {
            return null;
        }
        try {
            String plain = secretCipher.decrypt(encrypted);
            return StringUtils.hasText(plain) ? plain.trim() : null;
        } catch (Exception ex) {
            log.warn("Security Agent API key decrypt failed: {}", ex.toString());
            return null;
        }
    }
}
