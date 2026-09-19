package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfig;
import com.codeaudit.code_audit_backend.audit.ai.engine.SharedModelConfigStore;
import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import com.codeaudit.code_audit_backend.dto.AiModelSettingsDTO;
import com.codeaudit.code_audit_backend.entity.EnvVariable;
import com.codeaudit.code_audit_backend.repository.EnvVariableRepository;
import com.codeaudit.code_audit_backend.service.AiModelSettingsService;
import com.codeaudit.code_audit_backend.utils.MaskingUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.List;

@Component
@Order(1)
@RequiredArgsConstructor
public class AiModelConfigSourceCollector implements AiConfigSourceCollector {

    public static final String SOURCE_KEY = "ai-model";

    private final AiModelSettingsService settingsService;
    private final EnvVariableRepository envRepo;
    private final SharedModelConfigStore sharedModelConfigStore;

    @Override
    public String sourceKey() {
        return SOURCE_KEY;
    }

    @Override
    public String module() {
        return "AI 模型配置";
    }

    @Override
    public String purpose() {
        return "NativeAgent 直连审计与 RAG 模型";
    }

    @Override
    public List<AiConfigOverviewEntryDTO> collect() {
        AiModelSettingsDTO settings = settingsService.getSettings();
        String plainKey = readPlainApiKey();
        AiConfigOverviewEntryDTO entry = AiConfigOverviewSupport.baseEntry(this);
        entry.setProvider(AiConfigOverviewSupport.blankToNull(settings.getProvider()));
        entry.setEndpoint(AiConfigOverviewSupport.blankToNull(settings.getModelEndpoint()));
        String modelName = StringUtils.hasText(settings.getLlmModelAudit())
                ? settings.getLlmModelAudit()
                : settings.getCustomModelName();
        entry.setModelName(AiConfigOverviewSupport.blankToNull(modelName));
        boolean keyConfigured = StringUtils.hasText(plainKey) || settings.isModelApiKeyConfigured();
        entry.setKeyConfigured(Boolean.valueOf(keyConfigured));
        entry.setKeyMasked(StringUtils.hasText(plainKey) ? MaskingUtil.mask(plainKey) : null);
        entry.setConfigured(Boolean.valueOf(settings.isConfigured()));
        entry.setLastTestResult(null);
        entry.setLastTestAt(null);
        entry.setUpdatedAt(null);
        return Collections.singletonList(entry);
    }

    private String readPlainApiKey() {
        EnvVariable stored = envRepo.findByVarName("DIFY_MODEL_API_KEY").orElse(null);
        if (stored != null && stored.isEnabled() && StringUtils.hasText(stored.getVarValue())) {
            return stored.getVarValue().trim();
        }
        SharedModelConfig shared = sharedModelConfigStore.readShared();
        if (shared != null && StringUtils.hasText(shared.getApiKey())) {
            return shared.getApiKey().trim();
        }
        return null;
    }
}
