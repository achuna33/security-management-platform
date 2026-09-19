package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.audit.ai.engine.SkillEngineConfigService;
import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import com.codeaudit.code_audit_backend.entity.SkillEngineConfig;
import com.codeaudit.code_audit_backend.utils.MaskingUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.List;

@Component
@Order(4)
@RequiredArgsConstructor
public class SkillEngineConfigSourceCollector implements AiConfigSourceCollector {

    public static final String SOURCE_KEY = "skill-engine";

    private final SkillEngineConfigService configService;

    @Override
    public String sourceKey() {
        return SOURCE_KEY;
    }

    @Override
    public String module() {
        return "技能检测引擎";
    }

    @Override
    public String purpose() {
        return "SKILL/DIFY 模式与直连参数";
    }

    @Override
    public List<AiConfigOverviewEntryDTO> collect() {
        SkillEngineConfig config = configService.get();
        String plainKey = configService.decryptApiKey(config);
        AiConfigOverviewEntryDTO entry = AiConfigOverviewSupport.baseEntry(this);
        entry.setProvider(AiConfigOverviewSupport.blankToNull(config.getSkillProtocol()));
        entry.setEndpoint(AiConfigOverviewSupport.blankToNull(config.getSkillEndpoint()));
        entry.setModelName(AiConfigOverviewSupport.blankToNull(config.getSkillModel()));
        boolean keyConfigured = StringUtils.hasText(config.getSkillApiKeyEncrypted());
        entry.setKeyConfigured(Boolean.valueOf(keyConfigured));
        entry.setKeyMasked(StringUtils.hasText(plainKey) ? MaskingUtil.mask(plainKey) : null);
        entry.setConfigured(Boolean.valueOf(configService.isSkillEngineReady(config)));
        entry.setLastTestResult(AiConfigOverviewSupport.blankToNull(config.getTestStatus()));
        entry.setLastTestAt(config.getTestAt() == null ? null : config.getTestAt().toInstant());
        entry.setUpdatedAt(config.getUpdateTime() == null ? null : config.getUpdateTime().toInstant());
        entry.getExtra().put("skillMode", config.getSkillMode());
        entry.getExtra().put("skillModelSource", config.getSkillModelSource());
        return Collections.singletonList(entry);
    }
}
