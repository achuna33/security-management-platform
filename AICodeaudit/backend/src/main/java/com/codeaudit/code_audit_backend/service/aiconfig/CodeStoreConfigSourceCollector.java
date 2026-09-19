package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import com.codeaudit.code_audit_backend.entity.SystemSetting;
import com.codeaudit.code_audit_backend.service.SystemSettingService;
import com.codeaudit.code_audit_backend.utils.MaskingUtil;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.List;

@Component
@Order(6)
@RequiredArgsConstructor
public class CodeStoreConfigSourceCollector implements AiConfigSourceCollector {

    public static final String SOURCE_KEY = "code-store";

    static final String KEY_BACKEND = "ai.audit.code-store-blob-backend";
    static final String KEY_ENDPOINT = "ai.audit.code-store-blob-endpoint";
    static final String KEY_BUCKET = "ai.audit.code-store-blob-bucket";
    static final String KEY_ACCESS = "ai.audit.code-store-blob-access-key";
    static final String KEY_SECRET = "ai.audit.code-store-blob-secret-key";

    private final SystemSettingService systemSettingService;

    @Override
    public String sourceKey() {
        return SOURCE_KEY;
    }

    @Override
    public String module() {
        return "补码内容库存储";
    }

    @Override
    public String purpose() {
        return "正文 blob 后端与对象存储凭据";
    }

    @Override
    public List<AiConfigOverviewEntryDTO> collect() {
        String backend = settingValue(KEY_BACKEND);
        String endpoint = settingValue(KEY_ENDPOINT);
        String bucket = settingValue(KEY_BUCKET);
        String accessKey = settingValue(KEY_ACCESS);
        String secretKey = settingValue(KEY_SECRET);
        String plainKey = StringUtils.hasText(secretKey) ? secretKey : accessKey;
        boolean objectBackend = "object".equalsIgnoreCase(backend);
        boolean keyConfigured = StringUtils.hasText(accessKey) || StringUtils.hasText(secretKey);
        boolean configured = !objectBackend
                || (StringUtils.hasText(endpoint) && StringUtils.hasText(bucket));

        AiConfigOverviewEntryDTO entry = AiConfigOverviewSupport.baseEntry(this);
        entry.setProvider(AiConfigOverviewSupport.blankToNull(backend));
        entry.setEndpoint(AiConfigOverviewSupport.blankToNull(endpoint));
        entry.setModelName(AiConfigOverviewSupport.blankToNull(bucket));
        entry.setKeyConfigured(Boolean.valueOf(keyConfigured));
        entry.setKeyMasked(StringUtils.hasText(plainKey) ? MaskingUtil.mask(plainKey) : null);
        entry.setConfigured(Boolean.valueOf(configured));
        entry.getExtra().put("blobBackend", backend);
        return Collections.singletonList(entry);
    }

    private String settingValue(String key) {
        SystemSetting setting = systemSettingService.getSettingByKey(key);
        if (setting == null || !StringUtils.hasText(setting.getSettingValue())) {
            return null;
        }
        return setting.getSettingValue().trim();
    }
}
