package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;

final class AiConfigOverviewSupport {

    private AiConfigOverviewSupport() {
    }

    static String blankToNull(String value) {
        return StringUtils.hasText(value) ? value.trim() : null;
    }

    static AiConfigOverviewEntryDTO baseEntry(AiConfigSourceCollector collector) {
        AiConfigOverviewEntryDTO entry = new AiConfigOverviewEntryDTO();
        entry.setSourceKey(collector.sourceKey());
        entry.setModule(collector.module());
        entry.setPurpose(collector.purpose());
        entry.setReadStatus(AiConfigOverviewEntryDTO.READ_OK);
        entry.setExtra(new LinkedHashMap<String, Object>());
        return entry;
    }
}
