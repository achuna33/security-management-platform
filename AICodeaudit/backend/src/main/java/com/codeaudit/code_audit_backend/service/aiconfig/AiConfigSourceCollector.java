package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;

import java.util.List;

/**
 * Read-only adapter for one AI-audit settings source. Implementations must not call upstream providers.
 */
public interface AiConfigSourceCollector {

    String sourceKey();

    String module();

    String purpose();

    List<AiConfigOverviewEntryDTO> collect();
}
