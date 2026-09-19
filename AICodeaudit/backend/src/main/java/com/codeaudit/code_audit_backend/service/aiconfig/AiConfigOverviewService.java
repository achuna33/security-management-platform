package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import com.codeaudit.code_audit_backend.dto.AiConfigOverviewResponseDTO;
import com.codeaudit.code_audit_backend.utils.LogUtils;
import com.codeaudit.code_audit_backend.utils.MdcConstants;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.MDC;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Aggregates AI-audit config sources into a whitelist-only read model. No writes, no upstream probes.
 */
@Service
@Slf4j
public class AiConfigOverviewService {

    static final String AUDIT_OPERATION = "查看 AI 配置总览";

    private final List<AiConfigSourceCollector> collectors;

    public AiConfigOverviewService(List<AiConfigSourceCollector> collectors) {
        this.collectors = collectors == null
                ? Collections.<AiConfigSourceCollector>emptyList()
                : collectors;
    }

    public AiConfigOverviewResponseDTO getOverview(String clientIp) {
        List<AiConfigOverviewEntryDTO> entries = new ArrayList<AiConfigOverviewEntryDTO>();
        for (int i = 0; i < collectors.size(); i++) {
            AiConfigSourceCollector collector = collectors.get(i);
            try {
                List<AiConfigOverviewEntryDTO> collected = collector.collect();
                if (collected != null) {
                    entries.addAll(collected);
                }
            } catch (Exception ex) {
                log.warn("AI config source '{}' read failed requestId={}: {}",
                        collector.sourceKey(),
                        MDC.get(MdcConstants.REQUEST_ID),
                        ex.toString());
                entries.add(failedEntry(collector));
            }
        }
        writeViewAudit(clientIp);
        AiConfigOverviewResponseDTO response = new AiConfigOverviewResponseDTO();
        response.setEntries(entries);
        response.setGeneratedAt(Instant.now());
        return response;
    }

    private void writeViewAudit(String clientIp) {
        String ip = StringUtils.hasText(clientIp) ? clientIp : "unknown";
        LogUtils.logAudit(AUDIT_OPERATION, "ip=" + ip);
    }

    static AiConfigOverviewEntryDTO failedEntry(AiConfigSourceCollector collector) {
        AiConfigOverviewEntryDTO entry = new AiConfigOverviewEntryDTO();
        entry.setSourceKey(collector.sourceKey());
        entry.setModule(collector.module());
        entry.setPurpose(collector.purpose());
        entry.setProvider(null);
        entry.setEndpoint(null);
        entry.setModelName(null);
        entry.setKeyConfigured(Boolean.FALSE);
        entry.setKeyMasked(null);
        entry.setConfigured(Boolean.FALSE);
        entry.setLastTestResult(null);
        entry.setLastTestAt(null);
        entry.setUpdatedAt(null);
        entry.setReadStatus(AiConfigOverviewEntryDTO.READ_FAILED);
        Map<String, Object> extra = new LinkedHashMap<String, Object>();
        extra.put("error", AiConfigOverviewEntryDTO.SOURCE_READ_FAILED_COPY);
        entry.setExtra(extra);
        return entry;
    }
}
