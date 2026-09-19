package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.analysis.aimem.AiMemDocumentStore;
import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.Collections;
import java.util.List;

@Component
@Order(5)
@RequiredArgsConstructor
public class AiMemDocsConfigSourceCollector implements AiConfigSourceCollector {

    public static final String SOURCE_KEY = "ai-mem-docs";

    private final AiMemDocumentStore aiMemDocumentStore;

    @Override
    public String sourceKey() {
        return SOURCE_KEY;
    }

    @Override
    public String module() {
        return "AI 技能文档";
    }

    @Override
    public String purpose() {
        return "审计引擎 Skill/Playbook 文档";
    }

    @Override
    public List<AiConfigOverviewEntryDTO> collect() {
        List<AiMemDocumentStore.DocumentView> docs = aiMemDocumentStore.list();
        int count = docs == null ? 0 : docs.size();
        int overridden = 0;
        if (docs != null) {
            for (int i = 0; i < docs.size(); i++) {
                if (docs.get(i) != null && docs.get(i).isOverridden()) {
                    overridden++;
                }
            }
        }
        AiConfigOverviewEntryDTO entry = AiConfigOverviewSupport.baseEntry(this);
        entry.setKeyConfigured(Boolean.FALSE);
        entry.setKeyMasked(null);
        entry.setConfigured(Boolean.valueOf(count > 0));
        entry.getExtra().put("documentCount", Integer.valueOf(count));
        entry.getExtra().put("overriddenCount", Integer.valueOf(overridden));
        return Collections.singletonList(entry);
    }
}
