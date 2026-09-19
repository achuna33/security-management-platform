package com.codeaudit.code_audit_backend.service.aiconfig;

import com.codeaudit.code_audit_backend.audit.ai.skill.AuditSkillRegistry;
import com.codeaudit.code_audit_backend.audit.ai.skill.SkillManifest;
import com.codeaudit.code_audit_backend.dto.AiConfigOverviewEntryDTO;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.Collections;
import java.util.List;

@Component
@Order(3)
@RequiredArgsConstructor
public class AuditSkillsConfigSourceCollector implements AiConfigSourceCollector {

    public static final String SOURCE_KEY = "audit-skills";

    private final AuditSkillRegistry auditSkillRegistry;

    @Override
    public String sourceKey() {
        return SOURCE_KEY;
    }

    @Override
    public String module() {
        return "审计技能";
    }

    @Override
    public String purpose() {
        return "技能清单与项目开关";
    }

    @Override
    public List<AiConfigOverviewEntryDTO> collect() {
        List<SkillManifest> skills = auditSkillRegistry.all();
        int count = skills == null ? 0 : skills.size();
        AiConfigOverviewEntryDTO entry = AiConfigOverviewSupport.baseEntry(this);
        entry.setKeyConfigured(Boolean.FALSE);
        entry.setKeyMasked(null);
        entry.setConfigured(Boolean.valueOf(count > 0));
        entry.getExtra().put("skillCount", Integer.valueOf(count));
        return Collections.singletonList(entry);
    }
}
