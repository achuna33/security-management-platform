package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.entity.VulnerabilityType;
import com.codeaudit.code_audit_backend.repository.VulnerabilityTypeRepository;
import com.codeaudit.code_audit_backend.util.VulnerabilityTypeCatalog;
import org.springframework.util.StringUtils;

/**
 * SAST / CodeQL 共用：规则类型存权威码，未知值在字典非空时拒绝。
 */
public final class RuleTypeNormalizer {

    private RuleTypeNormalizer() {
    }

    public static String normalizeAndValidate(String ruleType,
                                              String previousType,
                                              VulnerabilityTypeRepository repository) {
        if (!StringUtils.hasText(ruleType)) {
            throw new IllegalArgumentException("规则类型不能为空");
        }
        String trimmed = ruleType.trim();
        if (VulnerabilityTypeCatalog.isKnown(trimmed)) {
            return VulnerabilityTypeCatalog.canonicalize(trimmed);
        }
        if (previousType != null && trimmed.equals(previousType)) {
            return trimmed;
        }
        if (repository == null || repository.count() == 0) {
            return trimmed;
        }
        VulnerabilityType existing = repository.findByTypeNameIgnoreCase(trimmed);
        if (existing == null) {
            throw new IllegalArgumentException("规则类型不在漏洞类型字典中: " + trimmed);
        }
        if (!existing.isEnabled() && (previousType == null || !trimmed.equalsIgnoreCase(previousType))) {
            throw new IllegalArgumentException("规则类型已禁用: " + trimmed);
        }
        return existing.getTypeName();
    }
}
