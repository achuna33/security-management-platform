package com.codeaudit.code_audit_backend.finding;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.Data;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;
import org.springframework.util.StringUtils;

import javax.annotation.PostConstruct;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

@Service
@RequiredArgsConstructor
@Slf4j
public class FindingAiSuggestionMapper {

    private final FindingRegistryProperties properties;
    private final ObjectMapper objectMapper;

    private List<MappingRule> rules = new ArrayList<MappingRule>();

    @PostConstruct
    public void loadRules() {
        try {
            ClassPathResource resource = new ClassPathResource(properties.getAiSuggestionMapping());
            if (!resource.exists()) {
                log.warn("AI suggestion mapping not found: {}", properties.getAiSuggestionMapping());
                return;
            }
            InputStream in = resource.getInputStream();
            rules = objectMapper.readValue(in, new TypeReference<List<MappingRule>>() {
            });
        } catch (Exception ex) {
            log.warn("Failed to load AI suggestion mapping: {}", ex.getMessage());
        }
    }

    public String suggestStatus(String aiAuditConclusion, String aiAuditResult) {
        // 优先只用结论映射，避免全文命中 JSON 键名（如 is_vulnerable）或叙述性「确认」造成误判。
        String fromConclusion = matchStatus(aiAuditConclusion);
        if (StringUtils.hasText(fromConclusion)) {
            return fromConclusion;
        }
        if (StringUtils.hasText(aiAuditConclusion)) {
            return null;
        }
        return matchStatus(aiAuditResult);
    }

    private String matchStatus(String text) {
        if (!StringUtils.hasText(text)) {
            return null;
        }
        String lower = text.toLowerCase(Locale.ROOT);
        for (MappingRule rule : rules) {
            if (rule.getKeywords() == null) {
                continue;
            }
            for (String keyword : rule.getKeywords()) {
                if (StringUtils.hasText(keyword) && lower.contains(keyword.trim().toLowerCase(Locale.ROOT))) {
                    if (FindingStatus.isValid(rule.getStatus())) {
                        return FindingStatus.normalize(rule.getStatus());
                    }
                }
            }
        }
        return null;
    }

    @Data
    public static class MappingRule {
        private List<String> keywords;
        private String status;
    }
}
