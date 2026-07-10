package com.codeaudit.code_audit_backend.finding;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class FindingAiSuggestionMapperTest {

    private FindingAiSuggestionMapper mapper;

    @BeforeEach
    void setUp() {
        FindingRegistryProperties properties = new FindingRegistryProperties();
        properties.setAiSuggestionMapping("finding-ai-mapping.json");
        mapper = new FindingAiSuggestionMapper(properties, new ObjectMapper());
        mapper.loadRules();
    }

    @Test
    void prefersConclusionOverFullResult() {
        assertEquals("confirmed", mapper.suggestStatus("存在漏洞！", "{\"is_vulnerable\":\"不是漏洞！\"}"));
        assertEquals("false_positive", mapper.suggestStatus("不是漏洞！", "{\"is_vulnerable\":\"存在漏洞！\"}"));
    }

    @Test
    void doesNotTreatIsVulnerableKeyAsConfirmed() {
        // 旧逻辑会因关键词 "vulnerable" 命中 JSON 键名 is_vulnerable
        String result = "{\n"
                + "\"is_vulnerable\": \"还不确定～\",\n"
                + "\"fix_suggestions\": \"请确认上传白名单\"\n"
                + "}";
        assertNull(mapper.suggestStatus(null, result));
        assertNull(mapper.suggestStatus("", result));
    }

    @Test
    void mapsFromResultWhenConclusionMissingButValuePresent() {
        String result = "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\"}";
        assertEquals("confirmed", mapper.suggestStatus(null, result));
    }
}
