package com.codeaudit.code_audit_backend.audit.ai;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AiAuditAnswerParserTest {

    @Test
    void parseExtractsIsVulnerableFromCleanJson() {
        String answer = "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("存在漏洞！", parsed.isVulnerable);
        assertEquals("success", parsed.status);
        assertFalse(parsed.needsMoreCode());
    }

    @Test
    void parseStripsThinkTagsAndExtractsConclusion() {
        String answer = "<think>reasoning here</think>\n"
                + "```json\n"
                + "{\n"
                + "  \"is_vulnerable\": \"不是漏洞！\",\n"
                + "  \"status\": \"success\",\n"
                + "  \"method\": \"\"\n"
                + "}\n"
                + "```";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("不是漏洞！", parsed.isVulnerable);
        assertTrue(parsed.cleanAnswer.contains("is_vulnerable"));
        assertFalse(parsed.cleanAnswer.contains("reasoning here"));
    }

    @Test
    void parseFallsBackWhenJsonHasTrailingNoise() {
        String answer = "{\n"
                + "\"is_vulnerable\": \"还不确定～\",\n"
                + "\"status\": \"success\",\n"
                + "\"method\": \"\"\n"
                + "}\n"
                + "以上为审计结论。";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("还不确定～", parsed.isVulnerable);
        assertEquals("success", parsed.status);
    }

    @Test
    void parseSupportsRedactedThinkingTags() {
        String answer = "<redacted_thinking>hidden</redacted_thinking>"
                + "{\"is_vulnerable\":\"存在漏洞！\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("存在漏洞！", parsed.isVulnerable);
        assertNotNull(parsed.cleanAnswer);
        assertFalse(parsed.cleanAnswer.contains("hidden"));
    }

    @Test
    void parseSupportsStructuredTextFallback() {
        String answer = "is_vulnerable: 存在漏洞！\n"
                + "propagation_path: api.py -> service.py -> sink.java:32\n"
                + "core_risk_file: src/main/java/com/example/Vuln.java\n"
                + "call_stack_details: 入口参数未校验\n"
                + "fix_suggestions: 增加白名单校验\n"
                + "status: success\n"
                + "method: \n";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("存在漏洞！", parsed.isVulnerable);
        assertEquals("api.py -> service.py -> sink.java:32", parsed.propagationPath);
        assertEquals("src/main/java/com/example/Vuln.java", parsed.coreRiskFile);
        assertEquals("入口参数未校验", parsed.callStackDetails);
        assertEquals("增加白名单校验", parsed.fixSuggestions);
        assertEquals("success", parsed.status);
        assertFalse(parsed.needsMoreCode());
    }

    @Test
    void parseSupportsStructuredTextProcessingState() {
        String answer = "is_vulnerable: 还不确定～\n"
                + "status: processing\n"
                + "method: com.example.VulnController#doPost(java.lang.String)\n";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("还不确定～", parsed.isVulnerable);
        assertEquals("processing", parsed.status);
        assertEquals("com.example.VulnController#doPost(java.lang.String)", parsed.method);
        assertTrue(parsed.needsMoreCode());
        assertTrue(parsed.shouldContinueSegmented());
        assertFalse(parsed.hasFinalConclusion());
    }

    @Test
    void uncertainConclusionContinuesSegmentedEvenIfStatusSuccess() {
        String answer = "{\"is_vulnerable\":\"还不确定～\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertTrue(parsed.isUncertainConclusion());
        assertTrue(parsed.shouldContinueSegmented());
        assertFalse(parsed.hasFinalConclusion());
    }

    @Test
    void binaryConclusionIsFinal() {
        String answer = "{\"is_vulnerable\":\"不是漏洞！\",\"status\":\"success\",\"method\":\"\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertFalse(parsed.isUncertainConclusion());
        assertFalse(parsed.shouldContinueSegmented());
        assertTrue(parsed.hasFinalConclusion());
        assertTrue(parsed.hasStructuredConclusion());
    }

    @Test
    void inferredOnlyConclusionIsNotStructured() {
        // 长推理文中仅出现结论词，无 JSON / 固定字段
        String answer = "首先分析调用栈 Frame1 到 Frame5。"
                + "用户希望我扮演安全专家逐步检查每个入口参数是否可控。"
                + "接下来分析 Sink 点是否可被利用。"
                + "综合来看存在漏洞！但还需要更多上下文才能写完整报告。";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals("存在漏洞", parsed.isVulnerable);
        assertTrue(parsed.hasFinalConclusion());
        assertFalse(parsed.hasStructuredConclusion());
    }
}
