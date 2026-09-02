package com.codeaudit.code_audit_backend.audit.ai.skill;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditAnswerParser;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 答案契约 skills 段宽松解析：skills_used / skills 数组（字符串元素或 {id:...} 对象）。
 * 不改变 16 字段主契约，缺省时 skillsUsed 为空。
 */
class AiAuditAnswerParserSkillsUsedTest {

    @Test
    void strictJsonWithStringArraySkills() {
        String answer = "{"
                + "\"is_vulnerable\":\"不是漏洞！\","
                + "\"status\":\"success\","
                + "\"skills_used\":[\"lang-java-rules\",\"sca-component-rules\"]}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals(Arrays.asList("lang-java-rules", "sca-component-rules"), parsed.skillsUsed);
    }

    @Test
    void skillsFieldWithIdObjects() {
        String answer = "{"
                + "\"is_vulnerable\":\"存在漏洞！\","
                + "\"status\":\"success\","
                + "\"skills\":[{\"id\":\"lang-php-rules\"},{\"id\":\"code-supplement\"}]}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertEquals(Arrays.asList("lang-php-rules", "code-supplement"), parsed.skillsUsed);
    }

    @Test
    void looseTextSkillsUsedStillParsed() {
        String answer = "分析结论：不是漏洞！\n"
                + "skills_used: [\"lang-java-rules\"]\n"
                + "status: success";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertTrue(parsed.skillsUsed.contains("lang-java-rules"));
    }

    @Test
    void missingSkillsFieldYieldsEmptyList() {
        String answer = "{"
                + "\"is_vulnerable\":\"需要人工复核\","
                + "\"status\":\"success\","
                + "\"method\":\"exec\"}";
        AiAuditAnswerParser.ParsedAiAnswer parsed = AiAuditAnswerParser.parse(answer);
        assertTrue(parsed.skillsUsed.isEmpty());
    }

    @Test
    void emptyAnswerYieldsEmptySkills() {
        assertTrue(AiAuditAnswerParser.parse("").skillsUsed.isEmpty());
        assertTrue(AiAuditAnswerParser.parse(null).skillsUsed.isEmpty());
    }
}
