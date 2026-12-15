package com.codeaudit.code_audit_backend.audit.knowledge;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class KnowledgeDistillAnswerParserTest {

    @Test
    void parsesWellFormedAnswer() {
        String answer = "{\"facts\":[{\"kind\":\"ARCH_FACT\",\"title\":\"鉴权层级\",\"content\":"
                + "\"鉴权发生在 AuthInterceptor\",\"evidence\":[{\"file\":\"config/AuthInterceptor.java\","
                + "\"line\":57,\"quote\":\"addPathPatterns\"}],\"confidence\":0.9}]}";
        KnowledgeDistillAnswer parsed = KnowledgeDistillAnswerParser.parse(answer);
        assertTrue(parsed.isJsonPresent());
        assertEquals(1, parsed.getFacts().size());
        assertEquals("鉴权层级", parsed.getFacts().get(0).getTitle());
        assertEquals(1, parsed.getFacts().get(0).getEvidence().size());
        assertEquals("config/AuthInterceptor.java", parsed.getFacts().get(0).getEvidence().get(0).getFile());
        assertEquals(Integer.valueOf(57), parsed.getFacts().get(0).getEvidence().get(0).getLine());
        assertEquals(Double.valueOf(0.9d), parsed.getFacts().get(0).getConfidence());
    }

    @Test
    void stripsCodeFenceAndExtraProse() {
        String answer = "以下是蒸馏结果：\n```json\n{\"facts\":[{\"kind\":\"PATTERN_OBSERVATION\","
                + "\"title\":\"服务端定价\",\"content\":\"金额由服务端查询\",\"evidence\":[]}]}\n```";
        KnowledgeDistillAnswer parsed = KnowledgeDistillAnswerParser.parse(answer);
        assertTrue(parsed.isJsonPresent());
        assertEquals(1, parsed.getFacts().size());
        assertTrue(parsed.getFacts().get(0).getEvidence().isEmpty());
    }

    @Test
    void tolerantOfGarbageInput() {
        assertFalse(KnowledgeDistillAnswerParser.parse(null).isJsonPresent());
        assertFalse(KnowledgeDistillAnswerParser.parse("模型拒绝输出 JSON").isJsonPresent());
        // 合法 JSON 但无 facts 字段
        KnowledgeDistillAnswer empty = KnowledgeDistillAnswerParser.parse("{\"summary\":\"无事实\"}");
        assertTrue(empty.isJsonPresent());
        assertTrue(empty.getFacts().isEmpty());
    }

    @Test
    void evidenceWithoutFileDropped() {
        String answer = "{\"facts\":[{\"kind\":\"ARCH_FACT\",\"title\":\"t\",\"content\":\"c\","
                + "\"evidence\":[{\"line\":1},{\"file\":\"a.java\",\"line\":2}]}]}";
        KnowledgeDistillAnswer parsed = KnowledgeDistillAnswerParser.parse(answer);
        assertEquals(1, parsed.getFacts().get(0).getEvidence().size());
        assertEquals("a.java", parsed.getFacts().get(0).getEvidence().get(0).getFile());
    }

    @Test
    void lineParsesFromString() {
        String answer = "{\"facts\":[{\"kind\":\"ARCH_FACT\",\"title\":\"t\",\"content\":\"c\","
                + "\"evidence\":[{\"file\":\"a.java\",\"line\":\"33\"}]}]}";
        List<KnowledgeDistillAnswer.EvidenceRef> evidence =
                KnowledgeDistillAnswerParser.parse(answer).getFacts().get(0).getEvidence();
        assertEquals(Integer.valueOf(33), evidence.get(0).getLine());
        assertNotNull(evidence);
        assertNull(evidence.get(0).getQuote());
    }

    @Test
    void updateOfIsReadFromANumberOrAnIdWrittenAsText() {
        String answer = "{\"facts\":["
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"a\",\"content\":\"c\",\"evidence\":[],\"updateOf\":12},"
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"b\",\"content\":\"c\",\"evidence\":[],\"updateOf\":\" #21 \"},"
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"d\",\"content\":\"c\",\"evidence\":[],\"updateOf\":\"不是编号\"},"
                + "{\"kind\":\"ARCH_FACT\",\"title\":\"e\",\"content\":\"c\",\"evidence\":[]}]}";
        List<KnowledgeDistillAnswer.DistillFact> facts = KnowledgeDistillAnswerParser.parse(answer).getFacts();

        assertEquals(Long.valueOf(12L), facts.get(0).getUpdateOf());
        assertEquals(Long.valueOf(21L), facts.get(1).getUpdateOf());
        // 认不出编号、或没带：都按「新事实」处理
        assertNull(facts.get(2).getUpdateOf());
        assertNull(facts.get(3).getUpdateOf());
    }
}
