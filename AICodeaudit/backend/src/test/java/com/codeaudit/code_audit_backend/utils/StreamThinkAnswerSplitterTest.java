package com.codeaudit.code_audit_backend.utils;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class StreamThinkAnswerSplitterTest {

    @Test
    void appendAnswerChunk_streamsThinkingBeforeCloseTag() {
        StreamThinkAnswerSplitter splitter = new StreamThinkAnswerSplitter();
        StreamThinkAnswerSplitter.Delta d1 = splitter.appendAnswerChunk("<think>步骤1");
        assertEquals("步骤1", d1.getThinkingDelta());
        assertTrue(d1.getAnswerDelta().isEmpty());

        StreamThinkAnswerSplitter.Delta d2 = splitter.appendAnswerChunk(" 继续分析");
        assertEquals(" 继续分析", d2.getThinkingDelta());
    }

    @Test
    void appendAnswerChunk_emitsAnswerAfterCloseTag() {
        StreamThinkAnswerSplitter splitter = new StreamThinkAnswerSplitter();
        splitter.appendAnswerChunk("<think>推理</think>{\"is_vulnerable\"");
        StreamThinkAnswerSplitter.Delta d = splitter.appendAnswerChunk(":\"不是漏洞！\"}");
        assertTrue(d.getThinkingDelta().isEmpty());
        assertEquals(":\"不是漏洞！\"}", d.getAnswerDelta());
    }
}
