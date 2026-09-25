package com.codeaudit.code_audit_backend.audit.ai.crossdefect;

import com.codeaudit.code_audit_backend.audit.ai.crossdefect.CrossDefectContextPrompts.SiblingVerdict;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 11-跨缺陷上下文：有界注入段构造——条数/长度上限、空结论过滤、独立复核措辞。
 */
class CrossDefectContextPromptsTest {

    @Test
    void siblingDigestBoundedAndFormatted() {
        List<SiblingVerdict> siblings = new ArrayList<SiblingVerdict>();
        for (long i = 1; i <= 8; i++) {
            siblings.add(new SiblingVerdict(i, "XXE", "SynHostSystemThread.run", "需要人工复核——" + i));
        }
        String section = CrossDefectContextPrompts.buildSiblingDigestSection(siblings, 5, 80);

        assertTrue(section.startsWith("\n\n【同文件既有判定（仅供参照，须独立复核）】"));
        assertTrue(section.contains("#1 XXE（SynHostSystemThread.run）：需要人工复核——1"));
        // 上限 5 条：#6 起不出现
        assertFalse(section.contains("#6"));
        assertFalse(section.contains("#8"));
    }

    @Test
    void siblingDigestSkipsBlankConclusionsAndNulls() {
        List<SiblingVerdict> siblings = Arrays.asList(
                null,
                new SiblingVerdict(1L, "SQLI", "a.run", null),
                new SiblingVerdict(2L, "SQLI", "b.run", "   "),
                new SiblingVerdict(3L, null, null, "确认为漏洞"));
        String section = CrossDefectContextPrompts.buildSiblingDigestSection(siblings, 5, 80);
        assertTrue(section.contains("#3"));
        assertFalse(section.contains("#1"));
        assertFalse(section.contains("#2"));
    }

    @Test
    void siblingDigestEmptyWhenNothingUsable() {
        assertEquals("", CrossDefectContextPrompts.buildSiblingDigestSection(
                new ArrayList<SiblingVerdict>(), 5, 80));
        assertEquals("", CrossDefectContextPrompts.buildSiblingDigestSection(null, 5, 80));
    }

    @Test
    void siblingDigestClipsLongConclusions() {
        StringBuilder longConclusion = new StringBuilder();
        for (int i = 0; i < 30; i++) {
            longConclusion.append("结论结论结论结论");
        }
        String section = CrossDefectContextPrompts.buildSiblingDigestSection(
                Arrays.asList(new SiblingVerdict(9L, "T", "m", longConclusion.toString())), 5, 80);
        assertTrue(section.contains("…"));
        // 每条结论裁到 80 字 + 省略号
        int lineLen = section.split("\n")[2].length();
        assertTrue(lineLen < 160, "截断后行长应有限，实际 " + lineLen);
    }

    @Test
    void priorVerdictSectionIncludesIndependentInstruction() {
        String section = CrossDefectContextPrompts.buildPriorVerdictSection(
                "需要人工复核", "上轮认为净化不完整");
        assertTrue(section.contains("【上一轮审计判定（参考——请独立重新判定，不要默认沿用）】"));
        assertTrue(section.contains("上轮结论：需要人工复核"));
        assertTrue(section.contains("上轮理由摘要：上轮认为净化不完整"));
    }

    @Test
    void priorVerdictSectionSkipsWhenNoConclusion() {
        assertEquals("", CrossDefectContextPrompts.buildPriorVerdictSection(null, "x"));
        assertEquals("", CrossDefectContextPrompts.buildPriorVerdictSection("  ", null));
        // 无理由摘要时仍出段
        assertTrue(CrossDefectContextPrompts.buildPriorVerdictSection("误报", null).contains("上轮结论：误报"));
    }
}
