package com.codeaudit.code_audit_backend.audit.ai;

import com.codeaudit.code_audit_backend.audit.ai.supplement.AuditSupplementSession;
import com.codeaudit.code_audit_backend.config.AuditPromptDefaults;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HitDefectAuditSupplementDeltaTest {

    private static final String FULL_PROMPT_MARKER = "### 1. 漏洞判定充分必要条件";

    @Test
    void deltaSupplementPromptStartsWithRoundHeaderAndExcludesFullAuditSections() {
        String chunk = "签名: org.example.Foo.bar()V\npublic void bar() {}";
        String round2 = HitDefectAuditOrchestrator.buildDeltaSupplementPrompt(2, chunk);

        assertTrue(round2.startsWith("## 按需补充代码（第 2 轮）"));
        assertTrue(round2.contains(chunk));
        assertTrue(round2.contains(AuditPromptDefaults.SUPPLEMENT_REAUDIT_SUFFIX));
        assertFalse(round2.contains(FULL_PROMPT_MARKER));
    }

    @Test
    void deltaPromptIsMuchShorterThanTypicalFullAuditPrompt() {
        String fullPrompt = FULL_PROMPT_MARKER + "\n" + repeatChar('x', 40_000);
        String delta = HitDefectAuditOrchestrator.buildDeltaSupplementPrompt(2, "method body");

        assertTrue(delta.length() < fullPrompt.length() / 10);
    }

    @Test
    void persistPrefixUsesSupplementTagForFollowUpRounds() {
        assertEquals("[漏洞#99] ", HitDefectAuditOrchestrator.buildFullOncePersistPrefix(99L, 0));
        assertEquals("[漏洞#99][补码] ", HitDefectAuditOrchestrator.buildFullOncePersistPrefix(99L, 1));
    }

    @Test
    void mergeSupplementedSignaturesIncludesSessionEntries() {
        Set<String> local = new HashSet<>();
        local.add("already.local");
        AuditSupplementSession session = AuditSupplementSession.builder()
                .supplementedSignatures(new LinkedHashSet<String>(
                        Collections.singletonList("from.dify.session")))
                .build();

        HitDefectAuditOrchestrator.mergeSupplementedSignatures(local, session);

        assertTrue(local.contains("already.local"));
        assertTrue(local.contains("from.dify.session"));
    }

    @Test
    void guidanceOnlyChunkDetectionMatchesEmptyMethodsGuidance() {
        assertTrue(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(
                AuditPromptDefaults.EMPTY_REQUESTED_METHODS_GUIDANCE));
        assertFalse(HitDefectAuditOrchestrator.isGuidanceOnlySupplementChunk(
                "签名: org.example.Foo.bar()V\nvoid bar() {}"));
    }

    @Test
    void applySupplementCharCapTruncatesWithNotice() {
        String longChunk = repeatChar('a', 100);
        String capped = HitDefectAuditOrchestrator.applySupplementCharCap(longChunk, 50);

        assertTrue(capped.length() < longChunk.length());
        assertTrue(capped.contains("字符上限"));
        assertTrue(capped.contains("requested_methods"));
    }

    private static String repeatChar(char ch, int count) {
        char[] chars = new char[count];
        Arrays.fill(chars, ch);
        return new String(chars);
    }
}
