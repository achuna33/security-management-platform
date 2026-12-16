package com.codeaudit.code_audit_backend.audit.ai.chaincontract;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-250 Tier C：链闭环补码轮提示构造——补发帧代码块前置、无判定链逐条列出、
 * 指令为程序性收束（仅链契约格式义务，无结论倾向——AGENTS.md 约束的句级回归锚点）。
 */
class ChainClosureCompletionPromptTest {

    @Test
    void 提示含补发代码块与链清单_链id原样() {
        String prompt = ChainContractPrompts.buildClosureCompletionPrompt(
                "### Frame 1 [传播] demo.A.a\n签名: demo.A.a()\nint x = 1;",
                Arrays.asList("abc123", "def456"));
        assertTrue(prompt.contains("此前未随调用栈一并交付的帧代码"));
        assertTrue(prompt.contains("### Frame 1 [传播] demo.A.a"));
        assertTrue(prompt.contains("- abc123"));
        assertTrue(prompt.contains("- def456"));
        assertTrue(prompt.contains("\"verdict\":\"CONFIRMED / REFUTED / INCONCLUSIVE\""));
        assertTrue(prompt.contains("REFUTED 必须给 refuteReason"));
        assertTrue(prompt.contains("如实填 INCONCLUSIVE，不要为了闭合而猜测"));
    }

    @Test
    void 空链清单与空代码块不炸() {
        String prompt = ChainContractPrompts.buildClosureCompletionPrompt(null, Collections.emptyList());
        assertFalse(prompt.contains("- "));
        assertTrue(prompt.contains("待补齐链"));
    }

    @Test
    void 指令不含倾向性用语_合规锚点() {
        String prompt = ChainContractPrompts.buildClosureCompletionPrompt("code",
                Collections.singletonList("c1"));
        // AGENTS.md：禁止暗示预期否决/预期漏洞的表述——只允许格式与证据义务
        for (String banned : new String[]{"疑似", "预期", "很可能存在", "重点确认", "该漏洞不存在",
                "应当否决", "建议否决", "建议确认"}) {
            assertFalse(prompt.contains(banned), "提示不应包含倾向性用语: " + banned);
        }
    }
}
