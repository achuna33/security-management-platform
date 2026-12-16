package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.audit.ai.engine.AuditLlmMessage;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * S9 Phase B 会话桥：历史种子剔除「编排器刚落库的当前轮 prompt」——只做内容比对，
 * 不依赖 [漏洞#id] 前缀格式；末条不是当前轮则原样保留。
 */
class AuditHistorySeedTest {

    private static final String PROMPT = "以下是第 2 段待审代码，请基于调用链上下文继续审计并给出 JSON 结论：\n"
            + "```java\nint a = 1;\n```";

    @Test
    void 末条是当前轮落库副本_带编排器短前缀_剔除且不改入参() {
        List<AuditLlmMessage> history = Arrays.asList(
                AuditLlmMessage.user("[漏洞#7] 首轮载体：调用链与漏洞事实"),
                AuditLlmMessage.assistant("{\"is_vulnerable\":\"还不确定\",\"status\":\"processing\"}"),
                AuditLlmMessage.user("[漏洞#7][分段2] " + PROMPT));

        List<AuditLlmMessage> seed = AuditHistorySeed.forRound(history, PROMPT);

        assertEquals(2, seed.size(), "末尾的当前轮落库副本必须剔除（当前轮由循环自己追加）");
        assertEquals("[漏洞#7] 首轮载体：调用链与漏洞事实", seed.get(0).getContent());
        assertEquals(3, history.size(), "入参不被修改");
    }

    @Test
    void 补码轮前缀_同样剔除() {
        List<AuditLlmMessage> history = Arrays.asList(
                AuditLlmMessage.assistant("上一轮答案"),
                AuditLlmMessage.user("[漏洞#7][补码] " + PROMPT));

        assertEquals(1, AuditHistorySeed.forRound(history, PROMPT).size());
    }

    @Test
    void 落库副本被单条上限截断并尾注标记_仍识别为当前轮() {
        StringBuilder longPrompt = new StringBuilder("本次补码轮的审计任务说明：\n");
        for (int i = 0; i < 900; i++) {
            longPrompt.append("第").append(i).append("行：调用链帧与源码片段。\n");
        }
        // AuditChatHistoryReplayer.cap：非载体消息超过 6000 字符截断并尾注标记
        String capped = ("[漏洞#7][补码] " + longPrompt).trim();
        capped = capped.substring(0, 6000) + AuditHistorySeed.TRUNCATION_MARKER;

        List<AuditLlmMessage> seed = AuditHistorySeed.forRound(
                Arrays.asList(AuditLlmMessage.assistant("上一轮答案"), AuditLlmMessage.user(capped)),
                longPrompt.toString());

        assertEquals(1, seed.size());
        assertEquals("上一轮答案", seed.get(0).getContent());
    }

    @Test
    void 末条不是当前轮_原样保留() {
        List<AuditLlmMessage> history = Arrays.asList(
                AuditLlmMessage.user("首轮载体"), AuditLlmMessage.assistant("上轮最终答案"));

        assertEquals(2, AuditHistorySeed.forRound(history, PROMPT).size());
    }

    @Test
    void 末条是assistant_不剔除() {
        List<AuditLlmMessage> history = Arrays.asList(
                AuditLlmMessage.user("首轮载体"), AuditLlmMessage.assistant(PROMPT));

        assertEquals(2, AuditHistorySeed.forRound(history, PROMPT).size());
    }

    @Test
    void 上轮消息尾部只与当前prompt开头短重合_不误剔除() {
        // 上一轮消息的尾部 12 字符恰等于当前 prompt 的开头——不足以判定为落库副本
        String tail = PROMPT.substring(0, 12);
        List<AuditLlmMessage> history = Arrays.asList(
                AuditLlmMessage.user("首轮载体"),
                AuditLlmMessage.user("上一轮的增量说明，与当前轮无关的其它内容。" + tail));

        assertEquals(2, AuditHistorySeed.forRound(history, PROMPT).size());
    }

    @Test
    void 历史里只有当前轮_种子为空() {
        List<AuditLlmMessage> history = Collections.singletonList(AuditLlmMessage.user("[漏洞#7] " + PROMPT));

        assertTrue(AuditHistorySeed.forRound(history, PROMPT).isEmpty());
    }

    @Test
    void 空历史或null或空prompt_返回空列表() {
        assertTrue(AuditHistorySeed.forRound(null, PROMPT).isEmpty());
        assertTrue(AuditHistorySeed.forRound(Collections.<AuditLlmMessage>emptyList(), PROMPT).isEmpty());
        assertTrue(AuditHistorySeed.forRound(null, null).isEmpty());
        // prompt 为空时无法比对：不剔除任何消息
        List<AuditLlmMessage> history = Collections.singletonList(AuditLlmMessage.user("任意内容"));
        assertEquals(1, AuditHistorySeed.forRound(history, "  ").size());
    }
}
