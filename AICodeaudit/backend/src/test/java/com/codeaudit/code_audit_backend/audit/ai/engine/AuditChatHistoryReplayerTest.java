package com.codeaudit.code_audit_backend.audit.ai.engine;

import com.codeaudit.code_audit_backend.entity.AiChatMessage;
import com.codeaudit.code_audit_backend.repository.AiChatMessageRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/** SKILL 模式会话历史回放：role 映射、error 过滤、条数与字符截断。 */
@ExtendWith(MockitoExtension.class)
class AuditChatHistoryReplayerTest {

    @Mock
    private AiChatMessageRepository repository;

    private AuditChatHistoryReplayer replayer;

    private static AiChatMessage message(String role, String category, String content) {
        AiChatMessage message = new AiChatMessage();
        message.setRole(role);
        message.setCategory(category);
        message.setContent(content);
        return message;
    }

    @BeforeEach
    void setUp() {
        replayer = new AuditChatHistoryReplayer(repository);
        ReflectionTestUtils.setField(replayer, "maxMessages", 3);
        ReflectionTestUtils.setField(replayer, "maxCharsPerMessage", 10);
    }

    @Test
    void mapsRolesAndSkipsErrors() {
        when(repository.findBySessionIdOrderByMessageTimeAscIdAsc(1L)).thenReturn(Arrays.asList(
                message("user", "prompt", "第一轮"),
                message("assistant", "response", "回答"),
                message("assistant", "error", "[错误] 模型失败")));
        List<AuditLlmMessage> history = replayer.replayHistory(1L);
        assertEquals(2, history.size());
        assertEquals(AuditLlmMessage.ROLE_USER, history.get(0).getRole());
        assertEquals("第一轮", history.get(0).getContent());
        assertEquals(AuditLlmMessage.ROLE_ASSISTANT, history.get(1).getRole());
    }

    @Test
    void capsToLastNMessagesAndTruncatesChars() {
        List<AiChatMessage> all = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            all.add(message("user", "prompt", "第" + i + "轮"));
        }
        all.get(4).setContent("0123456789ABCDEF");
        when(repository.findBySessionIdOrderByMessageTimeAscIdAsc(2L)).thenReturn(all);
        List<AuditLlmMessage> history = replayer.replayHistory(2L);
        // §4.2 保留策略：首条（调用链载体）+ 裁剪占位 + 最近 1 条
        assertEquals(3, history.size());
        assertEquals("第0轮", history.get(0).getContent());
        assertTrue(history.get(1).getContent().contains("已按预算裁剪"));
        assertTrue(history.get(2).getContent().startsWith("0123456789"));
        assertTrue(history.get(2).getContent().contains("历史截断"));
    }

    @Test
    void nullSessionAndEmptyHistorySafe() {
        assertTrue(replayer.replayHistory(null).isEmpty());
        when(repository.findBySessionIdOrderByMessageTimeAscIdAsc(3L))
                .thenReturn(Collections.emptyList());
        assertTrue(replayer.replayHistory(3L).isEmpty());
    }

    @Test
    void firstUserMessageRetainedAsCallChainCarrier() {
        // §4.2 优先保留：截断时不得丢弃首条 user 消息（调用链载体），被裁剪历史以占位替代
        List<AiChatMessage> all = new ArrayList<>();
        all.add(message("user", "prompt", "首轮完整调用链上下文"));
        for (int i = 1; i < 6; i++) {
            all.add(message("assistant", "response", "回答" + i));
        }
        when(repository.findBySessionIdOrderByMessageTimeAscIdAsc(4L)).thenReturn(all);
        List<AuditLlmMessage> history = replayer.replayHistory(4L);
        assertEquals(3, history.size());
        assertEquals("首轮完整调用链上下文", history.get(0).getContent());
    }

    @Test
    void buildMessagesAppendsPromptLast() {
        when(repository.findBySessionIdOrderByMessageTimeAscIdAsc(1L))
                .thenReturn(Collections.singletonList(message("assistant", "response", "旧回答")));
        List<AuditLlmMessage> messages = replayer.buildMessages(1L, "新问题");
        assertEquals(2, messages.size());
        assertEquals(AuditLlmMessage.ROLE_ASSISTANT, messages.get(0).getRole());
        assertEquals("新问题", messages.get(1).getContent());
    }
}
