package com.codeaudit.code_audit_backend.audit.patrol;

import com.codeaudit.code_audit_backend.model.EntryPatrolResult;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-212/PR-F（TODO-218）：迭代深审 handoff 解析与续轮 prompt 回归。
 */
class DeepAuditHandoffParserTest {

    @Test
    void 独立handoff对象_续审语义() {
        String answer = "{\"handoff\":{"
                + "\"verified_layers\":[\"GATEWAY:GatewayConfig.java:12 已核\"],"
                + "\"unfinished_layers\":[\"INTERCEPTOR:AuthInterceptor#preHandle 未读到 DAO 叶\"],"
                + "\"next_hops\":[\"read_source_file:UserDao.java#findById\"],"
                + "\"status\":\"continue\"}}";
        DeepAuditHandoffParser.DeepAuditHandoff handoff = DeepAuditHandoffParser.parse(answer);

        assertNotNull(handoff);
        assertFalse(handoff.isComplete());
        assertFalse(handoff.isBlocked());
        assertFalse(handoff.hasVerdict);
        assertEquals(1, handoff.verifiedLayers.size());
        assertEquals(1, handoff.unfinishedLayers.size());
        assertEquals(1, handoff.nextHops.size());
        assertTrue(handoff.rawJson.contains("continue"));
    }

    @Test
    void 终局verdict内嵌handoff_complete() {
        String answer = "{\"verdict\":\"BYPASS_CONFIRMED\",\"root_cause\":\"查无记录放行\","
                + "\"handoff\":{\"status\":\"complete\",\"verified_layers\":[\"全链已核\"]}}";
        DeepAuditHandoffParser.DeepAuditHandoff handoff = DeepAuditHandoffParser.parse(answer);

        assertNotNull(handoff);
        assertTrue(handoff.isComplete());
        assertTrue(handoff.hasVerdict, "终局对象携带 verdict——解析后交 DeepAuditAnswerParser 终局路径");
    }

    @Test
    void 围栏与裸handoff形态_均可解析() {
        String fenced = "```json\n{\"handoff\":{\"status\":\"continue\","
                + "\"unfinished_layers\":[\"Filter 层未核\"],\"next_hops\":[\"x\"]}}\n```";
        assertNotNull(DeepAuditHandoffParser.parse(fenced));

        String bare = "{\"verified_layers\":[\"a\"],\"unfinished_layers\":[\"b\"],"
                + "\"next_hops\":[\"c\"],\"status\":\"continue\"}";
        DeepAuditHandoffParser.DeepAuditHandoff bareHandoff = DeepAuditHandoffParser.parse(bare);
        assertNotNull(bareHandoff, "无 handoff 键但具备 handoff 形态（looksLikeHandoff）应识别");
        assertFalse(bareHandoff.isComplete());
    }

    @Test
    void blocked与非法形态_防御() {
        DeepAuditHandoffParser.DeepAuditHandoff blocked = DeepAuditHandoffParser.parse(
                "{\"handoff\":{\"status\":\"blocked\",\"unfinished_layers\":[\"文件不可得\"]}}");
        assertNotNull(blocked);
        assertTrue(blocked.isBlocked(), "blocked=无法继续，应终止循环走终局");

        assertNull(DeepAuditHandoffParser.parse("{\"verdict\":\"NEEDS_REVIEW\",\"root_cause\":\"x\"}"),
                "纯终局无 handoff 语义 → null（走终局路径）");
        assertNull(DeepAuditHandoffParser.parse("不是 JSON"));
        assertNull(DeepAuditHandoffParser.parse(null));
        assertNull(DeepAuditHandoffParser.parse(""));
    }

    @Test
    void 续轮prompt_包含handoff与任务重述() {
        EntryPatrolResult row = new EntryPatrolResult();
        row.setLogicalId("lid-1");
        row.setClassName("OrderController");
        row.setMethodName("detail");
        row.setRoute("/orders/{id}");
        row.setFilePath("src/OrderController.java");

        String prompt = EntryPatrolDeepAuditPrompts.buildDeepContinuationPrompt(row,
                "{\"status\":\"continue\",\"unfinished_layers\":[\"Service 层\"]}");

        assertTrue(prompt.contains("待续审入口"));
        assertTrue(prompt.contains("/orders/{id}"));
        assertTrue(prompt.contains("上一轮 handoff"));
        assertTrue(prompt.contains("unfinished_layers"), "handoff 原文应注入");
        assertTrue(prompt.contains("已核层不必重读"), "续审纪律：不重复已核层");
        assertTrue(prompt.contains("NEEDS_REVIEW"), "blocked 兜底指令应存在");
    }

    @Test
    void 系统prompt_含迭代协议() {
        assertTrue(EntryPatrolDeepAuditPrompts.SYSTEM_PROMPT.contains("迭代协议"),
                "长链多轮协议应进 system prompt");
        assertTrue(EntryPatrolDeepAuditPrompts.SYSTEM_PROMPT.contains("verified_layers"));
        assertTrue(EntryPatrolDeepAuditPrompts.SYSTEM_PROMPT.contains("next_hops"));
    }
}
