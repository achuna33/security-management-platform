package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TODO-130 轨迹条目解析：图查询记录按方向分列——CALLERS 的对端进 fromKeys，
 * query_callees / expand_frontier(CALLEES) 的对端进 toKeys（边方向相反，不能混进同一个列表）。
 */
class AuditChainViewControllerTraceTest {

    private static AgentConversationLogEntity logRow(Long id, String content) {
        AgentConversationLogEntity row = new AgentConversationLogEntity();
        row.setId(id);
        row.setTurnNumber(3);
        row.setRole("tool");
        row.setContent(content);
        return row;
    }

    @Test
    void calleesTraceEntryListsPeersInToKeys() {
        String content = "{\"nodeKey\":\"com.foo.Bar.handle()\",\"direction\":\"CALLEES\",\"total\":2,\"edges\":["
                + "{\"from\":\"com.foo.Bar.handle()\",\"to\":\"com.foo.Dao.save()\",\"kind\":\"STATIC_CALL\"},"
                + "{\"from\":\"com.foo.Bar.handle()\",\"to\":\"com.foo.Log.info()\",\"kind\":\"DYNAMIC_DISPATCH\"}"
                + "],\"truncated\":false}";
        Map<String, Object> entry = AuditChainViewController.parseTraceEntry(
                logRow(7L, content), "query_callees");

        assertEquals("com.foo.Bar.handle()", entry.get("nodeKey"));
        assertEquals("CALLEES", entry.get("direction"));
        assertEquals(2, entry.get("total"));
        assertEquals("query_callees", entry.get("tool"));
        assertEquals(Arrays.asList("com.foo.Dao.save()", "com.foo.Log.info()"), entry.get("toKeys"));
        // 中枢节点自身不得被当成上游调用者
        assertTrue(((List<?>) entry.get("fromKeys")).isEmpty());
    }

    @Test
    void callersTraceEntryKeepsFromKeysAndHasNoToKeys() {
        // 新记录：边两端都有；对端仍取 from
        String selfDescribing = "{\"nodeKey\":\"com.foo.Bar.handle()\",\"direction\":\"CALLERS\",\"total\":1,\"edges\":["
                + "{\"from\":\"com.foo.Web.create()\",\"to\":\"com.foo.Bar.handle()\",\"kind\":\"STATIC_CALL\"}"
                + "],\"truncated\":false}";
        Map<String, Object> entry = AuditChainViewController.parseTraceEntry(
                logRow(8L, selfDescribing), "query_callers");
        assertEquals(Arrays.asList("com.foo.Web.create()"), entry.get("fromKeys"));
        assertNull(entry.get("toKeys"));

        // 存量记录：只有 from、没有 direction/to —— 解析结果不变
        String legacy = "{\"nodeKey\":\"com.foo.Bar.handle()\",\"direction\":\"CALLERS\",\"total\":1,"
                + "\"edges\":[{\"from\":\"com.foo.Web.create()\",\"kind\":\"STATIC_CALL\"}],\"truncated\":false}";
        Map<String, Object> legacyEntry = AuditChainViewController.parseTraceEntry(
                logRow(9L, legacy), "expand_frontier");
        assertEquals(Arrays.asList("com.foo.Web.create()"), legacyEntry.get("fromKeys"));
        assertNull(legacyEntry.get("toKeys"));

        // 自调用如实保留（递归调用者就是自己）
        String recursive = "{\"nodeKey\":\"com.foo.Bar.visit()\",\"direction\":\"CALLERS\",\"total\":1,\"edges\":["
                + "{\"from\":\"com.foo.Bar.visit()\",\"to\":\"com.foo.Bar.visit()\"}],\"truncated\":false}";
        assertEquals(Arrays.asList("com.foo.Bar.visit()"), AuditChainViewController
                .parseTraceEntry(logRow(10L, recursive), "query_callers").get("fromKeys"));
    }

    @Test
    void emptyNeighborhoodAndUnrelatedPayloads() {
        String empty = "{\"nodeKey\":\"com.foo.Leaf.run()\",\"direction\":\"CALLEES\",\"total\":0,\"edges\":[],\"truncated\":false}";
        Map<String, Object> entry = AuditChainViewController.parseTraceEntry(logRow(11L, empty), "query_callees");
        assertTrue(((List<?>) entry.get("toKeys")).isEmpty());
        assertEquals(0, entry.get("total"));

        // verify_no_callers 的载荷不是图邻接结果
        String verify = "{\"method\":\"com.foo.Bar.handle\",\"zeroHit\":true,\"callSites\":0}";
        Map<String, Object> verifyEntry = AuditChainViewController.parseTraceEntry(logRow(12L, verify), "verify_no_callers");
        assertEquals("verify_no_callers", verifyEntry.get("toolKind"));
        assertEquals(Boolean.TRUE, verifyEntry.get("zeroHit"));
        assertFalse(verifyEntry.containsKey("toKeys"));

        assertNull(AuditChainViewController.parseTraceEntry(logRow(13L, "UNSUPPORTED: direction=CALLEES"), "query_callees"));
        assertNull(AuditChainViewController.parseTraceEntry(logRow(14L, "{\"something\":\"else\"}"), "query_callers"));
    }
}
