package com.codeaudit.code_audit_backend.audit.ai.nativeagent;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * AVUL-SAST-00015174 契约整改回归：工具观测分类（EMPTY 修复后应恒为 0 的检测器）
 * 与事件附加明细。
 */
class NativeAgentRuntimeToolObservationTest {

    @Test
    void 工具结果分类_空响应与错误与引导与取码() {
        assertEquals("EMPTY", NativeAgentRuntime.toolOutcomeKind(true, null));
        assertEquals("EMPTY", NativeAgentRuntime.toolOutcomeKind(true, "   "));
        assertEquals("ERROR", NativeAgentRuntime.toolOutcomeKind(true, "TOOL_ERROR: 审计上下文未注入"));
        assertEquals("UNKNOWN", NativeAgentRuntime.toolOutcomeKind(true, "UNKNOWN_TOOL: foo"));
        assertEquals("GUIDANCE", NativeAgentRuntime.toolOutcomeKind(true,
                "【supplement_methods 本轮未收到方法点名"));
        assertEquals("RESOLVED", NativeAgentRuntime.toolOutcomeKind(true, "## 按需补充代码\n..."));
    }

    @Test
    void 事件附加明细_字符数与空响应标记() {
        Map<String, Object> blank = NativeAgentRuntime.toolResultExtras(null);
        assertEquals(Integer.valueOf(0), blank.get("chars"));
        assertEquals(Boolean.TRUE, blank.get("blank"));

        Map<String, Object> ok = NativeAgentRuntime.toolResultExtras("## 按需补充代码\nabc");
        assertEquals(Integer.valueOf(("## 按需补充代码\nabc").length()), ok.get("chars"));
        assertEquals(Boolean.FALSE, ok.get("blank"));
        assertEquals(Boolean.FALSE, ok.get("toolError"));
        assertTrue((Boolean) NativeAgentRuntime.toolResultExtras("TOOL_ERROR: x").get("toolError"));
    }
}
