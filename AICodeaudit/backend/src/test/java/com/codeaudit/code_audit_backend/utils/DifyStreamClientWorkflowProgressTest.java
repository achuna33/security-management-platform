package com.codeaudit.code_audit_backend.utils;

import com.alibaba.fastjson2.JSONObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DifyStreamClientWorkflowProgressTest {

    @Test
    void extractWorkflowProgressText_nodeStarted() {
        JSONObject json = new JSONObject();
        JSONObject data = new JSONObject();
        data.put("title", "代码审计大模型");
        json.put("data", data);
        String text = DifyStreamClient.extractWorkflowProgressText(json, "node_started");
        assertTrue(text.contains("代码审计大模型"));
        assertTrue(text.startsWith("▸"));
    }

    @Test
    void extractWorkflowProgressText_workflowStarted() {
        String text = DifyStreamClient.extractWorkflowProgressText(new JSONObject(), "workflow_started");
        assertEquals("▸ 工作流已开始\n", text);
    }

    @Test
    void extractWorkflowProgressText_ignoresMessageEvent() {
        assertNull(DifyStreamClient.extractWorkflowProgressText(new JSONObject(), "message"));
    }
}
