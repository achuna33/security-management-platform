package com.codeaudit.code_audit_backend.controller;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * PR-2（黑板对接）：执行事件聚合器——agent_execution_events + ai_audit_logs →
 * 12 相位脊柱 + 工具步骤 + repair 回环 + token 统计。覆盖空数据/执行中/
 * 修复回环/完成四个状态。
 */
class ExecutionEventControllerTest {

    private JdbcTemplate jdbc;
    private ExecutionEventController controller;

    @BeforeEach
    void setUp() {
        jdbc = mock(JdbcTemplate.class);
        controller = new ExecutionEventController();
        java.lang.reflect.Field field;
        try {
            field = ExecutionEventController.class.getDeclaredField("jdbcTemplate");
            field.setAccessible(true);
            field.set(controller, jdbc);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, Object> agentEvent(String type, String status, Integer turn,
                                                  String toolName, Long durationMs, String payload) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("event_type", type);
        row.put("status", status);
        row.put("turn_no", turn);
        row.put("tool_name", toolName);
        row.put("duration_ms", durationMs);
        row.put("payload_json", payload);
        return row;
    }

    private static Map<String, Object> logEvent(String type, String status, String sessionId,
                                                Long durationMs, String detailJson) {
        Map<String, Object> row = new HashMap<String, Object>();
        row.put("event_type", type);
        row.put("status", status);
        row.put("session_id", sessionId);
        row.put("duration_ms", durationMs);
        row.put("detail_json", detailJson);
        return row;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> body(ResponseEntity<Map<String, Object>> resp) {
        return resp.getBody();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> steps(Map<String, Object> body) {
        return (List<Map<String, Object>>) body.get("steps");
    }

    private static String statusOf(Map<String, Object> body, String key) {
        for (Map<String, Object> s : steps(body)) {
            if (key.equals(s.get("key"))) {
                return String.valueOf(s.get("status"));
            }
        }
        return null;
    }

    @Test
    void emptyDefectYieldsAllPendingSpine() {
        when(jdbc.queryForList(anyString(), ArgumentMatchers.<Object>any()))
                .thenReturn(new ArrayList<Map<String, Object>>());
        Map<String, Object> body = body(controller.execution(1L));
        List<Map<String, Object>> steps = steps(body);
        assertEquals(9, steps.size(), "完整脊柱 9 相位（无违规不插 repair）");
        assertEquals("pending", statusOf(body, "prepare"));
        assertEquals("pending", statusOf(body, "llm"));
        assertEquals("pending", statusOf(body, "complete"));
        assertTrue(((List<?>) body.get("toolEvents")).isEmpty());
    }

    @Test
    void runningDefectShowsLlmActiveWithTools() {
        List<Map<String, Object>> agentEvents = Arrays.asList(
                agentEvent("RUN_START", "RUNNING", null, null, null, null),
                agentEvent("TURN_START", "RUNNING", 1, null, null, null),
                agentEvent("TOOL_RESULT", "SUCCESS", 1, "supplement_methods", 1200L, "{\"success\":true,\"turn\":1}"),
                agentEvent("TURN_END", "SUCCESS", 1, null, null, "{\"promptTokens\":1500,\"completionTokens\":400}"));
        List<Map<String, Object>> logEvents = Arrays.asList(
                logEvent("DEFECT_AUDIT_START", "success", "sess-1", 10L, null));
        stubDefectQueries(agentEvents, logEvents);

        Map<String, Object> body = body(controller.execution(1L));
        assertEquals("done", statusOf(body, "prepare"));
        assertEquals("active", statusOf(body, "llm"));
        assertEquals("done", statusOf(body, "tool:supplement_methods"));
        assertEquals("pending", statusOf(body, "chain_contract"));

        Map<String, Object> stats = (Map<String, Object>) body.get("stats");
        assertEquals(1, ((Number) stats.get("llmCalls")).intValue());
        assertEquals(1, ((Number) stats.get("toolCalls")).intValue());
        assertEquals(1500L, ((Number) stats.get("tokensIn")).longValue());
        List<?> toolEvents = (List<?>) body.get("toolEvents");
        assertEquals(1, toolEvents.size());
    }

    @Test
    void violationTriggersRepairLoop() {
        List<Map<String, Object>> agentEvents = Arrays.asList(
                agentEvent("RUN_START", "RUNNING", null, null, null, null),
                agentEvent("RUN_END", "SUCCESS", null, null, 9000L,
                        "{\"turns\":2,\"tokensIn\":3000,\"tokensOut\":800,\"toolCalls\":3}"));
        List<Map<String, Object>> logEvents = Arrays.asList(
                logEvent("DEFECT_AUDIT_START", "success", "sess-1", 10L, null),
                logEvent("CHAIN_CONTRACT_VIOLATION", "failed", null, 300L,
                        "{\"violations\":\"expected 3 disposed 2\"}"));
        stubDefectQueries(agentEvents, logEvents);
        when(jdbc.queryForList(ArgumentMatchers.contains("PLAN_GATE"), ArgumentMatchers.<Object>any()))
                .thenReturn(new ArrayList<Map<String, Object>>());

        Map<String, Object> body = body(controller.execution(1L));
        assertEquals("done", statusOf(body, "llm"));
        assertEquals("done", statusOf(body, "chain_contract"));
        assertEquals("active", statusOf(body, "repair"), "漏链未修复 → repair 活跃");
        Map<String, Object> stats = (Map<String, Object>) body.get("stats");
        assertEquals(2, ((Number) stats.get("llmCalls")).intValue(), "RUN_END turns 覆盖");
        assertEquals(3000L, ((Number) stats.get("tokensIn")).longValue(), "RUN_END tokens 覆盖 TURN_END 累计");
    }

    @Test
    void repairedAndCompletedDefectShowsFullSpineDone() {
        List<Map<String, Object>> agentEvents = Arrays.asList(
                agentEvent("RUN_END", "SUCCESS", null, null, 12000L,
                        "{\"turns\":2,\"tokensIn\":3000,\"tokensOut\":800,\"toolCalls\":1}"),
                agentEvent("TOOL_RESULT", "SUCCESS", 1, "expand_frontier", 80L, "{\"success\":true}"));
        List<Map<String, Object>> logEvents = Arrays.asList(
                logEvent("DEFECT_AUDIT_START", "success", "sess-9", 10L, null),
                logEvent("CHAIN_CONTRACT_VIOLATION", "failed", null, 300L, "{\"violations\":\"miss 1\"}"),
                logEvent("EDGE_INTAKE", "success", null, 410L,
                        "{\"proposed\":2,\"injected\":1,\"corroborated\":0,\"rejected\":1}"),
                logEvent("CHAIN_CONTRACT_REPAIRED", "success", null, 500L, "{\"repairRounds\":1}"),
                logEvent("AUDIT_PUBLISHED", "success", null, 150L, "{\"path\":\"multi\"}"),
                logEvent("DEFECT_AUDIT_COMPLETE", "success", null, 620L, null));
        stubDefectQueries(agentEvents, logEvents);
        when(jdbc.queryForList(ArgumentMatchers.contains("PLAN_GATE"), ArgumentMatchers.<Object>any()))
                .thenReturn(new ArrayList<Map<String, Object>>());

        Map<String, Object> body = body(controller.execution(1L));
        assertEquals("done", statusOf(body, "llm"));
        assertEquals("done", statusOf(body, "chain_contract"));
        assertEquals("done", statusOf(body, "repair"), "契约修复 → repair 完成");
        assertEquals("done", statusOf(body, "edge_intake"));
        assertEquals("done", statusOf(body, "saving"));
        assertEquals("done", statusOf(body, "publish"));
        assertEquals("done", statusOf(body, "complete"));
        assertTrue(statusOf(body, "plan_gate") != null, "plan_gate 必须有步骤");
    }

    @Test
    void projectLevelAggregatesLatestBatchWindow() {
        // SQL 按 id DESC 返回（新→旧）；控制器 reverse 后为时间正序
        List<Map<String, Object>> logEvents = new ArrayList<Map<String, Object>>();
        logEvents.add(logEvent("BATCH_COMPLETE", "success", null, 20000L, null));
        logEvents.add(logEvent("AUDIT_PUBLISHED", "success", null, 100L, null));
        logEvents.add(logEvent("PLAN_GATE_PASSED", "success", null, null, null));
        logEvents.add(logEvent("CHAIN_CONTRACT_PASSED", "success", null, 200L, null));
        logEvents.add(logEvent("DEFECT_AUDIT_COMPLETE", "success", null, 8000L, null));
        logEvents.add(logEvent("DEFECT_AUDIT_COMPLETE", "success", null, 7000L, null));
        logEvents.add(logEvent("DEFECT_AUDIT_START", "success", null, null, null));
        logEvents.add(logEvent("DEFECT_AUDIT_START", "success", null, null, null));
        logEvents.add(logEvent("BATCH_START", "success", null, 5L, null));
        when(jdbc.queryForList(anyString(), ArgumentMatchers.<Object>any()))
                .thenReturn(logEvents)
                .thenReturn(new ArrayList<Map<String, Object>>()); // RUN_END 查询返回空

        Map<String, Object> body = body(controller.projectExecution(7L));
        assertEquals("done", statusOf(body, "llm"));
        assertEquals("done", statusOf(body, "chain_contract"));
        assertEquals("done", statusOf(body, "plan_gate"));
        assertEquals("done", statusOf(body, "complete"));
        Map<String, Object> stats = (Map<String, Object>) body.get("stats");
        assertEquals(2, ((Number) stats.get("totalDefects")).intValue());
        assertEquals(2, ((Number) stats.get("completedDefects")).intValue());
    }

    private void stubDefectQueries(List<Map<String, Object>> agentEvents,
                                   List<Map<String, Object>> logEvents) {
        when(jdbc.queryForList(ArgumentMatchers.contains("agent_execution_events"),
                ArgumentMatchers.<Object>any()))
                .thenReturn(agentEvents);
        when(jdbc.queryForList(ArgumentMatchers.contains("DEFECT_AUDIT_START"),
                ArgumentMatchers.<Object>any()))
                .thenReturn(logEvents);
    }
}
