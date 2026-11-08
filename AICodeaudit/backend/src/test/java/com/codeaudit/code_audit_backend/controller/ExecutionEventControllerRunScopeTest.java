package com.codeaudit.code_audit_backend.controller;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

/**
 * P5 回归：缺陷级执行黑板按「最近一次 run」过滤。
 *
 * <p>复现口径：批量 Agent 审计轮（session s1，该缺陷 DEFECT_AUDIT_FAILED）后用户单发重审
 * （session s2，DEFECT_AUDIT_COMPLETE）。修复前两轮事件拼进同一条 12 相位脊柱——
 * auditComplete 与 auditFailed 同真、llm 被旧轮失败拖成 error；修复后只渲染 s2 轮。</p>
 */
@ExtendWith(MockitoExtension.class)
class ExecutionEventControllerRunScopeTest {

    @Mock
    private JdbcTemplate jdbcTemplate;

    private ExecutionEventController controller;

    @BeforeEach
    void setUp() {
        controller = new ExecutionEventController();
        ReflectionTestUtils.setField(controller, "jdbcTemplate", jdbcTemplate);
    }

    @Test
    void blackboardRendersOnlyLatestRunAfterSingleReaudit() {
        // ① 最近一轮 session = s2；② 最近 agent run = run2 —— 两个锚点查询按调用序返回
        when(jdbcTemplate.queryForList(anyString(), eq(9L)))
                .thenReturn(rows(kv("session_id", "s2")), rows(kv("run_id", "run2")));
        // agent 事件窗口：仅 run2（1 轮 TURN_END）
        when(jdbcTemplate.queryForList(anyString(), eq(9L), eq("run2")))
                .thenReturn(rows(kv("event_type", "TURN_END", "turn_no", 1,
                        "payload_json", "{\"promptTokens\":10,\"completionTokens\":5}")));
        // 日志窗口：仅 s2 轮（START + COMPLETE；旧轮 s1 的 FAILED 不进窗口）
        when(jdbcTemplate.queryForList(anyString(), eq(9L), eq("s2")))
                .thenReturn(rows(
                        kv("event_type", "DEFECT_AUDIT_START", "session_id", "s2"),
                        kv("event_type", "DEFECT_AUDIT_COMPLETE", "session_id", "s2")));
        // plan_gate：无批级守门记录
        when(jdbcTemplate.queryForList(anyString(), eq("s2"))).thenReturn(rows());

        ResponseEntity<Map<String, Object>> response = controller.execution(9L);

        Map<String, Object> body = response.getBody();
        assertEquals("done", stepStatus(body, "complete"));
        assertEquals("done", stepStatus(body, "llm"));
        // 只有 run2 的一轮对话：llmCalls=1（若跨轮串台会混入旧 run 的轮次/失败标记）
        assertEquals(1, ((Number) ((Map<?, ?>) body.get("stats")).get("llmCalls")).intValue());
    }

    @Test
    void blackboardFallsBackToLegacyWindowWhenNoRunAnchors() {
        // 无 DEFECT_AUDIT_START、无 agent 事件（纯日志轮/旧数据）→ 回退全量窗口，不抛错
        // 单 vararg 调用序列：①最新session锚点 空 ②最新run锚点 空 ③legacy agent 全量 空 ④legacy 日志全量
        when(jdbcTemplate.queryForList(anyString(), eq(9L)))
                .thenReturn(rows(), rows(), rows())
                .thenReturn(rows(
                        kv("event_type", "DEFECT_AUDIT_START", "session_id", "s1"),
                        kv("event_type", "DEFECT_AUDIT_COMPLETE", "session_id", "s1")));
        when(jdbcTemplate.queryForList(anyString(), eq("s1"))).thenReturn(rows());

        ResponseEntity<Map<String, Object>> response = controller.execution(9L);

        assertEquals("done", stepStatus(response.getBody(), "complete"));
    }

    // ---- fixtures ----

    /** kv 交替构造单行（多键 LinkedHashMap）。 */
    private static Map<String, Object> kv(Object... kvPairs) {
        Map<String, Object> map = new LinkedHashMap<String, Object>();
        for (int i = 0; i + 1 < kvPairs.length; i += 2) {
            map.put(String.valueOf(kvPairs[i]), kvPairs[i + 1]);
        }
        return map;
    }

    private static List<Map<String, Object>> rows(Map<String, Object>... rows) {
        List<Map<String, Object>> list = new ArrayList<Map<String, Object>>();
        for (Map<String, Object> row : rows) {
            list.add(new LinkedHashMap<String, Object>(row));
        }
        return list;
    }

    private static String stepStatus(Map<String, Object> body, String key) {
        Object steps = body != null ? body.get("steps") : null;
        assertTrue(steps instanceof List, "steps 应为列表");
        for (Object step : (List<?>) steps) {
            Map<?, ?> map = (Map<?, ?>) step;
            if (key.equals(map.get("key"))) {
                return String.valueOf(map.get("status"));
            }
        }
        throw new AssertionError("未找到步骤 " + key);
    }
}
