package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
import com.codeaudit.code_audit_backend.model.AuditPlanUnitEntity;
import com.codeaudit.code_audit_backend.repository.AuditPlanUnitRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 执行过程黑板数据源——把 Agent 执行事件（AiAuditLog TOOL_CALL/TOOL_RESULT/
 * MODEL_REQUEST/MODEL_RESPONSE/CHAIN_CONTRACT_*）转为前端步骤序列。
 * 前端 ExecutionBlackboard 组件消费此数据实时渲染管线。
 */
@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class ExecutionEventController {

    @Autowired(required = false)
    private JdbcTemplate jdbcTemplate;

    @Autowired(required = false)
    private AuditPlanUnitRepository planUnitRepository;

    /**
     * 获取某缺陷的执行步骤序列（轮询——前端 2s 间隔拉取即可达到准实时效果）。
     * 返回 { steps: [{key,label,status,durationMs,detail,icon}], stats: {...} }。
     */
    @GetMapping("/defects/{defectId}/execution")
    public ResponseEntity<Map<String, Object>> execution(@PathVariable("defectId") Long defectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>();
        Map<String, Object> stats = new LinkedHashMap<String, Object>();
        try {
            if (jdbcTemplate == null) {
                body.put("steps", steps);
                body.put("stats", stats);
                return ResponseEntity.ok(body);
            }
            // 查询该缺陷的 AiAuditLog 事件（按时间序）
            List<Map<String, Object>> events = jdbcTemplate.queryForList(
                    "SELECT event_type, status, detail_json, duration_ms, llm_calls, "
                            + "defect_id, created_at FROM ai_audit_log "
                            + "WHERE defect_id = ? ORDER BY id ASC LIMIT 100",
                    defectId);

            int llmCalls = 0;
            int toolCalls = 0;
            long totalDuration = 0;
            String currentPhase = "pending";

            for (Map<String, Object> event : events) {
                String eventType = String.valueOf(event.get("event_type"));
                String status = String.valueOf(event.get("status"));
                long durationMs = event.get("duration_ms") != null
                        ? ((Number) event.get("duration_ms")).longValue() : 0;
                totalDuration += durationMs;

                switch (eventType) {
                    case "BATCH_START":
                        steps.add(step("prepare", "done", durationMs, null));
                        break;
                    case "DEFECT_AUDIT_START":
                        steps.add(step("workflow_sync", "done", durationMs, null));
                        currentPhase = "llm";
                        break;
                    case "MODEL_REQUEST":
                        llmCalls++;
                        break;
                    case "MODEL_RESPONSE":
                        steps.add(step("llm", "done".equals(status) ? "done" : "error",
                                durationMs, llmCalls + " 轮"));
                        break;
                    case "TOOL_CALL":
                        toolCalls++;
                        break;
                    case "TOOL_RESULT": {
                        String toolName = extractFromDetail(event.get("detail_json"), "toolName");
                        Map<String, Object> s = step("tool:" + toolName,
                                "failed".equals(status) ? "error" : "done",
                                durationMs, toolName);
                        steps.add(s);
                        break;
                    }
                    case "CHAIN_CONTRACT_PASSED":
                        steps.add(step("chain_contract", "done", durationMs, "通过"));
                        break;
                    case "CHAIN_CONTRACT_REPAIRED":
                        steps.add(step("repair", "done", durationMs, "补齐"));
                        break;
                    case "CHAIN_CONTRACT_VIOLATION":
                        steps.add(step("chain_contract", "error", durationMs, "违规"));
                        break;
                    case "DEFECT_AUDIT_SKIPPED":
                        currentPhase = "skipped";
                        steps.add(step("saving", "skipped", durationMs, "跳过"));
                        break;
                    case "DEFECT_AUDIT_COMPLETE":
                        steps.add(step("saving", "done", durationMs, null));
                        steps.add(step("complete", "done", durationMs, null));
                        currentPhase = "complete";
                        break;
                    default:
                        break;
                }
            }

            // 如果最后一个步骤不是 complete/skipped，当前步骤标记 active
            if (!"complete".equals(currentPhase) && !"skipped".equals(currentPhase) && !steps.isEmpty()) {
                Map<String, Object> last = steps.get(steps.size() - 1);
                last.put("status", "active");
            }

            stats.put("llmCalls", Integer.valueOf(llmCalls));
            stats.put("toolCalls", Integer.valueOf(toolCalls));
            stats.put("durationMs", Long.valueOf(totalDuration));

        } catch (Exception e) {
            log.warn("执行事件查询失败 defectId={}: {}", defectId, e.getMessage());
        }
        body.put("steps", steps);
        body.put("stats", stats);
        return ResponseEntity.ok(body);
    }

    private static Map<String, Object> step(String key, String status, long durationMs, String detail) {
        Map<String, Object> map = new LinkedHashMap<String, Object>();
        map.put("key", key);
        map.put("status", status);
        map.put("durationMs", Long.valueOf(durationMs));
        if (detail != null) {
            map.put("detail", detail);
        }
        return map;
    }

    private static String extractFromDetail(Object detailJson, String key) {
        if (detailJson == null) {
            return "unknown";
        }
        try {
            String text = String.valueOf(detailJson);
            // 简单 JSON 字段提取（不引入 Jackson 依赖——AiAuditLog detail_json 是 JSON 字符串）
            int idx = text.indexOf("\"" + key + "\":\"");
            if (idx >= 0) {
                int start = idx + key.length() + 4;
                int end = text.indexOf('"', start);
                return end > start ? text.substring(start, end) : "unknown";
            }
            return "unknown";
        } catch (Exception e) {
            return "unknown";
        }
    }
}
