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

    /**
     * 项目级执行黑板——聚合当前批全部缺陷的执行步骤。
     * 返回 { steps: [...], stats: { totalDefects, completedDefects, llmCalls, toolCalls, durationMs } }
     */
    @GetMapping("/projects/{projectId}/execution")
    public ResponseEntity<Map<String, Object>> projectExecution(
            @PathVariable("projectId") Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>();
        Map<String, Object> stats = new LinkedHashMap<String, Object>();
        try {
            if (jdbcTemplate == null) {
                body.put("steps", steps);
                body.put("stats", stats);
                return ResponseEntity.ok(body);
            }
            // 找该项目最近的缺陷审计事件（按时间倒序取前 200 条足够覆盖一批）
            List<Map<String, Object>> events = jdbcTemplate.queryForList(
                    "SELECT event_type, status, detail_json, duration_ms, llm_calls, "
                            + "defect_id, created_at FROM ai_audit_log "
                            + "WHERE project_id = ? AND event_type IN ("
                            + "  'BATCH_START','DEFECT_AUDIT_START','DEFECT_AUDIT_COMPLETE',"
                            + "  'DEFECT_AUDIT_SKIPPED','DEFECT_AUDIT_FAILED',"
                            + "  'MODEL_REQUEST','MODEL_RESPONSE',"
                            + "  'TOOL_CALL','TOOL_RESULT',"
                            + "  'CHAIN_CONTRACT_PASSED','CHAIN_CONTRACT_VIOLATION',"
                            + "  'CHAIN_CONTRACT_REPAIRED') "
                            + "ORDER BY id DESC LIMIT 200",
                    projectId);

            // 反转为时间正序
            java.util.Collections.reverse(events);

            int totalDefects = 0;
            int completedDefects = 0;
            int llmCalls = 0;
            int toolCalls = 0;
            long totalDuration = 0;
            int violations = 0;
            int passes = 0;
            String currentPhase = "pending";
            Long batchStartDefectId = null;

            for (Map<String, Object> event : events) {
                String eventType = String.valueOf(event.get("event_type"));
                long durationMs = event.get("duration_ms") != null
                        ? ((Number) event.get("duration_ms")).longValue() : 0;
                totalDuration += durationMs;
                Long defectId = event.get("defect_id") != null
                        ? ((Number) event.get("defect_id")).longValue() : null;

                switch (eventType) {
                    case "BATCH_START":
                        steps.add(step("prepare", "done", durationMs, null));
                        currentPhase = "running";
                        break;
                    case "DEFECT_AUDIT_START":
                        totalDefects++;
                        if (batchStartDefectId == null) {
                            batchStartDefectId = defectId;
                        }
                        break;
                    case "MODEL_REQUEST":
                        llmCalls++;
                        break;
                    case "MODEL_RESPONSE":
                        // 最后一个 MODEL_RESPONSE 更新 llm 步骤状态
                        updateOrAddStep(steps, "llm", "done".equals(String.valueOf(event.get("status"))) ? "done" : "error",
                                durationMs, llmCalls + " 轮");
                        break;
                    case "TOOL_CALL":
                        toolCalls++;
                        break;
                    case "TOOL_RESULT":
                        updateOrAddStep(steps, "tool:" + extractFromDetail(event.get("detail_json"), "toolName"),
                                "failed".equals(String.valueOf(event.get("status"))) ? "error" : "done",
                                durationMs, null);
                        break;
                    case "CHAIN_CONTRACT_PASSED":
                        passes++;
                        updateOrAddStep(steps, "chain_contract", "done", durationMs, "通过");
                        break;
                    case "CHAIN_CONTRACT_VIOLATION":
                        violations++;
                        updateOrAddStep(steps, "chain_contract", "error", durationMs, "违规");
                        break;
                    case "DEFECT_AUDIT_COMPLETE":
                        completedDefects++;
                        break;
                    case "DEFECT_AUDIT_FAILED":
                        updateOrAddStep(steps, "llm", "error", durationMs, "模型失败");
                        break;
                    default:
                        break;
                }
            }

            // 构建管线步骤（项目级：宏观视图）
            steps.clear();
            if (totalDefects > 0) {
                steps.add(step("prepare", "done", 0, null));
                steps.add(step("workflow_sync", "done", 0, null));
                steps.add(step("llm", completedDefects >= totalDefects ? "done" : "active", 0,
                        completedDefects + "/" + totalDefects + " 缺陷"));
                if (toolCalls > 0) {
                    steps.add(step("tool:agent", "done", 0, toolCalls + " 次调用"));
                }
                if (passes > 0 || violations > 0) {
                    steps.add(step("chain_contract", violations == 0 ? "done" : "error", 0,
                            "通过" + passes + " 违规" + violations));
                }
                steps.add(step("saving", completedDefects >= totalDefects ? "done" : "pending", 0,
                        completedDefects + "/" + totalDefects));
                steps.add(step("complete", completedDefects >= totalDefects ? "done" : "pending", 0,
                        completedDefects + "/" + totalDefects));
            }

            stats.put("totalDefects", Integer.valueOf(totalDefects));
            stats.put("completedDefects", Integer.valueOf(completedDefects));
            stats.put("llmCalls", Integer.valueOf(llmCalls));
            stats.put("toolCalls", Integer.valueOf(toolCalls));
            stats.put("chainContractPassed", Integer.valueOf(passes));
            stats.put("chainContractViolations", Integer.valueOf(violations));
            stats.put("durationMs", Long.valueOf(totalDuration));

        } catch (Exception e) {
            log.warn("项目级执行事件查询失败 projectId={}: {}", projectId, e.getMessage());
        }
        body.put("steps", steps);
        body.put("stats", stats);
        return ResponseEntity.ok(body);
    }

    private static void updateOrAddStep(List<Map<String, Object>> steps, String key,
                                          String status, long durationMs, String detail) {
        for (Map<String, Object> s : steps) {
            if (key.equals(s.get("key"))) {
                s.put("status", status);
                if (durationMs > 0) {
                    s.put("durationMs", Long.valueOf(durationMs));
                }
                if (detail != null) {
                    s.put("detail", detail);
                }
                return;
            }
        }
        steps.add(step(key, status, durationMs, detail));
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
