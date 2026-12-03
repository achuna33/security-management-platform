package com.codeaudit.code_audit_backend.controller;

import com.alibaba.fastjson2.JSON;
import com.alibaba.fastjson2.JSONObject;
import com.codeaudit.code_audit_backend.audit.ai.AiAuditLogEventType;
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
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 执行过程黑板数据源——聚合 agent_execution_events（工具/轮次，漏洞审计链路经
 * AuditExecutionEventRecorder 落库，带 defectId）与 ai_audit_logs（生命周期/
 * 链契约/守门/发布事件），输出完整 12 相位脊柱（未到相位 pending/skipped 占位）
 * + tool:* 步骤 + repair 回环 + token 统计 + toolEvents（喂 ToolTimeline）。
 * 前端 ExecutionBlackboard/FlowBlackboard 消费 steps。轮询快照保底（2-3s），
 * /execution/stream SSE 实时（PR-3）双轨。
 */
@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class ExecutionEventController {

    @Autowired(required = false)
    private JdbcTemplate jdbcTemplate;

    @Autowired(required = false)
    private com.codeaudit.code_audit_backend.audit.ai.agentloop.ExecutionEventBroadcaster executionEventBroadcaster;

    /** 缺陷级执行事件 SSE——turn/tool/done 实时推送（事件形状对齐前端 applyToolEvent）。 */
    @GetMapping(value = "/defects/{defectId}/execution/stream",
            produces = org.springframework.http.MediaType.TEXT_EVENT_STREAM_VALUE)
    public org.springframework.web.servlet.mvc.method.annotation.SseEmitter executionStream(
            @PathVariable("defectId") Long defectId,
            javax.servlet.http.HttpServletResponse response) {
        response.setHeader("Cache-Control", "no-cache, no-transform");
        response.setHeader("X-Accel-Buffering", "no");
        response.setHeader("Connection", "keep-alive");
        if (executionEventBroadcaster == null) {
            org.springframework.web.servlet.mvc.method.annotation.SseEmitter emitter =
                    new org.springframework.web.servlet.mvc.method.annotation.SseEmitter(0L);
            emitter.complete();
            return emitter;
        }
        return executionEventBroadcaster.subscribe(defectId);
    }

    /** 缺陷级：该缺陷最近一次审计的执行步骤序列（完整脊柱）。 */
    @GetMapping("/defects/{defectId}/execution")
    public ResponseEntity<Map<String, Object>> execution(@PathVariable("defectId") Long defectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>();
        Map<String, Object> stats = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> toolEvents = new ArrayList<Map<String, Object>>();
        body.put("steps", steps);
        body.put("stats", stats);
        body.put("toolEvents", toolEvents);
        try {
            if (jdbcTemplate == null) {
                return ResponseEntity.ok(body);
            }
            // P5：按最近一次 run 过滤——此前窗口取「最近 60 条日志 + 300 条 Agent 事件」不分轮次，
            // 批量轮与单发重审轮的事件被拼进同一条 12 相位脊柱（auditComplete/auditFailed 同真、
            // 契约/发布事件跨轮错配）。DEFECT_AUDIT_START 的 session_id 即一次 auditBatch（一轮）。
            String latestSessionId = null;
            List<Map<String, Object>> latestStart = jdbcTemplate.queryForList(
                    "SELECT session_id FROM ai_audit_logs WHERE defect_id = ? "
                            + "AND event_type = 'DEFECT_AUDIT_START' AND session_id IS NOT NULL "
                            + "ORDER BY id DESC LIMIT 1",
                    defectId);
            if (!latestStart.isEmpty() && latestStart.get(0).get("session_id") != null) {
                latestSessionId = String.valueOf(latestStart.get(0).get("session_id"));
            }
            List<Map<String, Object>> agentEvents;
            // agent 事件的 run 粒度：run_id=defect-audit-{id}-{ts}（recorder 启动时生成，与
            // 批次 session 不同源）——按该缺陷最新 run_id 取窗口；无事件时回退空窗口
            String latestAgentRunId = null;
            List<Map<String, Object>> latestRun = jdbcTemplate.queryForList(
                    "SELECT run_id FROM agent_execution_events WHERE defect_id = ? "
                            + "AND run_id IS NOT NULL ORDER BY id DESC LIMIT 1",
                    defectId);
            if (!latestRun.isEmpty() && latestRun.get(0).get("run_id") != null) {
                latestAgentRunId = String.valueOf(latestRun.get(0).get("run_id"));
            }
            if (latestAgentRunId != null) {
                agentEvents = jdbcTemplate.queryForList(
                        "SELECT event_type, status, turn_no, tool_name, duration_ms, payload_json "
                                + "FROM agent_execution_events WHERE defect_id = ? AND run_id = ? "
                                + "ORDER BY id ASC LIMIT 300",
                        defectId, latestAgentRunId);
            } else {
                agentEvents = jdbcTemplate.queryForList(
                        "SELECT event_type, status, turn_no, tool_name, duration_ms, payload_json "
                                + "FROM agent_execution_events WHERE defect_id = ? ORDER BY id ASC LIMIT 300",
                        defectId);
            }
            List<Map<String, Object>> logEvents;
            if (latestSessionId != null) {
                logEvents = jdbcTemplate.queryForList(
                        "SELECT event_type, status, session_id, duration_ms, detail_json "
                                + "FROM ai_audit_logs WHERE defect_id = ? AND session_id = ? AND event_type IN ("
                                + "  'DEFECT_AUDIT_START','DEFECT_AUDIT_COMPLETE','DEFECT_AUDIT_FAILED',"
                                + "  'DEFECT_AUDIT_SKIPPED',"
                                + "  'CHAIN_CONTRACT_PASSED','CHAIN_CONTRACT_REPAIRED','CHAIN_CONTRACT_VIOLATION',"
                                + "  'CHAIN_ENUM_MISSING_SAST','CHAIN_FUSION_DEGRADED','CHAIN_FUSION_UNAVAILABLE',"
                                + "  'CHAIN_CONTRACT_TRUNCATED','CHAIN_SINK_TRUNCATED','CHAIN_FUSION_SHADOW_OBSERVED',"
                                + "  'EDGE_INTAKE','AUDIT_PUBLISHED') "
                                + "ORDER BY id DESC LIMIT 60",
                        defectId, latestSessionId);
            } else {
                logEvents = jdbcTemplate.queryForList(
                        "SELECT event_type, status, session_id, duration_ms, detail_json "
                                + "FROM ai_audit_logs WHERE defect_id = ? AND event_type IN ("
                                + "  'DEFECT_AUDIT_START','DEFECT_AUDIT_COMPLETE','DEFECT_AUDIT_FAILED',"
                                + "  'DEFECT_AUDIT_SKIPPED',"
                                + "  'CHAIN_CONTRACT_PASSED','CHAIN_CONTRACT_REPAIRED','CHAIN_CONTRACT_VIOLATION',"
                                + "  'CHAIN_ENUM_MISSING_SAST','CHAIN_FUSION_DEGRADED','CHAIN_FUSION_UNAVAILABLE',"
                                + "  'CHAIN_CONTRACT_TRUNCATED','CHAIN_SINK_TRUNCATED','CHAIN_FUSION_SHADOW_OBSERVED',"
                                + "  'EDGE_INTAKE','AUDIT_PUBLISHED') "
                                + "ORDER BY id DESC LIMIT 60",
                        defectId);
            }
            Collections.reverse(logEvents);

            DefectExecutionAssembler assembler = new DefectExecutionAssembler(agentEvents, logEvents);
            // plan_gate 为批级事件（无 defectId）——经会话 id 关联批末守门结果
            String sessionId = assembler.findSessionId();
            if (sessionId != null) {
                List<Map<String, Object>> gateRow = jdbcTemplate.queryForList(
                        "SELECT event_type FROM ai_audit_logs "
                                + "WHERE session_id = ? AND event_type IN ('PLAN_GATE_PASSED','PLAN_GATE_FAILED') "
                                + "ORDER BY id DESC LIMIT 1",
                        sessionId);
                if (!gateRow.isEmpty()) {
                    assembler.applyPlanGate("PLAN_GATE_PASSED".equals(String.valueOf(gateRow.get(0).get("event_type"))));
                }
            }
            assembler.assemble(steps, stats, toolEvents);
        } catch (Exception e) {
            log.warn("执行事件查询失败 defectId={}: {}", defectId, e.getMessage());
        }
        return ResponseEntity.ok(body);
    }

    /** 项目级：最近一批审计的宏观执行黑板。 */
    @GetMapping("/projects/{projectId}/execution")
    public ResponseEntity<Map<String, Object>> projectExecution(@PathVariable("projectId") Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> steps = new ArrayList<Map<String, Object>>();
        Map<String, Object> stats = new LinkedHashMap<String, Object>();
        body.put("steps", steps);
        body.put("stats", stats);
        try {
            if (jdbcTemplate == null) {
                return ResponseEntity.ok(body);
            }
            List<Map<String, Object>> logEvents = jdbcTemplate.queryForList(
                    "SELECT event_type, status, duration_ms, detail_json "
                    + "FROM ai_audit_logs WHERE project_id = ? AND event_type IN ("
                    + "  'BATCH_START','BATCH_COMPLETE',"
                    + "  'DEFECT_AUDIT_START','DEFECT_AUDIT_COMPLETE','DEFECT_AUDIT_FAILED',"
                    + "  'DEFECT_AUDIT_SKIPPED',"
                    + "  'CHAIN_CONTRACT_PASSED','CHAIN_CONTRACT_REPAIRED','CHAIN_CONTRACT_VIOLATION',"
                    + "  'CHAIN_ENUM_MISSING_SAST','CHAIN_FUSION_DEGRADED','CHAIN_FUSION_UNAVAILABLE',"
                    + "  'CHAIN_CONTRACT_TRUNCATED','CHAIN_SINK_TRUNCATED','CHAIN_FUSION_SHADOW_OBSERVED',"
                    + "  'EDGE_INTAKE','PLAN_GATE_PASSED','PLAN_GATE_FAILED','AUDIT_PUBLISHED') "
                            + "ORDER BY id DESC LIMIT 400",
                    projectId);
            Collections.reverse(logEvents);
            ProjectExecutionAssembler assembler =
                    new ProjectExecutionAssembler(logEvents, jdbcTemplate, projectId);
            assembler.assemble(steps, stats);
        } catch (Exception e) {
            log.warn("项目级执行事件查询失败 projectId={}: {}", projectId, e.getMessage());
        }
        return ResponseEntity.ok(body);
    }

    // ------------------------------------------------------------------
    // 缺陷级聚合器
    // ------------------------------------------------------------------

    private static final class DefectExecutionAssembler {
        private final List<Map<String, Object>> agentEvents;
        private final List<Map<String, Object>> logEvents;

        private boolean auditStarted;
        private boolean auditComplete;
        private boolean auditFailed;
        private boolean auditSkipped;
        private boolean contractPassed;
        private boolean contractRepaired;
        private boolean contractViolation;
        private String violationDetail;
        private boolean published;
        private String publishDetail;
        private JSONObject edgeIntakeDetail;
        private Boolean planGatePassed;
        private int turns;
        private int toolCalls;
        private long tokensIn;
        private long tokensOut;
        private boolean hasTokens;
        private boolean runEnded;
        private boolean runFailed;
        /** 工具聚合：[count, totalMs, failedCount, lastMs] */
        private final Map<String, long[]> toolAgg = new LinkedHashMap<String, long[]>();
        private final List<Map<String, Object>> toolEvents = new ArrayList<Map<String, Object>>();

        DefectExecutionAssembler(List<Map<String, Object>> agentEvents,
                                 List<Map<String, Object>> logEvents) {
            this.agentEvents = agentEvents;
            this.logEvents = logEvents;
        }

        String findSessionId() {
            for (Map<String, Object> row : logEvents) {
                if ("DEFECT_AUDIT_START".equals(row.get("event_type")) && row.get("session_id") != null) {
                    return String.valueOf(row.get("session_id"));
                }
            }
            return null;
        }

        void applyPlanGate(boolean passed) {
            this.planGatePassed = Boolean.valueOf(passed);
        }

        void assemble(List<Map<String, Object>> steps, Map<String, Object> stats,
                      List<Map<String, Object>> toolEventsOut) {
            scanLogs();
            scanAgentEvents();

            boolean hasAny = auditStarted || !agentEvents.isEmpty();
            boolean terminal = auditComplete || auditFailed || auditSkipped;

            // 脊柱：prepare → workflow_sync → llm → chain_contract → [repair] → edge_intake → saving → plan_gate → publish → complete
            steps.add(step("prepare", hasAny ? "done" : "pending", 0, null));
            steps.add(step("workflow_sync", hasAny ? "done" : "pending", 0, null));

            boolean contractTouchedEarly = contractPassed || contractRepaired || contractViolation;
            String llmStatus = "pending";
            String llmDetail = turns > 0 ? turns + " 轮" : null;
            if (auditSkipped) {
                llmStatus = "skipped";
                llmDetail = "跳过";
            } else if (auditFailed && !contractTouchedEarly && !published) {
                llmStatus = "error";
                llmDetail = "模型失败";
            } else if (runEnded && runFailed) {
                llmStatus = "error";
                llmDetail = "模型失败";
            } else if (runEnded || contractTouchedEarly || published || auditComplete) {
                llmStatus = "done";
            } else if (hasAny && !terminal) {
                // RUN 未收束（逐轮进行中/待启动）——llm 保持活跃
                llmStatus = "active";
            }
            steps.add(step("llm", llmStatus, 0, llmDetail));

            // 工具步骤挂在 llm 与 chain_contract 之间（蛇形画布自动归入附件列）
            for (Map.Entry<String, long[]> e : toolAgg.entrySet()) {
                long[] agg = e.getValue();
                steps.add(step("tool:" + e.getKey(),
                        agg[2] > 0 && agg[0] == agg[2] ? "error" : "done",
                        agg[3], agg[0] > 1 ? "×" + agg[0] : null));
            }

            boolean contractTouched = contractPassed || contractRepaired || contractViolation;
            String contractStatus = "pending";
            String contractDetail = null;
            if (contractRepaired) {
                contractStatus = "done";
                contractDetail = "修复通过";
            } else if (contractPassed) {
                contractStatus = "done";
                contractDetail = "通过";
            } else if (contractViolation) {
                contractStatus = "done";
                contractDetail = "漏链";
            } else if (auditComplete || auditSkipped || (runEnded && !runFailed)) {
                // 契约开关关闭/非链场景：如实标记未启用
                contractStatus = "skipped";
                contractDetail = auditComplete || auditSkipped ? "未启用" : null;
            }
            steps.add(step("chain_contract", contractStatus, 0, contractDetail));

            if (contractViolation) {
                boolean repairDone = contractRepaired || contractPassed;
                steps.add(step("repair", repairDone ? "done" : "active", 0, violationDetail));
            }

            String edgeStatus = edgeIntakeDetail != null ? "done"
                    : contractTouched && !terminal ? "active" : "pending";
            String edgeDetail = edgeIntakeDetail != null
                    ? "入图 " + number(edgeIntakeDetail.get("injected"))
                            + " / 已证 " + number(edgeIntakeDetail.get("corroborated"))
                            + " / 拒绝 " + number(edgeIntakeDetail.get("rejected"))
                    : null;
            steps.add(step("edge_intake", edgeStatus, 0, edgeDetail));

            String savingStatus = auditComplete ? "done" : auditSkipped ? "skipped"
                    : auditFailed ? "error"
                    : (published || contractTouched) && !terminal ? "active" : "pending";
            steps.add(step("saving", savingStatus, 0, null));

            String gateStatus = "skipped";
            String gateDetail = "批级";
            if (Boolean.TRUE.equals(planGatePassed)) {
                gateStatus = "done";
                gateDetail = "必检项已全部处置";
            } else if (Boolean.FALSE.equals(planGatePassed)) {
                gateStatus = "error";
                gateDetail = "仍有必检项未处置";
            } else if (auditComplete) {
                gateStatus = "pending";
                gateDetail = "批未关";
            } else {
                gateDetail = null;
            }
            steps.add(step("plan_gate", gateStatus, 0, gateDetail));

            steps.add(step("publish", published ? "done" : auditComplete ? "skipped" : "pending", 0, publishDetail));
            steps.add(step("complete",
                    auditComplete ? "done" : auditSkipped ? "skipped" : auditFailed ? "error" : "pending", 0, null));

            stats.put("llmCalls", Integer.valueOf(turns));
            stats.put("toolCalls", Integer.valueOf(toolCalls));
            if (hasTokens) {
                stats.put("tokensIn", Long.valueOf(tokensIn));
                stats.put("tokensOut", Long.valueOf(tokensOut));
            }
            stats.put("durationMs", Long.valueOf(sumDurations()));
            toolEventsOut.addAll(toolEvents);
        }

        private void scanLogs() {
            for (Map<String, Object> row : logEvents) {
                String type = String.valueOf(row.get("event_type"));
                if ("DEFECT_AUDIT_START".equals(type)) {
                    auditStarted = true;
                } else if ("DEFECT_AUDIT_COMPLETE".equals(type)) {
                    auditComplete = true;
                } else if ("DEFECT_AUDIT_FAILED".equals(type)) {
                    auditFailed = true;
                } else if ("DEFECT_AUDIT_SKIPPED".equals(type)) {
                    auditSkipped = true;
                } else if (AiAuditLogEventType.CHAIN_CONTRACT_PASSED.equals(type)) {
                    contractPassed = true;
                } else if (AiAuditLogEventType.CHAIN_CONTRACT_REPAIRED.equals(type)) {
                    contractRepaired = true;
                } else if (AiAuditLogEventType.CHAIN_CONTRACT_VIOLATION.equals(type)) {
                    contractViolation = true;
                    JSONObject detail = parseJson(row.get("detail_json"));
                    violationDetail = detail != null && detail.containsKey("violations")
                            ? clip(String.valueOf(detail.get("violations")), 60) : "CHAIN_SUPERSET_VIOLATION";
                } else if (AiAuditLogEventType.EDGE_INTAKE.equals(type)) {
                    edgeIntakeDetail = parseJson(row.get("detail_json"));
                } else if (AiAuditLogEventType.AUDIT_PUBLISHED.equals(type)) {
                    published = true;
                    JSONObject detail = parseJson(row.get("detail_json"));
                    publishDetail = detail != null && "multi".equals(String.valueOf(detail.get("path")))
                            ? "多路径双写" : "双写";
                }
            }
        }

        private void scanAgentEvents() {
            for (Map<String, Object> row : agentEvents) {
                String type = String.valueOf(row.get("event_type"));
                JSONObject payload = parseJson(row.get("payload_json"));
                if ("TOOL_RESULT".equals(type)) {
                    toolCalls++;
                    String toolName = row.get("tool_name") != null ? String.valueOf(row.get("tool_name")) : "unknown";
                    long durationMs = number(row.get("duration_ms"));
                    boolean failed = "FAILED".equals(String.valueOf(row.get("status")))
                            || (payload != null && Boolean.FALSE.equals(payload.get("success")));
                    long[] agg = toolAgg.get(toolName);
                    if (agg == null) {
                        agg = new long[]{0, 0, 0, 0};
                        toolAgg.put(toolName, agg);
                    }
                    agg[0]++;
                    agg[1] += durationMs;
                    if (failed) {
                        agg[2]++;
                    }
                    agg[3] = durationMs;
                    Map<String, Object> ev = new LinkedHashMap<String, Object>();
                    ev.put("eventType", "TOOL_RESULT");
                    ev.put("toolName", toolName);
                    ev.put("durationMs", Long.valueOf(durationMs));
                    ev.put("turn", row.get("turn_no"));
                    Map<String, Object> d = new LinkedHashMap<String, Object>();
                    d.put("success", Boolean.valueOf(!failed));
                    ev.put("detail", d);
                    if (toolEvents.size() < 50) {
                        toolEvents.add(ev);
                    }
                } else if ("TURN_END".equals(type)) {
                    turns = Math.max(turns, (int) number(row.get("turn_no")));
                    tokensIn += number(payload == null ? null : payload.get("promptTokens"));
                    tokensOut += number(payload == null ? null : payload.get("completionTokens"));
                    hasTokens = true;
                } else if ("RUN_END".equals(type)) {
                    runEnded = true;
                    runFailed = "FAILED".equals(String.valueOf(row.get("status")));
                    if (payload != null) {
                        turns = Math.max(turns, (int) number(payload.get("turns")));
                        // RUN_END 为整次运行汇总——覆盖 TURN_END 逐轮累计
                        if (payload.containsKey("tokensIn") || payload.containsKey("tokensOut")) {
                            tokensIn = number(payload.get("tokensIn"));
                            tokensOut = number(payload.get("tokensOut"));
                            hasTokens = true;
                        }
                        toolCalls = Math.max(toolCalls, (int) number(payload.get("toolCalls")));
                    }
                }
            }
        }

        private long sumDurations() {
            long total = 0;
            for (Map<String, Object> row : agentEvents) {
                total += number(row.get("duration_ms"));
            }
            for (Map<String, Object> row : logEvents) {
                total += number(row.get("duration_ms"));
            }
            return total;
        }
    }

    // ------------------------------------------------------------------
    // 项目级聚合器
    // ------------------------------------------------------------------

    private static final class ProjectExecutionAssembler {
        private final List<Map<String, Object>> windowEvents;
        private final JdbcTemplate jdbcTemplate;
        private final Long projectId;

        private boolean batchStarted;
        private boolean batchDone;
        private boolean batchFailed;
        private int totalDefects;
        private int completedDefects;
        private int failedDefects;
        private int skippedDefects;
        private int passes;
        private int violations;
        private int repaired;
        private int published;
        private long edgeInjected;
        private long edgeRejected;
        private String planGateStatus;
        private long tokensIn;
        private long tokensOut;
        private int toolCalls;
        private long batchDuration;
        private boolean hasTokens;

        ProjectExecutionAssembler(List<Map<String, Object>> logEvents, JdbcTemplate jdbcTemplate, Long projectId) {
            this.jdbcTemplate = jdbcTemplate;
            this.projectId = projectId;
            // 只取最近一个批次窗口（最后一条 BATCH_START 之后）
            int startIdx = -1;
            for (int i = logEvents.size() - 1; i >= 0; i--) {
                if ("BATCH_START".equals(logEvents.get(i).get("event_type"))) {
                    startIdx = i;
                    break;
                }
            }
            this.windowEvents = startIdx >= 0
                    ? new ArrayList<Map<String, Object>>(logEvents.subList(startIdx, logEvents.size()))
                    : new ArrayList<Map<String, Object>>(logEvents);
            scan();
            scanRunTokens();
        }

        private void scan() {
            for (Map<String, Object> row : windowEvents) {
                String type = String.valueOf(row.get("event_type"));
                if ("BATCH_START".equals(type)) {
                    batchStarted = true;
                } else if ("BATCH_COMPLETE".equals(type)) {
                    batchDone = true;
                    batchFailed = !AiAuditLogEventType.STATUS_SUCCESS.equals(String.valueOf(row.get("status")));
                    batchDuration = number(row.get("duration_ms"));
                } else if ("DEFECT_AUDIT_START".equals(type)) {
                    totalDefects++;
                } else if ("DEFECT_AUDIT_COMPLETE".equals(type)) {
                    completedDefects++;
                } else if ("DEFECT_AUDIT_FAILED".equals(type)) {
                    failedDefects++;
                } else if ("DEFECT_AUDIT_SKIPPED".equals(type)) {
                    skippedDefects++;
                } else if (AiAuditLogEventType.CHAIN_CONTRACT_PASSED.equals(type)) {
                    passes++;
                } else if (AiAuditLogEventType.CHAIN_CONTRACT_VIOLATION.equals(type)) {
                    violations++;
                } else if (AiAuditLogEventType.CHAIN_CONTRACT_REPAIRED.equals(type)) {
                    repaired++;
                } else if (AiAuditLogEventType.AUDIT_PUBLISHED.equals(type)) {
                    published++;
                } else if (AiAuditLogEventType.PLAN_GATE_PASSED.equals(type)) {
                    planGateStatus = "passed";
                } else if (AiAuditLogEventType.PLAN_GATE_FAILED.equals(type)) {
                    planGateStatus = "failed";
                } else if (AiAuditLogEventType.EDGE_INTAKE.equals(type)) {
                    JSONObject detail = parseJson(row.get("detail_json"));
                    if (detail != null) {
                        edgeInjected += number(detail.get("injected"));
                        edgeRejected += number(detail.get("rejected"));
                    }
                }
            }
        }

        /** token/工具统计：本批 RUN_END 汇总（agent_execution_events 按项目维度）。 */
        private void scanRunTokens() {
            if (!batchStarted || jdbcTemplate == null) {
                return;
            }
            try {
                List<Map<String, Object>> runs = jdbcTemplate.queryForList(
                        "SELECT payload_json FROM agent_execution_events "
                                + "WHERE project_id = ? AND event_type = 'RUN_END' ORDER BY id DESC LIMIT 100",
                        projectId);
                for (Map<String, Object> row : runs) {
                    JSONObject payload = parseJson(row.get("payload_json"));
                    if (payload == null) {
                        continue;
                    }
                    tokensIn += number(payload.get("tokensIn"));
                    tokensOut += number(payload.get("tokensOut"));
                    toolCalls += (int) number(payload.get("toolCalls"));
                    hasTokens = true;
                }
            } catch (Exception e) {
                log.warn("项目级 RUN_END 统计失败 projectId={}: {}", projectId, e.getMessage());
            }
        }

        void assemble(List<Map<String, Object>> steps, Map<String, Object> stats) {
            boolean hasDefects = totalDefects > 0;
            int processed = completedDefects + failedDefects + skippedDefects;
            boolean running = hasDefects && processed < totalDefects;

            steps.add(step("prepare", hasDefects ? "done" : "pending", 0, null));
            steps.add(step("workflow_sync", hasDefects ? "done" : "pending", 0, null));
            steps.add(step("llm", !hasDefects ? "pending" : running ? "active"
                            : failedDefects > 0 && completedDefects == 0 ? "error" : "done",
                    0, hasDefects ? completedDefects + "/" + totalDefects + " 缺陷" : null));
            if (toolCalls > 0) {
                steps.add(step("tool:agent", "done", 0, toolCalls + " 次调用"));
            }
            boolean contractTouched = passes + violations + repaired > 0;
            steps.add(step("chain_contract",
                    !contractTouched ? (batchDone ? "skipped" : "pending")
                            : violations > repaired ? (batchDone ? "error" : "done") : "done",
                    0, contractTouched ? "通过 " + passes + " / 漏链 " + violations + " / 修复 " + repaired : null));
            steps.add(step("edge_intake", edgeInjected + edgeRejected > 0 ? "done" : batchDone ? "skipped" : "pending",
                    0, edgeInjected + edgeRejected > 0 ? "入图 " + edgeInjected + " / 拒绝 " + edgeRejected : null));
            steps.add(step("saving", !hasDefects ? "pending" : batchDone || !running ? "done" : "active",
                    0, hasDefects ? completedDefects + "/" + totalDefects : null));
            steps.add(step("plan_gate",
                    "passed".equals(planGateStatus) ? "done" : "failed".equals(planGateStatus) ? "error"
                            : batchDone ? "skipped" : "pending",
                    0, "passed".equals(planGateStatus) ? "必检项已全部处置"
                            : "failed".equals(planGateStatus) ? "仍有必检项未处置" : null));
            steps.add(step("publish", published > 0 ? "done" : batchDone ? "skipped" : "pending", 0,
                    published > 0 ? published + " 次双写" : null));
            steps.add(step("complete", batchDone ? (batchFailed ? "error" : "done") : "pending", 0,
                    batchDone ? completedDefects + "/" + totalDefects : null));

            stats.put("totalDefects", Integer.valueOf(totalDefects));
            stats.put("completedDefects", Integer.valueOf(completedDefects));
            stats.put("failedDefects", Integer.valueOf(failedDefects));
            stats.put("skippedDefects", Integer.valueOf(skippedDefects));
            stats.put("llmCalls", Integer.valueOf(totalDefects));
            stats.put("toolCalls", Integer.valueOf(toolCalls));
            stats.put("chainContractPassed", Integer.valueOf(passes));
            stats.put("chainContractViolations", Integer.valueOf(violations));
            stats.put("chainContractRepaired", Integer.valueOf(repaired));
            if (hasTokens) {
                stats.put("tokensIn", Long.valueOf(tokensIn));
                stats.put("tokensOut", Long.valueOf(tokensOut));
            }
            stats.put("durationMs", Long.valueOf(batchDuration));
        }
    }

    // ------------------------------------------------------------------
    // 工具
    // ------------------------------------------------------------------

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

    private static JSONObject parseJson(Object value) {
        if (value == null) {
            return null;
        }
        try {
            String text = String.valueOf(value).trim();
            if (text.isEmpty() || text.charAt(0) != '{') {
                return null;
            }
            return JSON.parseObject(text);
        } catch (Exception e) {
            return null;
        }
    }

    private static long number(Object value) {
        return value instanceof Number ? ((Number) value).longValue() : 0;
    }

    private static String clip(String text, int max) {
        return text != null && text.length() > max ? text.substring(0, max) + "…" : text;
    }
}
