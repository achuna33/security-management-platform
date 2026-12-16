package com.codeaudit.code_audit_backend.audit.ai.agentloop;

import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventRecord;
import com.codeaudit.code_audit_backend.agent.record.AgentExecutionEventService;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 漏洞审计链路（PI Agent）的执行事件记录器——把 {@link AgentGraphRunner.GraphListener}
 * 的工具/轮次观测落到 agent_execution_events（带 defectId），驱动前端执行黑板。
 * 与 AI_MEM 扫描路径（PiAgentAuditor）共用同一张表与事件词表
 * （RUN_START/TURN_START/TOOL_RESULT/TURN_END/RUN_END）。
 * <p>
 * 任何记录失败只告警不外抛——事件留痕是旁路，不允许影响审计主流程。
 */
public final class AuditExecutionEventRecorder {

    public static final String EV_RUN_START = "RUN_START";
    public static final String EV_TURN_START = "TURN_START";
    public static final String EV_TOOL_RESULT = "TOOL_RESULT";
    public static final String EV_TURN_END = "TURN_END";
    public static final String EV_RUN_END = "RUN_END";

    private static final AuditExecutionEventRecorder NO_OP = new AuditExecutionEventRecorder(null, null, null, null, null);

    private final AgentExecutionEventService service;
    private final ExecutionEventBroadcaster broadcaster;
    private final String runId;
    private final Long projectId;
    private final Long defectId;
    private final long startedAt = System.currentTimeMillis();
    private final AtomicInteger toolCalls = new AtomicInteger();

    private AuditExecutionEventRecorder(AgentExecutionEventService service, ExecutionEventBroadcaster broadcaster,
                                        String runId, Long projectId, Long defectId) {
        this.service = service;
        this.broadcaster = broadcaster;
        this.runId = runId;
        this.projectId = projectId;
        this.defectId = defectId;
    }

    /**
     * 开启一次记录。服务缺席或缺陷维度缺失（chat/report 等无 defectId 场景）返回 NO_OP，
     * 调用方无需判空。broadcaster 可为 null（无 SSE 订阅通道时仅落库）。
     */
    public static AuditExecutionEventRecorder start(AgentExecutionEventService service,
                                                    Long projectId, Long defectId) {
        return start(service, null, projectId, defectId);
    }

    public static AuditExecutionEventRecorder start(AgentExecutionEventService service,
                                                    ExecutionEventBroadcaster broadcaster,
                                                    Long projectId, Long defectId) {
        if (service == null || projectId == null || defectId == null) {
            return NO_OP;
        }
        String runId = "defect-audit-" + defectId + "-" + System.currentTimeMillis();
        AuditExecutionEventRecorder recorder =
                new AuditExecutionEventRecorder(service, broadcaster, runId, projectId, defectId);
        recorder.record(EV_RUN_START, "RUNNING", null, null, null, null);
        return recorder;
    }

    public boolean isRecording() {
        return service != null;
    }

    /** 审计运行 id（与执行事件/对话日志共用；NO_OP 返回 null）。 */
    public String getRunId() {
        return runId;
    }

    public void turnStart(int turn) {
        record(EV_TURN_START, "RUNNING", Integer.valueOf(turn), null, null, null);
        Map<String, Object> event = new HashMap<String, Object>();
        event.put("type", "turn_start");
        event.put("turn", Integer.valueOf(turn));
        broadcast("turn_start", event);
    }

    public void toolResult(int turn, String toolName, long durationMs, boolean success) {
        toolResult(turn, toolName, durationMs, success, null);
    }

    /**
     * v2：携带工具结果明细（输出字符数/空响应/错误码标记——AVUL-SAST-00015174 排障盲区修复：
     * 原先 payload 只有 success/turn，工具空响应被 success=true 掩盖）。
     */
    public void toolResult(int turn, String toolName, long durationMs, boolean success,
                           Map<String, Object> extras) {
        toolCalls.incrementAndGet();
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("success", Boolean.valueOf(success));
        payload.put("turn", Integer.valueOf(turn));
        if (extras != null && !extras.isEmpty()) {
            payload.putAll(extras);
        }
        record(EV_TOOL_RESULT, success ? "SUCCESS" : "FAILED",
                Integer.valueOf(turn), toolName, Long.valueOf(durationMs), payload);
        Map<String, Object> event = new HashMap<String, Object>(payload);
        event.put("type", "tool_executed");
        event.put("toolName", toolName);
        event.put("durationMs", Long.valueOf(durationMs));
        broadcast("tool_executed", event);
    }

    public void turnEnd(int turn, int promptTokens, int completionTokens) {
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("promptTokens", Integer.valueOf(promptTokens));
        payload.put("completionTokens", Integer.valueOf(completionTokens));
        record(EV_TURN_END, "SUCCESS", Integer.valueOf(turn), null, null, payload);
        Map<String, Object> event = new HashMap<String, Object>(payload);
        event.put("type", "turn_end");
        event.put("turn", Integer.valueOf(turn));
        broadcast("turn_end", event);
    }

    public void runEnd(boolean success, int turns, long tokensIn, long tokensOut) {
        runEnd(success, turns, tokensIn, tokensOut, 0, false);
    }

    /**
     * 带失败恢复留痕的 run_end（W3/TODO-168）：recoveryAttempts=就地恢复次数（>0 才记），
     * resumed=本 run 是否发生过跨 run 续跑。续跑段与失败段同 runId、只在最后写一次 run_end，
     * 这两个字段是从库里区分「一次跑完」与「救回来」的唯一口径。
     */
    public void runEnd(boolean success, int turns, long tokensIn, long tokensOut,
                       int recoveryAttempts, boolean resumed) {
        Map<String, Object> payload = new HashMap<String, Object>();
        payload.put("turns", Integer.valueOf(turns));
        payload.put("tokensIn", Long.valueOf(tokensIn));
        payload.put("tokensOut", Long.valueOf(tokensOut));
        payload.put("toolCalls", Integer.valueOf(toolCalls.get()));
        if (recoveryAttempts > 0) {
            payload.put("recoveryAttempts", Integer.valueOf(recoveryAttempts));
        }
        if (resumed) {
            payload.put("resumed", Boolean.TRUE);
        }
        record(EV_RUN_END, success ? "SUCCESS" : "FAILED", null, null,
                Long.valueOf(System.currentTimeMillis() - startedAt), payload);
        Map<String, Object> event = new HashMap<String, Object>(payload);
        event.put("type", "done");
        event.put("success", Boolean.valueOf(success));
        broadcast("done", event);
    }

    private void broadcast(String eventName, Map<String, Object> event) {
        if (broadcaster == null || defectId == null) {
            return;
        }
        try {
            broadcaster.broadcast(defectId, eventName, event);
        } catch (Exception e) {
            // 广播失败不影响审计主流程
        }
    }

    private void record(String eventType, String status, Integer turn, String toolName,
                        Long durationMs, Map<String, Object> payload) {
        if (service == null) {
            return;
        }
        try {
            service.record(AgentExecutionEventRecord.builder()
                    .runId(runId)
                    .projectId(projectId)
                    .defectId(defectId)
                    .eventType(eventType)
                    .status(status)
                    .turn(turn)
                    .toolName(toolName)
                    .durationMs(durationMs)
                    .payload(payload)
                    .build());
        } catch (Exception e) {
            // 事件留痕失败不影响审计主流程
        }
    }
}
