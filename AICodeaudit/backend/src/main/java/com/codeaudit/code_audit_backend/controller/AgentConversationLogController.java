package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentConversationLogService;
import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * PI Agent 对话日志只读端点——前端对话时间线数据源。
 */
@RestController
@RequestMapping("/api/ai-audit")
@RequiredArgsConstructor
@Slf4j
public class AgentConversationLogController {

    private final AgentConversationLogService service;

    /**
     * 按缺陷查对话（逐轮逐消息）。
     * v2 参数：runId（缺省=最新运行；v1 存量数据回退全量）、afterId（运行内增量游标）。
     * v2 响应：messages 带id/runId/thinking/toolArgs/truncated；runs[] 历史运行元数据。
     */
    @GetMapping("/defects/{defectId}/conversation")
    public ResponseEntity<Map<String, Object>> defectConversation(
            @PathVariable("defectId") Long defectId,
            @RequestParam(value = "runId", required = false) String runId,
            @RequestParam(value = "afterId", required = false) Long afterId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> messages = new ArrayList<Map<String, Object>>();
        try {
            // 解析目标运行：显式 runId > 最新消息所在 runId（null → v1 存量，回退全量）
            String effectiveRun = runId;
            boolean legacyFallback = false;
            if (effectiveRun == null) {
                AgentConversationLogEntity latest = service.findLatest(defectId);
                if (latest != null && latest.getRunId() != null) {
                    effectiveRun = latest.getRunId();
                } else {
                    legacyFallback = latest != null;
                }
            }
            List<AgentConversationLogEntity> logs;
            if (effectiveRun != null && afterId != null) {
                logs = service.findByRunAfterId(defectId, effectiveRun, afterId);
            } else if (effectiveRun != null) {
                logs = service.findByRun(defectId, effectiveRun);
            } else {
                logs = legacyFallback ? service.findByDefect(defectId)
                        : java.util.Collections.<AgentConversationLogEntity>emptyList();
            }
            body.put("runId", effectiveRun);
            long tokensIn = 0;
            long tokensOut = 0;
            long durationMs = 0;
            int turns = 0;
            int lastTurn = 0;
            int toolCalls = 0;
            for (AgentConversationLogEntity log : logs) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("id", log.getId());
                m.put("runId", log.getRunId());
                m.put("turn", log.getTurnNumber());
                m.put("role", log.getRole());
                m.put("content", log.getContent());
                if (log.getThinking() != null) {
                    m.put("thinking", log.getThinking());
                }
                if (log.getToolArgs() != null) {
                    m.put("toolArgs", log.getToolArgs());
                }
                if (log.isTruncated()) {
                    m.put("truncated", Boolean.TRUE);
                }
                if (log.getToolCallId() != null) {
                    m.put("toolCallId", log.getToolCallId());
                }
                if (log.getToolName() != null) {
                    m.put("toolName", log.getToolName());
                }
                if (log.getPromptTokens() != null) {
                    m.put("promptTokens", log.getPromptTokens());
                    tokensIn += log.getPromptTokens();
                }
                if (log.getCompletionTokens() != null) {
                    m.put("completionTokens", log.getCompletionTokens());
                    tokensOut += log.getCompletionTokens();
                }
                if (log.getModel() != null) {
                    m.put("model", log.getModel());
                }
                if (log.getDurationMs() != null) {
                    m.put("durationMs", log.getDurationMs());
                    durationMs += log.getDurationMs();
                }
                if (log.getTurnNumber() != null && log.getTurnNumber() > lastTurn) {
                    lastTurn = log.getTurnNumber();
                    turns++;
                }
                if ("tool".equals(log.getRole())) {
                    toolCalls++;
                }
                messages.add(m);
            }
            // 本 run 的 summary（增量响应同样按返回集统计——前端增量追加后重算汇总）
            Map<String, Object> summary = new LinkedHashMap<String, Object>();
            summary.put("totalTurns", Integer.valueOf(turns));
            summary.put("totalMessages", Integer.valueOf(messages.size()));
            summary.put("toolCalls", Integer.valueOf(toolCalls));
            summary.put("tokensIn", Long.valueOf(tokensIn));
            summary.put("tokensOut", Long.valueOf(tokensOut));
            summary.put("durationMs", Long.valueOf(durationMs));
            body.put("summary", summary);
            // 历史运行元数据（供 UI 切换；v1 存量行不在此列）
            List<Map<String, Object>> runs = new ArrayList<Map<String, Object>>();
            try {
                for (Object[] row : service.aggregateRuns(defectId)) {
                    Map<String, Object> r = new LinkedHashMap<String, Object>();
                    r.put("runId", row[0]);
                    r.put("messages", row[1]);
                    r.put("turns", row[2]);
                    r.put("tokensIn", row[3]);
                    r.put("tokensOut", row[4]);
                    r.put("startedAt", row[5]);
                    runs.add(r);
                }
            } catch (Exception e) {
                log.warn("对话运行聚合失败 defectId={}: {}", defectId, e.getMessage());
            }
            body.put("runs", runs);
        } catch (Exception e) {
            log.warn("对话日志查询失败 defectId={}: {}", defectId, e.getMessage());
            body.put("summary", service.summarize(defectId));
        }
        body.put("messages", messages);
        return ResponseEntity.ok(body);
    }

    /** 项目级最近对话摘要。 */
    @GetMapping("/projects/{projectId}/conversation/recent")
    public ResponseEntity<Map<String, Object>> recentConversation(
            @PathVariable("projectId") Long projectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> recent = new ArrayList<Map<String, Object>>();
        try {
            List<AgentConversationLogEntity> logs = service.findRecentByProject(projectId);
            for (AgentConversationLogEntity log : logs) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("turn", log.getTurnNumber());
                m.put("role", log.getRole());
                // 项目级只给摘要（截断前 200 字），全文走缺陷级端点
                String content = log.getContent();
                m.put("contentPreview", content != null && content.length() > 200
                        ? content.substring(0, 200) + "…" : content);
                m.put("toolName", log.getToolName());
                m.put("model", log.getModel());
                recent.add(m);
            }
        } catch (Exception e) {
            log.warn("项目级对话摘要查询失败 projectId={}: {}", projectId, e.getMessage());
        }
        body.put("recent", recent);
        return ResponseEntity.ok(body);
    }
}
