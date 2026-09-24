package com.codeaudit.code_audit_backend.controller;

import com.codeaudit.code_audit_backend.audit.ai.agentloop.AgentConversationLogService;
import com.codeaudit.code_audit_backend.model.AgentConversationLogEntity;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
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

    /** 按缺陷查完整对话（逐轮逐消息）。 */
    @GetMapping("/defects/{defectId}/conversation")
    public ResponseEntity<Map<String, Object>> defectConversation(
            @PathVariable("defectId") Long defectId) {
        Map<String, Object> body = new LinkedHashMap<String, Object>();
        List<Map<String, Object>> messages = new ArrayList<Map<String, Object>>();
        try {
            List<AgentConversationLogEntity> logs = service.findByDefect(defectId);
            for (AgentConversationLogEntity log : logs) {
                Map<String, Object> m = new LinkedHashMap<String, Object>();
                m.put("turn", log.getTurnNumber());
                m.put("role", log.getRole());
                m.put("content", log.getContent());
                if (log.getToolCallId() != null) {
                    m.put("toolCallId", log.getToolCallId());
                }
                if (log.getToolName() != null) {
                    m.put("toolName", log.getToolName());
                }
                if (log.getPromptTokens() != null) {
                    m.put("promptTokens", log.getPromptTokens());
                }
                if (log.getCompletionTokens() != null) {
                    m.put("completionTokens", log.getCompletionTokens());
                }
                if (log.getModel() != null) {
                    m.put("model", log.getModel());
                }
                if (log.getDurationMs() != null) {
                    m.put("durationMs", log.getDurationMs());
                }
                messages.add(m);
            }
        } catch (Exception e) {
            log.warn("对话日志查询失败 defectId={}: {}", defectId, e.getMessage());
        }
        body.put("messages", messages);
        body.put("summary", service.summarize(defectId));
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
