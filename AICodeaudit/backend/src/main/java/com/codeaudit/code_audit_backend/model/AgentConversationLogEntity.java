package com.codeaudit.code_audit_backend.model;

import lombok.Data;

import javax.persistence.Column;
import javax.persistence.Entity;
import javax.persistence.GeneratedValue;
import javax.persistence.GenerationType;
import javax.persistence.Id;
import javax.persistence.Index;
import javax.persistence.PrePersist;
import javax.persistence.Table;
import java.time.LocalDateTime;

/**
 * PI Agent 对话日志——逐轮逐消息记录多轮对话全文。
 * 每条记录 = 一个 turn 中的一条消息（system/user/assistant/tool），
 * 含 token 用量、时延、模型快照——比 AiChatSession（仅 user/assistant 对）
 * 更完整，比 AiAuditLog（事件级）更细。
 */
@Data
@Entity
@Table(name = "agent_conversation_log", indexes = {
        @Index(name = "idx_conv_log_defect", columnList = "defect_id,turn_number"),
        @Index(name = "idx_conv_log_session", columnList = "session_id"),
        @Index(name = "idx_conv_log_project", columnList = "project_id"),
        @Index(name = "idx_conv_run", columnList = "run_id,id"),
        @Index(name = "idx_conv_log_created", columnList = "created_at")
})
public class AgentConversationLogEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "project_id")
    private Long projectId;

    @Column(name = "defect_id")
    private Long defectId;

    @Column(name = "session_id", length = 128)
    private String sessionId;

    /** 轮次号（从 1 计） */
    @Column(name = "turn_number", nullable = false)
    private Integer turnNumber;

    /** system / user / assistant / tool */
    @Column(name = "role", nullable = false, length = 16)
    private String role;

    /** 消息全文（TEXT——代码片段可能很长） */
    @Column(name = "content", columnDefinition = "MEDIUMTEXT")
    private String content;

    /** tool 消息的 toolCallId（仅 role=tool 时有值） */
    @Column(name = "tool_call_id", length = 128)
    private String toolCallId;

    /** tool 消息的工具名（仅 role=tool 时有值） */
    @Column(name = "tool_name", length = 64)
    private String toolName;

    /** 本轮模型输入 token（仅 assistant 消息有值） */
    @Column(name = "prompt_tokens")
    private Long promptTokens;

    /** 本轮模型输出 token（仅 assistant 消息有值） */
    @Column(name = "completion_tokens")
    private Long completionTokens;

    /** 使用的模型（仅 assistant 消息有值） */
    @Column(name = "model", length = 128)
    private String model;

    /** 本轮时延 ms（仅 assistant 消息有值） */
    @Column(name = "duration_ms")
    private Long durationMs;

    /** v2：审计运行 id——与 agent_execution_events.run_id 同源，重审分组不混排 */
    @Column(name = "run_id", length = 128)
    private String runId;

    /** v2：assistant 推理链 */
    @Column(name = "thinking", columnDefinition = "MEDIUMTEXT")
    private String thinking;

    /** v2：assistant 工具调用参数（JSON 数组原文） */
    @Column(name = "tool_args", columnDefinition = "TEXT")
    private String toolArgs;

    /** v2：content/thinking 超限截断标记 */
    @Column(name = "truncated", nullable = false)
    private boolean truncated;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @PrePersist
    public void prePersist() {
        if (createdAt == null) {
            createdAt = LocalDateTime.now();
        }
    }
}
