package com.codeaudit.code_audit_backend.agent.record;

import lombok.Data;
import javax.persistence.*;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "agent_execution_events", indexes = {
        @Index(name = "idx_agent_events_run_id", columnList = "run_id,id"),
        @Index(name = "idx_agent_events_run_type", columnList = "run_id,event_type,id"),
        @Index(name = "idx_agent_events_defect", columnList = "defect_id,id")
})
public class AgentExecutionEvent {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(name = "run_id", nullable = false, length = 128)
    private String runId;
    @Column(name = "project_id", nullable = false)
    private Long projectId;
    @Column(name = "task_id")
    private Long taskId;
    /** 漏洞审计链路（PI Agent）关联的缺陷 id；AI_MEM 扫描路径为 null。 */
    @Column(name = "defect_id")
    private Long defectId;
    @Column(name = "event_type", nullable = false, length = 32)
    private String eventType;
    @Column(length = 32)
    private String status;
    @Column(name = "turn_no")
    private Integer turn;
    @Column(length = 20)
    private String role;
    @Column(name = "tool_call_id", length = 128)
    private String toolCallId;
    @Column(name = "tool_name", length = 128)
    private String toolName;
    @Column(length = 255)
    private String model;
    @Column(name = "duration_ms")
    private Long durationMs;
    @Column(name = "payload_json", columnDefinition = "MEDIUMTEXT")
    private String payloadJson;
    @Column(nullable = false)
    private boolean truncated;
    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();
}
