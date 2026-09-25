package com.codeaudit.code_audit_backend.agent.record;

import lombok.Builder;
import lombok.Data;
import java.util.Map;

/** Internal event input: never pass model credentials or HTTP headers as payload. */
@Data
@Builder
public class AgentExecutionEventRecord {
    private String runId;
    private Long projectId;
    private Long taskId;
    private Long defectId;
    private String eventType;
    private String status;
    private Integer turn;
    private String role;
    private String toolCallId;
    private String toolName;
    private String model;
    private Long durationMs;
    private Map<String, Object> payload;
}
