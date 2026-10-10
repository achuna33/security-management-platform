package com.codeaudit.code_audit_backend.dto;

import lombok.Data;
import java.time.LocalDateTime;
import java.util.Map;

@Data
public class AuditTaskDTO {
    private Long id;
    private Long projectId;
    private String projectName;
    private String name;
    private LocalDateTime startTime;
    private LocalDateTime endTime;
    private String status;
    private String scanType;
    private String filePath;
    private Map<String, Object> resultSummary;
    private String revision;
    private String branchName;
    private String parentRevision;
    private Long parentTaskId;
    private String engine;
    private String idempotencyKey;
    private Integer progressPercent;
    private String progressStage;
    private String progressDetail;
    private Integer retryCount;
    private Integer maxRetries;
    private Integer timeoutSeconds;
    private Boolean cancelRequested;
    private String errorMessage;
    /** 稳定错误码（与 HTTP/SSE errorCode 同源）。 */
    private String errorCode;
    private String fileUuid;
    private String artifactSha256;
    private Long artifactSize;
    private Boolean overwriteScan;
    private Boolean skipCallGraph;
    private String triggerSource;
    private String scanOptionsJson;
    private String scopeFingerprint;
    /** 任务口径：SCAN 正式扫描 / CHAT_SNAPSHOT 对话技能快照（TODO-114，null 视为 SCAN）。 */
    private String taskKind;
}
