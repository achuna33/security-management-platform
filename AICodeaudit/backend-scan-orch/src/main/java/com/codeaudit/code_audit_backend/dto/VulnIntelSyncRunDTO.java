package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class VulnIntelSyncRunDTO {
    private Long id;
    private String operation;
    private String ecosystem;
    private String status;
    private LocalDateTime startedAt;
    private LocalDateTime finishedAt;
    private Integer filesProcessed;
    private Integer entriesUpserted;
    private String errorMessage;
    private String currentEcosystem;
    private String syncStage;
    /** 0-100，基于预期 advisory 总数估算 */
    private Integer progressPercent;
    private Integer expectedFiles;
    /** 当前生态已处理的 advisory 数 */
    private Integer currentEcosystemFilesProcessed;
    /** manual / scheduled */
    private String triggerSource;
    /** 是否强制全量 */
    private Boolean forceFullDownload;
    /** Worker 子进程 PID */
    private Long workerPid;
    /** 耗时（秒） */
    private Long durationSeconds;
}
