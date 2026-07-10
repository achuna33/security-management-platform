package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Builder;
import lombok.Data;

import java.time.LocalDateTime;

@Data
@Builder
public class ProjectFindingSyncResultDto {
    private Long sastProjectId;
    private Long auditTaskId;
    /** 实际同步条数 */
    private int findingCount;
    /** 项目 SAST 台账总数 */
    private int totalFindings;
    /** 未满足同步条件而跳过的条数 */
    private int skipped;
    private int created;
    private int updated;
    private int partial;
    private int failed;
    private LocalDateTime syncedAt;
    private String error;
}
