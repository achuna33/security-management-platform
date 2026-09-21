package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 任务维度 worker 日志视图（通道契约读取端 DTO）。
 * available=false 时 missingReason 必填（未采集/已清理/IO 降级的显式说明）。
 */
@Data
public class WorkerLogViewDTO {

    private Long taskId;
    private boolean available;
    private String content;
    private boolean truncated;
    private int lineCount;
    private String missingReason;

    public static WorkerLogViewDTO unavailable(Long taskId, String missingReason) {
        WorkerLogViewDTO dto = new WorkerLogViewDTO();
        dto.setTaskId(taskId);
        dto.setAvailable(false);
        dto.setContent("");
        dto.setMissingReason(missingReason);
        return dto;
    }

    public static WorkerLogViewDTO ok(Long taskId, String content, boolean truncated, int lineCount) {
        WorkerLogViewDTO dto = new WorkerLogViewDTO();
        dto.setTaskId(taskId);
        dto.setAvailable(true);
        dto.setContent(content);
        dto.setTruncated(truncated);
        dto.setLineCount(lineCount);
        return dto;
    }
}
