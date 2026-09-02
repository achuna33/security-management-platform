package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;
import java.time.LocalDateTime;

@Data
public class BatchSystemScanResponse {

    private Long jobId;
    private String status;
    private int total;
    private int queued;
    private int replayed;
    private int skipped;
    private int failed;
    private Long templateId;
    private LocalDateTime createdAt;
    private LocalDateTime updatedAt;
    private String currentMessage;
    private String errorMessage;
    private List<BatchSystemScanItemResult> results = new ArrayList<BatchSystemScanItemResult>();
}
