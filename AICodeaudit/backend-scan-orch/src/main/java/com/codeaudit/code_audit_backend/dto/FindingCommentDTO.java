package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.time.LocalDateTime;

@Data
public class FindingCommentDTO {
    private Long id;
    private Long findingId;
    private Long authorUserId;
    private String authorUsername;
    private String content;
    private LocalDateTime createdAt;
}
