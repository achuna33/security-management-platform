package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class ApprovalPageResponseDto {
    private List<VulnerabilityApprovalRequestDto> content;
    private long totalElements;
    private int totalPages;
    private int page;
    private int size;
}
