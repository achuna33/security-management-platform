package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class DashboardMySummaryItemDto {
    private String id;
    private String name;
    private String systemName;
    private String severity;
    private String status;
    private String statusLabel;
    private String dueDate;
    private boolean overdue;
}
