package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class DashboardMySummaryDto {
    private long assigned;
    private long inProgress;
    private long pendingVerify;
    private long overdue;
    private long closedThisMonth;
    private long unreadNotifications;
    private long pendingApprovals;
    private List<DashboardMySummaryItemDto> recentItems;
    private List<DashboardMySummaryItemDto> overdueItems;
}
