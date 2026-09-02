package com.audit.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.ArrayList;
import java.util.List;

@Data
@NoArgsConstructor
@AllArgsConstructor
public class SlaReminderRunResultDto {
    private int overdueCount;
    private int dueSoonCount;
    private boolean mailEnabled;
    private List<String> notifiedRecipients = new ArrayList<>();
    private Long testVulnerabilityId;
    private String message;
}
