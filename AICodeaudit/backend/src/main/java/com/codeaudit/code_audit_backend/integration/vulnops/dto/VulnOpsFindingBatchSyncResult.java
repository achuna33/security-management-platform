package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.ArrayList;
import java.util.List;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class VulnOpsFindingBatchSyncResult {
    private int total;
    private int created;
    private int updated;
    private int skipped;
    private int failed;
    @Builder.Default
    private List<String> errors = new ArrayList<>();
}
