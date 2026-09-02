package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Builder;
import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
@Builder
public class SystemSyncBatchResultDto {
    private int total;
    private int synced;
    private int failed;
    private int skipped;
    @Builder.Default
    private List<String> errors = new ArrayList<>();
}
