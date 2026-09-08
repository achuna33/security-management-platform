package com.codeaudit.code_audit_backend.finding;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class FindingMergeResult {
    private int created;
    private int linked;
    private int regressed;
    private int sastCount;
    private int scaCount;
}
