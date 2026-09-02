package com.codeaudit.code_audit_backend.scan;

import com.codeaudit.code_audit_backend.dto.AuditTaskDTO;
import lombok.Value;

@Value
public class ScanTaskCreateResult {

    AuditTaskDTO task;
    boolean replayed;
    boolean newlyCreated;

    public static ScanTaskCreateResult created(AuditTaskDTO task) {
        return new ScanTaskCreateResult(task, false, true);
    }

    public static ScanTaskCreateResult replayed(AuditTaskDTO task) {
        return new ScanTaskCreateResult(task, true, false);
    }
}
