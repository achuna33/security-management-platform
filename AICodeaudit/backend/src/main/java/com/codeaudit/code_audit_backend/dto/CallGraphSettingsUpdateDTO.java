package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class CallGraphSettingsUpdateDTO {

    private Integer unpackMaxDepth;

    /** full | incremental | auto */
    private String defaultScanMode;
}
