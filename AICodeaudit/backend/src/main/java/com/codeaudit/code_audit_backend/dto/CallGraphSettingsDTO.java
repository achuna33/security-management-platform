package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class CallGraphSettingsDTO {

    /** JAR/WAR 嵌套解包最大层数（1–10） */
    private int unpackMaxDepth;

    /** 默认扫描模式：full | incremental | auto */
    private String defaultScanMode;
}
