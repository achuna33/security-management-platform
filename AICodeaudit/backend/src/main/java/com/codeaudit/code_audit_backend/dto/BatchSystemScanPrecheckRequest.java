package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.List;

/**
 * 批量扫描预检请求：按提交批量扫描时相同的项目版本口径，
 * 检查所选系统是否会复用既有批量项目重扫（从而重置该项目的漏洞信息）。
 */
@Data
public class BatchSystemScanPrecheckRequest {

    private List<Long> systemIds;
    private String projectVersion;
}
