package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.List;

@Data
public class BatchSystemScanRequest {

    private List<Long> systemIds;
    private Long templateId;
    private ScanConfigTemplateDTO template;
    private Boolean saveTemplate;
    private String templateName;
    private String projectVersion;
    private String revision;
    private Boolean overwrite;
    private Boolean force;
    /** 是否在批量扫描前重新拉取并打包 Git 源码；未传时默认开启。 */
    private Boolean forceGitRefresh;
    private Integer timeoutSeconds;
}
