package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class NexusConnectionTestRequest {
    private String nexusVersion;
    private String nexusBaseUrl;
    private String nexusRepository;
    private String nexusUsername;
    /** 可为空：空则使用已保存密码 */
    private String nexusPassword;
    private Integer nexusTimeoutSeconds;
}
