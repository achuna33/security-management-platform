package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class VulnIntelSyncSettingsUpdateDTO {

    private Boolean ignoreSystemProxy;
    private Boolean proxyEnabled;
    private String proxyHost;
    private Integer proxyPort;
    private String proxyUsername;
    /** 留空表示不修改已保存的密码 */
    private String proxyPassword;
}
