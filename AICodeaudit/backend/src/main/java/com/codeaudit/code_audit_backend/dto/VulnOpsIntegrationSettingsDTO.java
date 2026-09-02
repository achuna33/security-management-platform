package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class VulnOpsIntegrationSettingsDTO {

    /** 漏洞运营后端 API 根地址，如 http://127.0.0.1:8881 */
    private String apiBaseUrl;

    /** 是否启用漏洞运营集成 */
    private boolean enabled;

    /** 系统档案变更后自动同步 */
    private boolean autoSyncOnChange;

    /** 扫描完成后自动同步漏洞台账 */
    private boolean autoSyncFindingsOnScan;

    /** 允许同步到漏洞运营的漏洞状态 */
    private List<String> syncFindingStatuses = new ArrayList<String>();

    /** 是否已配置同步令牌（不回传明文） */
    private boolean syncTokenConfigured;

    /** API 地址、令牌已配置且集成已启用 */
    private boolean configured;
}
