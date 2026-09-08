package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class ComponentRiskSearchResultDTO {
    private String keyword;
    private String ecosystem;
    private List<ComponentRiskPackageDTO> matchedPackages = new ArrayList<ComponentRiskPackageDTO>();
    private List<ComponentRiskFindingDTO> findings = new ArrayList<ComponentRiskFindingDTO>();
    private List<String> warnings = new ArrayList<String>();
    /** local=本地库, online=在线 OSV, hybrid=本地+在线补充 */
    private String dataSource;
    /** component=组件名称, cve=CVE/漏洞编号 */
    private String searchType;
    /** 用户指定的待检测版本（可选） */
    private String requestedVersion;
}
