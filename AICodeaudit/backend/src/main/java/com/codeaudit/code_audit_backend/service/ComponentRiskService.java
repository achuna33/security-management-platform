package com.codeaudit.code_audit_backend.service;

import com.codeaudit.code_audit_backend.dto.ComponentRiskFindingDTO;
import com.codeaudit.code_audit_backend.dto.ComponentRiskSearchResultDTO;

import java.util.List;

public interface ComponentRiskService {
    ComponentRiskSearchResultDTO search(String keyword, String ecosystem, String searchType, String version);

    /**
     * 项目 SCA：按精确坐标 + 版本查询漏洞（local-first，可选 OSV 回退）。
     */
    List<ComponentRiskFindingDTO> lookupPackageVulnerabilities(
            String ecosystem, String packageName, String version, List<String> warnings);
}
