package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class ComponentRiskFindingDTO {
    private String ecosystem;
    private String packageName;
    private String vulnId;
    private List<String> cveIds = new ArrayList<String>();
    private String severity;
    private String summary;
    private String published;
    private String detailsUrl;
    private Double cvssScore;
    private List<String> affectedVersions = new ArrayList<String>();
    /** 本地漏洞库条目 ID（项目 SCA 溯源） */
    private Long intelEntryId;
}
