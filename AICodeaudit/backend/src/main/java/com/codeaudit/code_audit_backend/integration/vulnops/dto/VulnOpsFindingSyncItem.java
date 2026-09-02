package com.codeaudit.code_audit_backend.integration.vulnops.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class VulnOpsFindingSyncItem {
    private String sastFingerprint;
    private Long sastFindingId;
    private Long sastProjectId;
    private Long sastSystemId;
    private String name;
    private String systemName;
    private String systemVersion;
    private String systemOwner;
    private String type;
    private String severity;
    private String sastStatus;
    private String resolutionType;
    private String discoveryType;
    private String discoveryDate;
    private String description;
    /** 测试过程 / PoC（→ vuln-ops vulContent），与问题描述分离 */
    private String vulContent;
    private String fixSuggestion;
    private String remarks;
    private String externalTicketId;
    private String sourceScanner;
    /** 统一漏洞编号 */
    private String vulnNo;
    /** SCA：CVE/GHSA 等编号 */
    private String cveId;
    private Double cvssScore;
}
