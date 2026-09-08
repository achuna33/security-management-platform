package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class ComponentRiskPackageDTO {
    private String ecosystem;
    private String packageName;
    /**  registry 最新发布版本 */
    private String latestVersion;
    /** 修复已知漏洞的最低建议版本（各 CVE fixed 版本的最大值） */
    private String safeVersion;
    /** latest >= safe 时为 true；无漏洞或无 safe 版本时为 null */
    private Boolean latestIsSafe;
    /** 用户指定或项目实际使用的待评估版本 */
    private String currentVersion;
    /** currentVersion >= safe 时为 true；未指定 currentVersion 时为 null */
    private Boolean currentVersionIsSafe;
    /** 版本过滤前的已知漏洞条数，供前端区分「无漏洞」与「指定版本未命中影响范围」 */
    private int knownVulnerabilityCount;
}
