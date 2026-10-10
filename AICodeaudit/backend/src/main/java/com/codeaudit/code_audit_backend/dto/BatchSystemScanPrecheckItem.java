package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/**
 * 批量扫描预检单项：该系统是否复用既有批量项目、项目上已有扫描数据规模。
 * hasScanResults=true 表示重复扫描会重置该项目的漏洞信息（前端据此弹确认）。
 */
@Data
public class BatchSystemScanPrecheckItem {

    private Long systemId;
    private String systemName;
    /** 将被复用重扫的批量项目；null 表示本次会新建项目，不触发现有数据 */
    private Long projectId;
    private String version;
    private boolean reusableProject;
    private boolean hasScanResults;
    private long vulnerabilityCount;
    /** 已写入漏洞台账的 AI 审计结论条数（重扫后将丢失） */
    private long aiAuditConclusionCount;
    /** 组件风险 + 组件清单快照条数 */
    private long componentSnapshotCount;
}
