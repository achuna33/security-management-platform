package com.codeaudit.code_audit_backend.dto;

import lombok.Data;
import java.util.List;

@Data
public class DefectAuditResponse {
    private Long taskId;
    private String engine;

    // 缺陷类型列表
    private List<DefectType> defectTypes;
    
    // 检测结果摘要
    private DetectionSummary detectionSummary;
    
    // 检测详情
    private DetectionDetails detectionDetails;
    
    // 风险分布
    private RiskDistribution riskDistribution;
    
    // 审计情况
    private AuditStatus auditStatus;
}
