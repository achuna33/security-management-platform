package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class UpdateFindingStatusRequest {
    private String status;
    private String remark;
    /** 处置三选（呈现设计 §4.4）：control_added / upstream_covered / risk_accepted——
     *  与 status 联动（fixed / risk_accepted），留痕到 resolution_type；空走既有默认映射。 */
    private String resolutionType;
}
