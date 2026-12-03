package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class UpdateFindingStatusRequest {
    private String status;
    private String remark;
    /** 处置三选（呈现设计 §4.4）：control_added / upstream_covered / risk_accepted——
     *  与 status 联动（fixed / risk_accepted），留痕到 resolution_type；空走既有默认映射。 */
    private String resolutionType;

    /**
     * 处置到期时间（结果体验重做 §8.1 Q4）：只有 status=risk_accepted / ignored 时写入，其它状态忽略并清空。
     * 接受 ISO 日期时间（2026-12-31T00:00:00，可带时区偏移）或纯日期（2026-12-31，按当天 23:59:59 到期）；
     * 不传 = 不改动现有到期时间。声明为字符串以同时兼容两种写法（声明为 LocalDateTime 时纯日期会被反序列化拒绝）。
     */
    private String statusExpiresAt;
}
