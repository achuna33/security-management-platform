package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.List;

@Data
public class BatchUpdateFindingResult {
    private int updated;
    private int failed;
    /** 更新失败的台账 id（结果体验重做；与 failed 同序同数，null id 不计）；前端据此保留失败行待重试 */
    private List<Long> failedIds;
}
