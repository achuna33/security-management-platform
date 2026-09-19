package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

/** 用途绑定更新载荷：entryId + 该用途使用的模型名。 */
@Data
public class AiPurposeBindingUpsertDTO {

    private Long entryId;
    private String modelName;
    private Boolean enabled;
}
