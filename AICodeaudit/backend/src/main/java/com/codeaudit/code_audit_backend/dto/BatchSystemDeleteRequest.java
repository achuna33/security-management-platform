package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.List;

@Data
public class BatchSystemDeleteRequest {

    /** 待删除的系统 ID 列表 */
    private List<Long> systemIds;
}
