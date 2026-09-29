package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class BatchSystemDeleteItemResult {

    private Long systemId;
    private String systemName;
    private boolean success;
    /** 系统不存在时按已删除处理，此字段为提示信息 */
    private String message;

    public static BatchSystemDeleteItemResult success(Long systemId, String systemName, String message) {
        BatchSystemDeleteItemResult item = new BatchSystemDeleteItemResult();
        item.setSystemId(systemId);
        item.setSystemName(systemName);
        item.setSuccess(true);
        item.setMessage(message);
        return item;
    }

    public static BatchSystemDeleteItemResult failure(Long systemId, String systemName, String message) {
        BatchSystemDeleteItemResult item = new BatchSystemDeleteItemResult();
        item.setSystemId(systemId);
        item.setSystemName(systemName);
        item.setSuccess(false);
        item.setMessage(message);
        return item;
    }
}
