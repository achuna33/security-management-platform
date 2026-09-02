package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class SupplementMethodsApiRequest {
    private String auditToken;
    private List<String> requestedMethods = new ArrayList<>();
    /** 兼容旧协议 */
    private String method;
    private String reason;
}
