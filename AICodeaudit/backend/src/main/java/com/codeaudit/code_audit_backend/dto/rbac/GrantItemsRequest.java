package com.codeaudit.code_audit_backend.dto.rbac;

import lombok.Data;

import java.util.List;

@Data
public class GrantItemsRequest {
    private List<String> items;
}
