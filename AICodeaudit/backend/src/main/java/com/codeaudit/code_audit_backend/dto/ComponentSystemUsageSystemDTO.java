package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

@Data
public class ComponentSystemUsageSystemDTO {
    private Long systemId;
    private String systemName;
    private String systemShortName;
    private String businessLine;
    private String systemOwner;
    private Integer componentCount = 0;
}
