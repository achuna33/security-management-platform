package com.codeaudit.code_audit_backend.dto;

import lombok.Data;

import java.util.ArrayList;
import java.util.List;

@Data
public class ComponentSystemUsageSearchResultDTO {
    private String keyword;
    private String ecosystem;
    private Long systemId;
    private Integer total = 0;
    private Boolean truncated = Boolean.FALSE;
    private Integer resultLimit;
    private List<ComponentSystemUsageSystemDTO> systems = new ArrayList<ComponentSystemUsageSystemDTO>();
    private List<ComponentSystemUsageRowDTO> rows = new ArrayList<ComponentSystemUsageRowDTO>();
}
