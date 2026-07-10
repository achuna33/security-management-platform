package com.audit.integration.sast.dto;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class SastSystemListItemDto {
    private Long id;
    private Long sastSystemId;
    private String systemName;
    private String systemAbbreviation;
    private String businessLine;
    private String systemOwner;
}
