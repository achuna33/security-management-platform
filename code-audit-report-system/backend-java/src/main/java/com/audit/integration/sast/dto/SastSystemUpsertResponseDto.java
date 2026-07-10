package com.audit.integration.sast.dto;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class SastSystemUpsertResponseDto {
    private Long vulnOpsSystemId;
    private Long sastSystemId;
    private String systemName;
    private String businessLine;
    private boolean created;
    private boolean updated;
    /** sast_system_id | name+businessLine+owner */
    private String matchedBy;
}
