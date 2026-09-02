package com.audit.integration.sast.dto;

import lombok.Data;

@Data
public class SastSystemPushResponse {
    private Long sastSystemId;
    private Long vulnOpsSystemId;
    private String systemName;
    private String businessLine;
    private boolean created;
    private boolean updated;
    private String matchedBy;
}
