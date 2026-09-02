package com.audit.dto;

import lombok.Data;

@Data
public class SastIntegrationConfigDto {
    private Long id;
    private Boolean enabled;
    /** 留空表示不修改已有 token；API 返回时始终为空 */
    private String syncToken;
    private String apiBaseUrl;
    private Boolean syncTokenConfigured;
}
